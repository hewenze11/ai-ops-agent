"""Run from repo root via python -m tools.smoke_docker_read on an isolated Linux host.
Requires native root, an existing nobody account, and a preloaded alpine:3.20.
Only starts and removes two fixtures, without network, volumes, or published ports.
"""
import json
import subprocess
import time
import uuid
from contextlib import ExitStack

from ai_ops_agent import docker_read as docker
from ai_ops_agent.agent import dispatch


def cli(*args):
    return subprocess.check_output(['docker', *args], text=True, timeout=15).strip()


def main():
    with ExitStack() as cleanup:
        def fixture():
            name = 'aiops-read-test-' + uuid.uuid4().hex
            cid = cli('run', '--detach', '--pull=never', '--network=none', '--read-only',
                      '--cap-drop=ALL', '--security-opt=no-new-privileges', '--user=65534:65534',
                      '--memory=32m', '--pids-limit=16', '--log-driver=json-file', '--name', name,
                      '--env', 'FIXTURE_ENV=never_return_this', 'alpine:3.20', 'sh', '-c',
                      'printf "fixture ready\\npassword=fixture-not-a-real-secret\\n"; exec sleep 90')
            cleanup.callback(cli, 'rm', '-f', cid)
            return cid

        cid, unrelated = fixture(), fixture()
        for _ in range(20):
            if 'fixture ready' in cli('logs', cid):
                break
            time.sleep(.1)
        else:
            raise AssertionError('fixture did not start')
        grant = {'nobody': {cid: 'logs', '0' * 64: 'metadata'}}

        def get(tool, params=None, trust='own', policy=grant):
            task = {'kind': 'readonly', 'tool': 'docker_' + tool, 'program': docker.PROGRAM,
                    'args': [], 'run_as': 'nobody', 'execution_users': ['nobody'], 'params': params or {}}
            out = dispatch(task, ['nobody'], controller={'trust': trust}, docker_read=policy)
            return (json.loads(out['stdout']) if out['status'] == 'succeeded' else out['error_code'])

        p = {'id': cid}
        listed = get('list')
        assert isinstance(listed, list) and [row['id'] for row in listed] == [cid], listed
        assert get('status', p)['status'] == 'running'
        assert set(get('inspect', p)) == {'id', 'status', 'health', 'image_id', 'oom_killed', 'exit_code', 'restarts'}
        stats = get('stats', p)
        assert isinstance(stats, dict) and stats['memory_limit_bytes'] > 0, stats
        logs = get('logs', dict(p, tail=20))['logs']
        assert 'fixture ready' in logs and '[REDACTED]' in logs and 'fixture-not-a-real-secret' not in logs
        assert get('status', {'id': unrelated}) == 'DOCKER_NOT_AUTHORIZED'
        assert get('status', p, trust='cooperative') == 'DOCKER_NOT_AUTHORIZED'
        assert get('status', p, policy=None) == 'DOCKER_NOT_AUTHORIZED'
        assert get('logs', p, policy={'nobody': {cid: 'metadata'}}) == 'DOCKER_NOT_AUTHORIZED'
        assert get('logs', dict(p, tail=True)) == 'DOCKER_PARAMS'
        print('PASS: list/status/inspect/stats/masked logs; unauthorized IDs/controller/logs and invalid tail rejected')
    print('PASS: both fixture containers removed')


if __name__ == '__main__':
    main()

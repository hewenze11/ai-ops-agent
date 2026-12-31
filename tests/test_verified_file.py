import hashlib
import json
from pathlib import Path

import pytest

from ai_ops_agent import changes, health_probe, verified_file, verified_service


class NoWait:
    def is_set(self):
        return False

    def wait(self, seconds):
        return False


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _task(tmp_path, action, params, *, preview=False, result_sha256=None):
    step = {'action': action, 'params': params, 'program': '__verified_file_v1__',
            'args': [params['path']], 'identity': 'file:' + params['path'],
            'timeout_seconds': 30}
    return {'id': 'task-1', 'claim_id': 'c' * 24, 'asset_id': 'a', 'run_as': 'nobody',
            'execution_users': ['nobody'], 'steps': [step], 'preview': preview,
            'approval': {'payload_sha256': 'p' * 64, 'result_sha256': result_sha256}}


def _policy():
    spec = {'user': 'nobody', 'ip': '127.0.0.1', 'port': 8080, 'protocol': 'http', 'path': '/ready'}
    policy = {'endpoint': 'ready', 'policy_sha256': verified_file.policy_hash(spec),
              'rollback': 'restore_base'}
    return policy, {'ready': spec}


def _probe(monkeypatch, states):
    calls = iter(states)

    def execute(task, allowed, controller, checks, cancel):
        return {'status': 'succeeded', 'stdout': json.dumps({'state': next(calls)})}

    monkeypatch.setattr(health_probe, 'execute', execute)


def _fake_write(step, env, identity, timeout, output_dir, cancel):
    Path(step['params']['path']).write_bytes(step['params']['content'].encode())
    return {'status': 'succeeded', 'exit_code': 0}


def test_verified_file_preview_and_success(tmp_path, monkeypatch):
    target = tmp_path / 'app.conf'
    target.write_bytes(b'old\n')
    policy, checks = _policy()
    params = {'path': str(target), 'base_sha256': _sha('old\n'), 'content': 'new\n', 'verification': policy}
    preview = verified_file.execute(_task(tmp_path, 'file.write', params, preview=True),
                                    str(tmp_path / 'journal'), ['nobody'], {'trust': 'own'}, checks, NoWait(),
                                    env={})
    assert preview['status'] == 'succeeded' and preview['previews'][0]['result_sha256'] == _sha('new\n')
    assert target.read_bytes() == b'old\n'

    _probe(monkeypatch, ['http_200', 'http_200'])
    monkeypatch.setattr(changes, '_run_step', _fake_write)
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    result = verified_file.execute(
        _task(tmp_path, 'file.write', params, result_sha256=_sha('new\n')),
        str(tmp_path / 'run'), ['nobody'], {'trust': 'own'}, checks, NoWait(), env={})
    assert result['status'] == 'succeeded' and result['change_report'][0]['phase'] == 'VERIFIED'
    assert target.read_bytes() == b'new\n'


def test_verified_service_success_and_unhealthy_manual(tmp_path, monkeypatch):
    policy, checks = _policy()
    policy = {**policy, 'rollback': 'manual'}
    params = {'unit': 'demo.service', 'verification': policy}
    task = {'id': 'task-2', 'claim_id': 's' * 24, 'asset_id': 'a', 'run_as': 'nobody',
            'execution_users': ['nobody'], 'approval': {'payload_sha256': 'p' * 64},
            'steps': [{'action': 'service.restart', 'params': params,
                       'program': '__verified_service_v1__', 'args': ['restart', 'demo.service'],
                       'identity': 'systemd:demo.service', 'timeout_seconds': 30}]}
    monkeypatch.setattr(changes, '_run_step', lambda *args: {'status': 'succeeded', 'exit_code': 0})
    _probe(monkeypatch, ['http_200', 'http_200'])
    result = verified_service.execute(task, str(tmp_path / 'ok'), ['nobody'], {'trust': 'own'},
                                      checks, NoWait(), env={})
    assert result['status'] == 'succeeded' and result['change_report'][0]['phase'] == 'VERIFIED'
    _probe(monkeypatch, ['http_200', 'http_503', 'http_503'])
    result = verified_service.execute(task, str(tmp_path / 'bad'), ['nobody'], {'trust': 'own'},
                                      checks, NoWait(), env={})
    assert result['status'] == 'failed' and result['change_report'][0]['phase'] == 'UNHEALTHY_MANUAL'


def test_verified_file_unhealthy_restores_original(tmp_path, monkeypatch):
    target = tmp_path / 'app.conf'
    target.write_bytes(b'old\n')
    policy, checks = _policy()
    params = {'path': str(target), 'base_sha256': _sha('old\n'), 'content': 'new\n', 'verification': policy}
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    monkeypatch.setattr(changes, '_run_step', _fake_write)
    _probe(monkeypatch, ['http_200', 'http_503', 'http_503'])
    result = verified_file.execute(
        _task(tmp_path, 'file.write', params, result_sha256=_sha('new\n')),
        str(tmp_path / 'run'), ['nobody'], {'trust': 'own'}, checks, NoWait(), env={})
    assert result['status'] == 'failed'
    assert result['change_report'][0]['phase'] == 'RESTORED_UNVERIFIED'
    assert target.read_bytes() == b'old\n'

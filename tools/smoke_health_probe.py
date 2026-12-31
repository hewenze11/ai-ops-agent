"""Linux native-Agent smoke test: python3 -m tools.smoke_health_probe (root)."""
import http.server
import json
import pwd
import threading
import time
from pathlib import Path
from unittest.mock import patch

from ai_ops_agent import health_probe as probe
from ai_ops_agent.agent import dispatch


def main():
    account = pwd.getpwnam('nobody')
    pids, observed, requests = [], [], []
    original = probe.subprocess.Popen

    def spawn(*args, **kwargs):
        proc = original(*args, **kwargs)
        pids.append(proc.pid)
        return proc

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            requests.append(self.path)
            lines = Path(f'/proc/{pids[-1]}/status').read_text().splitlines()
            observed.append({line.split(':')[0]: line.split(':')[1].split()
                             for line in lines if line.startswith(('Uid:', 'Gid:', 'Groups:'))})
            if self.path == '/slow':
                time.sleep(2)
            else:
                self.send_response(302)
                self.send_header('Location', '/never')
                self.send_header('X-Fixture', 'do-not-return')
                self.end_headers()

    with (http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as ready,
          http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as slow,
          http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as tcp,
          patch.object(probe.subprocess, 'Popen', side_effect=spawn)):
        servers = [ready, slow, tcp]
        threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
        for thread in threads:
            thread.start()
        try:
            base = {'user': account.pw_name, 'ip': '127.0.0.1'}
            policy = {'ready': dict(base, port=ready.server_port, protocol='http', path='/ready'),
                      'alias': dict(base, port=ready.server_port, protocol='http', path='/never'),
                      'slow': dict(base, port=slow.server_port, protocol='http', path='/slow'),
                      'tcp': dict(base, port=tcp.server_port, protocol='tcp')}

            def run(name, tool='health_http', trust='own', timeout=5, rules=policy, **extra):
                result = dispatch({'kind': 'readonly', 'tool': tool, 'program': probe.PROGRAM,
                                   'args': [], 'run_as': account.pw_name, 'execution_users': [account.pw_name],
                                   'params': {'endpoint': name, **extra}, 'timeout_seconds': timeout},
                                  [account.pw_name], controller={'trust': trust}, health_checks=rules)
                return json.loads(result['stdout']) if result['status'] == 'succeeded' else result['error_code']

            assert run('ready', rules=None) == 'HEALTH_NOT_AUTHORIZED'
            assert run('ready', trust='cooperative') == 'HEALTH_NOT_AUTHORIZED'
            assert run('ready', port=80) == 'HEALTH_NOT_AUTHORIZED'
            assert run('ready') == {'state': 'http_302', 'healthy': False}
            assert observed == [{'Uid': [str(account.pw_uid)] * 4,
                                 'Gid': [str(account.pw_gid)] * 4, 'Groups': []}], observed
            assert run('alias') == 'HEALTH_RATE_LIMITED'
            begin = time.monotonic()
            assert run('slow', timeout=1) == {'state': 'timeout', 'healthy': False}
            assert time.monotonic() - begin < 1.8
            assert not Path(f'/proc/{pids[-1]}').exists(), 'timed-out worker still running'
            assert run('tcp', 'health_tcp') == {'state': 'connected', 'healthy': True}
            assert requests == ['/ready', '/slow'], requests
        finally:
            for server in servers:
                server.shutdown()
            for thread in threads:
                thread.join(2)
    print('PASS: denied requests, actual Linux UID/GID drop and no supplementary groups, HTTP status only, no redirect, alias rate limit, TCP, timeout and worker reaped')


if __name__ == '__main__':
    main()

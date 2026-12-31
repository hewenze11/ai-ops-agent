"""Fixed service health checks. The unprivileged worker receives only local policy."""
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time

PROGRAM = '__builtin_health_probe__'
EXPIRY_TOOL = 'tls_certificate_expiry'
TOOLS = ('health_dns', 'health_tcp', 'health_http', 'health_tls', EXPIRY_TOOL)
_EXPIRY_RESULT = re.compile(r'not_after_(-?[0-9]{1,12})')
_ID = re.compile('[a-z][a-z0-9_-]{0,47}')
_LABEL = re.compile('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
_lock = threading.Lock()
_active = set()
_next = {}


def parse_policy(raw, allowed):
    if not isinstance(raw, dict) or len(raw) > 32:
        raise ValueError('invalid health_checks')
    for key, spec in raw.items():
        if not isinstance(key, str) or not _ID.fullmatch(key) or not isinstance(spec, dict):
            raise ValueError('invalid health check ID')
        if not {'user', 'ip', 'port', 'protocol'} <= set(spec) <= {'user', 'ip', 'port', 'protocol', 'host', 'path'}:
            raise ValueError('invalid health check fields')
        user, ip, port, proto = (spec[k] for k in ('user', 'ip', 'port', 'protocol'))
        if (not isinstance(user, str) or user not in allowed or user in ('', 'root')
                or type(port) is not int or not 1 <= port <= 65535
                or proto not in ('tcp', 'tls', 'http', 'https')):
            raise ValueError('invalid health check grant')
        if not isinstance(ip, str) or '%' in ip:
            raise ValueError('invalid health check address')
        addr = ipaddress.ip_address(ip)
        if (str(addr) != ip or addr.is_link_local or addr.is_multicast or addr.is_unspecified
                or getattr(addr, 'ipv4_mapped', None) or addr.is_reserved and not addr.is_loopback
                or ip in ('100.100.100.200', '168.63.129.16', '255.255.255.255')):
            raise ValueError('unsupported health check address')
        if 'host' in spec:
            host = spec['host']
            if (not isinstance(host, str) or len(host) > 253 or '.' not in host
                    or not all(_LABEL.fullmatch(part) for part in host.split('.'))
                    or not host.split('.')[-1].isalpha()):
                raise ValueError('invalid health check hostname')
        if proto in ('http', 'https'):
            path = spec.get('path')
            if not isinstance(path, str) or len(path) > 128 or not re.fullmatch(r'/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]*', path):
                raise ValueError('invalid health check path')
        elif 'path' in spec:
            raise ValueError('unexpected health check path')
    return raw


def _worker(spec, tool):
    ip, port, proto = spec['ip'], spec['port'], spec['protocol']
    host = spec.get('host')
    if host:
        # Absolute lookup, no search suffix; never reconnect using the hostname.
        records = socket.getaddrinfo(host + '.', port, type=socket.SOCK_STREAM)
        if {ipaddress.ip_address(r[4][0]) for r in records} != {ipaddress.ip_address(ip)}:
            return 'address_mismatch'
    if tool == 'health_dns':
        return 'resolved'
    family = socket.AF_INET6 if ':' in ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as raw:
        raw.settimeout(3)
        raw.connect((ip, port))
        if tool == 'health_tcp':
            return 'connected'
        if proto in ('tls', 'https'):
            context = ssl.create_default_context()
            conn = context.wrap_socket(raw, server_hostname=host or ip)
        else:
            conn = raw
        with conn:
            if tool == 'health_tls':
                return 'verified'
            if tool == EXPIRY_TOOL:
                return 'not_after_' + str(ssl.cert_time_to_seconds(conn.getpeercert()['notAfter']))
            authority = host or ('[' + ip + ']' if family == socket.AF_INET6 else ip)
            request = 'GET %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n' % (spec['path'], authority, port)
            conn.sendall(request.encode('ascii'))
            # Never follow Location, parse headers or return remote text.
            with conn.makefile('rb') as stream:
                line = stream.readline(1025)
            match = re.fullmatch(rb'HTTP/1\.[01] ([2-5][0-9]{2}) [^\r\n]*\r\n', line)
            return 'http_' + match[1].decode('ascii') if match and len(line) <= 1024 else 'invalid_response'


def _run(spec, tool, account, deadline, cancel):
    # Isolate NSS, DNS, TLS and socket deadlines together. No shell, inherited
    # proxy environment, caller-selected executable, credentials or root worker.
    data = json.dumps([spec, tool]).encode('ascii')
    with subprocess.Popen([sys.executable, '-I', '-S', '-B', os.path.abspath(__file__)],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          cwd='/', env={'LC_ALL': 'C'}, user=account.pw_uid, group=account.pw_gid,
                          extra_groups=[], umask=0o077, start_new_session=True) as proc:
        try:
            while True:
                if cancel is not None and cancel.is_set():
                    return 'cancelled'
                left = deadline - time.monotonic()
                if left <= 0:
                    return 'timeout'
                try:
                    output, _ = proc.communicate(data, timeout=min(left, .2))
                    break
                except subprocess.TimeoutExpired:
                    data = None
            if proc.returncode or len(output) > 32:
                return 'unavailable'
            return output.decode('ascii').strip()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def execute(task, allowed, controller, policy, cancel):
    from .readonly import _failed
    claim = task.get('claim_id')
    fail = lambda code: _failed(claim, 'HEALTH_' + code)
    try:
        params, tool, user = task.get('params'), task.get('tool'), task.get('run_as')
        if (not policy or not isinstance(controller, dict) or controller.get('trust') != 'own'
                or task.get('kind') != 'readonly' or tool not in TOOLS
                or task.get('program') != PROGRAM or task.get('args') != []
                or not isinstance(params, dict) or set(params) != {'endpoint'}
                or not isinstance(params['endpoint'], str) or not _ID.fullmatch(params['endpoint'])
                or not isinstance(task.get('execution_users'), list) or user not in task['execution_users']
                or any(task.get(k) for k in ('credentials', 'credential_refs', '_credential_literals'))):
            return fail('NOT_AUTHORIZED')
        spec = parse_policy(policy, allowed).get(params['endpoint'])
        if not spec or spec['user'] != user:
            return fail('NOT_AUTHORIZED')
        proto = spec['protocol']
        if (tool == 'health_dns' and not spec.get('host') or tool == 'health_http' and proto not in ('http', 'https')
                or tool in ('health_tls', EXPIRY_TOOL) and proto not in ('tls', 'https')):
            return fail('NOT_AUTHORIZED')
        timeout = task.get('timeout_seconds', 5)
        if type(timeout) is not int or not 1 <= timeout <= 3600:
            return fail('INVALID_TIMEOUT')
        if cancel is not None and cancel.is_set():
            return fail('CANCELLED')
        if sys.platform != 'linux' or os.geteuid() != 0:
            return fail('UNAVAILABLE')
        import pwd
        account = pwd.getpwnam(user)
        if not account.pw_uid or not account.pw_gid:
            return fail('NOT_AUTHORIZED')
        key = (spec['ip'], spec['port'])
        with _lock:
            now = time.monotonic()
            if len(_active) >= 2 or key in _active or _next.get(key, 0) > now:
                return fail('RATE_LIMITED')
            _active.add(key)
            _next[key] = now + 5
        try:
            state = _run(spec, tool, account, now + min(5, timeout), cancel)
        finally:
            with _lock:
                _active.discard(key)
        if state == 'cancelled' or cancel is not None and cancel.is_set():
            return fail('CANCELLED')
        if tool == EXPIRY_TOOL:
            match = _EXPIRY_RESULT.fullmatch(state)
            if match:
                return {'claim_id': claim, 'status': 'succeeded', 'exit_code': 0, 'stderr': '',
                        'error_code': None, 'stdout': json.dumps({'state': 'verified', 'healthy': True,
                                                               'not_after_unix': int(match[1])})}
            if state not in ('timeout', 'address_mismatch', 'tls_error', 'unreachable'):
                return fail('UNAVAILABLE')
        if state not in ('resolved', 'connected', 'verified', 'timeout', 'address_mismatch',
                         'tls_error', 'unreachable', 'invalid_response') and not re.fullmatch('http_[2-5][0-9]{2}', state):
            return fail('UNAVAILABLE')
        healthy = state in ('resolved', 'connected', 'verified') or state.startswith('http_2')
        return {'claim_id': claim, 'status': 'succeeded', 'exit_code': 0, 'stderr': '', 'error_code': None,
                'stdout': json.dumps({'state': state, 'healthy': healthy})}
    except Exception:
        return fail('UNAVAILABLE')


if __name__ == '__main__':
    try:
        print(_worker(*json.loads(sys.stdin.buffer.read(4096))))
    except ssl.SSLError:
        print('tls_error')
    except TimeoutError:
        print('timeout')
    except OSError:
        print('unreachable')

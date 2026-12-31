"""Native Linux Agent only. No CLI, forwarded URL, raw inspect or socket delegation."""
import http.client
import json
import os
import re
import socket
import stat
import struct
import sys
import threading
import time

from . import readonly
from ._stream.scrubbing import redact_text

PROGRAM = '__builtin_docker_read__'
TOOLS = ('docker_list', 'docker_status', 'docker_inspect', 'docker_stats', 'docker_logs')
_ID = re.compile('[0-9a-f]{64}')
_SOCKET = '/run/docker.sock'
_LIMIT = 512 * 1024


class Denied(Exception):
    pass


def parse_policy(raw, allowed):
    # account -> full immutable container ID -> 'metadata' or 'logs' (includes metadata)
    if not isinstance(raw, dict):
        raise ValueError('invalid docker_read')
    for user, grants in raw.items():
        if (user not in allowed or not isinstance(user, str) or user in ('', 'root')
                or not isinstance(grants, dict) or not 1 <= len(grants) <= 16):
            raise ValueError('invalid docker_read account or grant count')
        for cid, level in grants.items():
            if not isinstance(cid, str) or not _ID.fullmatch(cid) or level not in ('metadata', 'logs'):
                raise ValueError('invalid docker_read grant')
    return raw


def _authorize(task, allowed, controller, policy):
    user, tool, params = task.get('run_as'), task.get('tool'), task.get('params')
    users = task.get('execution_users')
    if (not policy or not isinstance(controller, dict) or controller.get('trust') != 'own'
            or task.get('kind') != 'readonly' or tool not in TOOLS
            or task.get('program') != PROGRAM or task.get('args') != []
            or not isinstance(users, list) or not isinstance(user, str) or user not in users
            or not isinstance(params, dict) or task.get('_credential_literals')
            or task.get('credential_refs') or task.get('credentials')):
        raise Denied('NOT_AUTHORIZED')
    grants = parse_policy(policy, allowed).get(user)
    if not grants:
        raise Denied('NOT_AUTHORIZED')
    cid = params.get('id')
    if tool == 'docker_list':
        if params:
            raise Denied('PARAMS')
    elif not isinstance(cid, str) or cid not in grants:
        raise Denied('NOT_AUTHORIZED')
    elif tool == 'docker_logs':
        if grants[cid] != 'logs':
            raise Denied('NOT_AUTHORIZED')
        tail = params.get('tail', 50)
        if set(params) - {'id', 'tail'} or type(tail) is not int or not 1 <= tail <= 200:
            raise Denied('PARAMS')
    elif set(params) != {'id'}:
        raise Denied('PARAMS')
    return grants


def _local_identity(user):
    if sys.platform != 'linux' or os.geteuid() != 0 or any(os.path.exists(p) for p in
            ('/.dockerenv', '/run/.containerenv')):
        raise Denied('UNAVAILABLE')
    import pwd
    account = pwd.getpwnam(user)
    directory, sock = os.lstat('/run'), os.lstat(_SOCKET)
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid or directory.st_mode & 0o022
            or not stat.S_ISSOCK(sock.st_mode) or sock.st_uid or sock.st_mode & 0o002
            or not account.pw_uid or sock.st_gid in os.getgrouplist(user, account.pw_gid)):
        raise Denied('UNSAFE_IDENTITY_OR_SOCKET')


def _stop(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _check(deadline, cancel):
    if cancel is not None and cancel.is_set():
        raise Denied('CANCELLED')
    if time.monotonic() >= deadline:
        raise Denied('TIMEOUT')


def _get(cid, operation, tail, deadline, cancel):
    # GET only. Never enumerate all containers. Docker Engine API 1.44+.
    suffix = {'inspect': 'json', 'stats': 'stats?stream=false&one-shot=true',
              'logs': 'logs?stdout=true&stderr=true&follow=false&tail=%d' % tail}[operation]
    if not _ID.fullmatch(cid):
        raise Denied('PARAMS')
    path = '/v1.44/containers/' + cid + '/' + suffix
    _check(deadline, cancel)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(max(0.001, deadline - time.monotonic()))
        sock.connect(_SOCKET)
        _, uid, _ = struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != 0:
            raise Denied('UNTRUSTED_PEER')
        # A per-recv timeout alone cannot bound a trickling response.
        timer = threading.Timer(max(0, deadline - time.monotonic()), _stop, (sock,))
        timer.daemon = True
        timer.start()
        try:
            sock.sendall(('GET ' + path + ' HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n').encode('ascii'))
            with http.client.HTTPResponse(sock) as response:
                response.begin()
                if response.status == 404 and operation == 'inspect':
                    raise Denied('NOT_FOUND')
                if response.status != 200:
                    raise Denied('ENGINE_ERROR')
                expected = response.length
                data = response.read(_LIMIT + 1)
                _check(deadline, cancel)
                if len(data) > _LIMIT or expected is not None and expected != len(data):
                    raise Denied('RESPONSE_SIZE')
                return data
        finally:
            timer.cancel()


def _number(value):
    if type(value) is not int or not 0 <= value < 2 ** 64:
        raise Denied('INVALID_RESPONSE')
    return value


def _metadata(cid, info, detail):
    if info['Id'] != cid:
        raise Denied('ID_MISMATCH')
    state = info['State']
    status = state['Status']
    health = state.get('Health', {}).get('Status')
    if (status not in ('created', 'running', 'paused', 'restarting', 'removing', 'exited', 'dead')
            or health not in (None, 'none', 'starting', 'healthy', 'unhealthy')):
        raise Denied('INVALID_RESPONSE')
    result = {'id': cid, 'status': status, 'health': health}
    if detail:
        image = info['Image']
        if not re.fullmatch('sha256:[a-f0-9]{64}', image) or type(state['OOMKilled']) is not bool:
            raise Denied('INVALID_RESPONSE')
        result.update(image_id=image, oom_killed=state['OOMKilled'], exit_code=_number(state['ExitCode']),
                      restarts=_number(info['RestartCount']))
    return result


def _logs(raw, tty, literals):
    if type(tty) is not bool:
        raise Denied('INVALID_RESPONSE')
    if not tty:
        # Docker multiplex headers are not log text. Join fragments before masking.
        pos, decoded = 0, bytearray()
        while pos < len(raw):
            header = raw[pos:pos + 8]
            if len(header) != 8 or header[:4] not in (b'\x01\0\0\0', b'\x02\0\0\0'):
                raise Denied('INVALID_FRAME')
            size = int.from_bytes(header[4:], 'big')
            pos += 8
            if size > len(raw) - pos:
                raise Denied('INVALID_FRAME')
            decoded.extend(raw[pos:pos + size])
            pos += size
        raw = decoded
    if len(raw) > 32768:
        raise Denied('RESPONSE_SIZE')
    text = raw.decode('utf-8', 'strict')
    if any(len(line) > 4096 for line in text.split('\n')) or re.search(r'[\x00-\x08\x0b-\x1f\x7f-\x9f]', text):
        raise Denied('UNSAFE_LOG')
    if re.search(r'PRIVATE KEY|^[A-Za-z0-9+/]{48,}={0,2}\s*$', text, re.M):
        raise Denied('UNSAFE_LOG')
    return redact_text(readonly.redact(text, literals), literals)


def execute(task, allowed, controller, policy, cancel, credentials):
    claim = task.get('claim_id')
    try:
        grants = _authorize(task, allowed, controller, policy)
        timeout = task.get('timeout_seconds', 10)
        if type(timeout) is not int or not 1 <= timeout <= 3600:
            raise Denied('PARAMS')
        deadline = time.monotonic() + min(timeout, 10)
        _check(deadline, cancel)
        _local_identity(task['run_as'])
        tool, params = task['tool'], task['params']
        rows = []
        for cid in (sorted(grants) if tool == 'docker_list' else [params['id']]):
            try:
                info = json.loads(_get(cid, 'inspect', 0, deadline, cancel))
            except Denied as exc:
                if tool == 'docker_list' and str(exc) == 'NOT_FOUND':
                    continue
                raise
            row = _metadata(cid, info, tool == 'docker_inspect')
            if tool == 'docker_stats':
                stats = json.loads(_get(cid, 'stats', 0, deadline, cancel))
                if stats['id'] != cid:
                    raise Denied('ID_MISMATCH')
                row.update(cpu_total_ns=_number(stats['cpu_stats']['cpu_usage']['total_usage']),
                           memory_bytes=_number(stats['memory_stats']['usage']),
                           memory_limit_bytes=_number(stats['memory_stats']['limit']))
            elif tool == 'docker_logs':
                literals = list(credentials.literals()) if credentials is not None else []
                raw = _get(cid, 'logs', params.get('tail', 50), deadline, cancel)
                # Unlike stats, a logs response does not carry a container ID.
                # If the original was removed and a same-name alias took over,
                # do not return the bytes from the intervening request.
                after = json.loads(_get(cid, 'inspect', 0, deadline, cancel))
                _metadata(cid, after, False)
                row['logs'] = _logs(raw.replace(b'\r\n', b'\n') if info['Config']['Tty'] is True else raw,
                                    info['Config']['Tty'], literals)
            rows.append(row)
        output = json.dumps(rows if tool == 'docker_list' else rows[0], ensure_ascii=False)
        if len(output.encode()) > 49152:
            raise Denied('RESPONSE_SIZE')
        _check(deadline, cancel)
        return {'claim_id': claim, 'status': 'succeeded', 'exit_code': 0, 'stdout': output,
                'stderr': '', 'error_code': None}
    except Denied as exc:
        return readonly._failed(claim, 'DOCKER_' + str(exc))
    except Exception:
        # Never include daemon bodies, log fragments, account or socket errors.
        return readonly._failed(claim, 'DOCKER_READ_FAILED')

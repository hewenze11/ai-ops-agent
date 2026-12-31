"""Host-owned opt-in for patching a single-purpose, root-owned Nginx snippet.

This is not a general root file writer. Both snapshots must parse as a small
set of numeric Nginx directives; the local operator controls where it is included.
"""
from contextlib import ExitStack, contextmanager
import hashlib
import os
import re
import secrets
import stat

from . import changes

_PATH = re.compile(r'/etc/nginx/conf\.d/[a-zA-Z0-9_-]+\.conf', re.ASCII)
_RULES = {
    'client_max_body_size': (r'[mM]', 1, 1024),
    'client_body_timeout': (r's', 1, 300),
    'client_header_timeout': (r's', 1, 300),
    'send_timeout': (r's', 1, 300),
}
_LIMIT = 4096


def parse_policy(value, allowed_users):
    if (not isinstance(value, dict) or len(value) > 16
            or any(not isinstance(path, str) or not _PATH.fullmatch(path)
                   or not isinstance(user, str) or not user or user not in allowed_users
                   for path, user in value.items())):
        raise ValueError('scoped_nginx_patches must map exact /etc/nginx/conf.d/*.conf paths to allowed users')
    return dict(value)


def _reject(code):
    raise changes.Rejected('SCOPED_PATCH_' + code)


def _validate_content(data):
    if not 0 < len(data) <= _LIMIT:
        _reject('CONTENT')
    seen = set()
    for line in data.split(b'\n'):
        if not line.strip(b' \t'):
            continue
        try:
            text = line.decode('ascii')
        except UnicodeDecodeError:
            _reject('CONTENT')
        match = re.fullmatch(r'[ \t]*([a-z_]+)[ \t]+([1-9][0-9]{0,3})([mMs]);[ \t]*', text)
        if not match:
            _reject('CONTENT')
        key, value, suffix = match.groups()
        if key not in _RULES or key in seen:
            _reject('CONTENT')
        unit, low, high = _RULES[key]
        if not re.fullmatch(unit, suffix) or not low <= int(value) <= high:
            _reject('CONTENT')
        seen.add(key)
    if not seen:
        _reject('CONTENT')
    return seen


def _stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


@contextmanager
def _target(path):
    with ExitStack() as stack:
        flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
        parent = os.open('/', flags)
        stack.callback(os.close, parent)
        for part in path.split('/')[1:-1]:
            st = os.fstat(parent)
            if st.st_uid != 0 or st.st_mode & 0o022:
                _reject('UNTRUSTED_DIRECTORY')
            parent = os.open(part, flags, dir_fd=parent)
            stack.callback(os.close, parent)
        st = os.fstat(parent)
        if st.st_uid != 0 or st.st_mode & 0o022:
            _reject('UNTRUSTED_DIRECTORY')
        name = path.rsplit('/', 1)[1]
        # O_NONBLOCK prevents a substituted FIFO from hanging before fstat.
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, 'rb') as source:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1
                    or st.st_mode & 0o7111 or st.st_mode & 0o022 or st.st_size > _LIMIT
                    or os.listxattr(fd)):
                _reject('UNSUPPORTED_TARGET')
            data = source.read(_LIMIT + 1)
            if _stamp(os.fstat(fd)) != _stamp(st):
                _reject('TARGET_CHANGED')
            yield parent, name, st, data


def _replace(parent, name, st, data, cancelled):
    # Serialize the final stamp check + rename across cooperating Agent writers.
    # The descriptor belongs to _target and releases the lock on close.
    import fcntl
    fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
    temp = '.aiops-scoped-' + secrets.token_hex(16)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, 'wb') as target:
            target.write(data)
            target.flush()
            os.fchown(target.fileno(), st.st_uid, st.st_gid)
            os.fchmod(target.fileno(), stat.S_IMODE(st.st_mode))
            if os.listxattr(target.fileno()):
                _reject('UNSUPPORTED_METADATA')
            os.fsync(target.fileno())
        if cancelled is not None and cancelled.is_set():
            _reject('CANCELLED')
        if _stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) != _stamp(st):
            _reject('TARGET_CHANGED')
        os.replace(temp, name, src_dir_fd=parent, dst_dir_fd=parent)
        temp = None
        try:
            os.fsync(parent)
        except OSError:
            # The new bytes are already visible. Do not claim the write was
            # rejected or automatically retry on an uncertain durability result.
            return False
        return True
    finally:
        if temp is not None:
            os.unlink(temp, dir_fd=parent)


def apply(params, *, preview, cancelled=None):
    path = params['path']
    if not _PATH.fullmatch(path) or not hasattr(os, 'geteuid') or os.geteuid() != 0:
        _reject('UNAVAILABLE')
    with _target(path) as (parent, name, st, before):
        directives = _validate_content(before)
        base = hashlib.sha256(before).hexdigest()
        if base != params['base_sha256']:
            raise changes.Rejected('PATCH_BASE_MISMATCH')
        original = before.decode('ascii')
        revised = changes._apply_text(original, params['edits'])
        after = revised.encode('utf-8')
        if _validate_content(after) != directives:
            _reject('DIRECTIVE_SET_CHANGED')
        if after == before:
            raise changes.Rejected('PATCH_NO_CHANGE')
        digest = hashlib.sha256(after).hexdigest()
        if preview:
            diff, added, removed = changes._diff(path, original, revised)
            return {'path': path, 'base_sha256': base, 'result_sha256': digest,
                    'diff': diff, 'added': added, 'removed': removed,
                    'file_mode': '%04o' % stat.S_IMODE(st.st_mode),
                    'file_size': len(before), 'truncated': False}
        durable = _replace(parent, name, st, after, cancelled)
        return {'status': 'succeeded' if durable else 'failed', 'exit_code': 0 if durable else None,
                'error_code': None if durable else 'SCOPED_PATCH_DURABILITY_UNKNOWN',
                'output': f'installed {path}: {base} -> {digest}' + ('' if durable else ' (directory sync failed)')}

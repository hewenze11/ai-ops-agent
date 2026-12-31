"""Change-set execution, endpoint side (gate 3).

A `kind=change` task carries an expanded change set: typed actions already
turned into program+argv by the control plane. This module re-checks the three
things that matter at the last mile:

1. The action kind still exists in *this* build's table (a table version skew
   must not run an action the Agent does not understand).
2. The expanded program+argv matches what the local table would produce for
   those params. If they differ, the payload was tampered with or the tables
   drifted — refuse either way.
3. The approval hash still matches. A human approved a specific payload; if it
   changed after approval, it no longer has that consent (§39.3).

No shell is used except for the `shell.run` action, which by construction is
human-approval-only and never reachable unattended.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import posixpath
import re
import subprocess
import sys

from .output import Spool

# Mirrors ai_ops/actions.py. Only the parts the endpoint needs to re-derive argv.
UNIT = r'^[A-Za-z0-9@._:-]{1,128}$'
ABS_PATH = r'^/[^\x00\n\r]{0,1023}$'


MAX_EDITS = 20
MAX_EDIT_BYTES = 256 * 1024
MAX_PATCH_BYTES = 8 * 1024 * 1024
# Where the content a patch replaced is kept, so a bad write has a way back.
BACKUP_ROOT = os.environ.get('AI_OPS_BACKUP_DIR', '/var/lib/ai-ops-agent/backups/files')
SHA256 = r'^[0-9a-f]{64}$'
# Same shape the control plane accepts: time, hash prefix, original file name.
# Anything with a slash or a traversal cannot be a backup this platform wrote.
BACKUP_ID = re.compile(r'^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}-[A-Za-z0-9._-]{1,128}$')


class Rejected(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _match(pattern, value, field):
    if not isinstance(value, str) or '\x00' in value or not re.match(pattern, value):
        raise Rejected('ACTION_PARAM_INVALID:' + field)
    return value


BASELINE_DENY_PATHS = (
    '/etc/shadow', '/etc/shadow-', '/etc/gshadow', '/etc/sudoers', '/etc/sudoers.d',
    '/root', '/boot', '/etc/ssh/ssh_host_', '/var/lib/ai-ops', '/etc/ai-ops-agent',
)


def _path(value, field):
    _match(ABS_PATH, value, field)
    if '..' in value.split('/'):
        raise Rejected('ACTION_PARAM_INVALID:' + field)
    for denied in BASELINE_DENY_PATHS:
        if value == denied or value.startswith(denied.rstrip('/') + '/'):
            raise Rejected('ACTION_PATH_DENIED:' + field)
    return value


def _int(value, field):
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 365:
        raise Rejected('ACTION_PARAM_INVALID:' + field)
    return value


def _text(value, field):
    if not isinstance(value, str) or not value or '\x00' in value:
        raise Rejected('ACTION_PARAM_INVALID:' + field)
    return value


def _sha256(value, field):
    if not isinstance(value, str) or not re.match(SHA256, value):
        raise Rejected('ACTION_PARAM_INVALID:' + field)
    return value


def _edits(value, field):
    """Shape only; context existence and uniqueness are decided on the file."""
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_EDITS:
        raise Rejected('ACTION_PARAM_INVALID:' + field)
    clean = []
    for index, item in enumerate(value):
        label = '%s[%d]' % (field, index)
        if not isinstance(item, dict) or set(item) != {'old_text', 'new_text'}:
            raise Rejected('ACTION_PARAM_INVALID:' + label)
        old, new = item['old_text'], item['new_text']
        if not isinstance(old, str) or not isinstance(new, str):
            raise Rejected('ACTION_PARAM_INVALID:' + label)
        if not old or '\x00' in old or '\x00' in new:
            raise Rejected('ACTION_PARAM_INVALID:' + label)
        if len(old.encode()) > MAX_EDIT_BYTES or len(new.encode()) > MAX_EDIT_BYTES:
            raise Rejected('ACTION_PARAM_INVALID:' + label)
        clean.append({'old_text': old, 'new_text': new})
    return clean


BUILDERS = {
    'service.restart': ('/usr/bin/systemctl', lambda p: ['restart', _match(UNIT, p['unit'], 'unit')]),
    'service.reload': ('/usr/bin/systemctl', lambda p: ['reload', _match(UNIT, p['unit'], 'unit')]),
    'service.start': ('/usr/bin/systemctl', lambda p: ['start', _match(UNIT, p['unit'], 'unit')]),
    'service.stop': ('/usr/bin/systemctl', lambda p: ['stop', _match(UNIT, p['unit'], 'unit')]),
    'file.write': ('__builtin_write__', lambda p: [_path(p['path'], 'path')]),
    'file.append': ('__builtin_append__', lambda p: [_path(p['path'], 'path')]),
    'file.patch': ('__builtin_patch__', lambda p: [_path(p['path'], 'path')]),
    'file.restore': ('__builtin_restore__', lambda p: [_path(p['path'], 'path')]),
    'log.rotate': ('/usr/bin/truncate', lambda p: ['-s', '0', _path(p['path'], 'path')]),
    'disk.clean_temp': ('/usr/bin/find', lambda p: [_path(p['path'], 'path'), '-maxdepth', '1', '-type', 'f',
                                                   '-mtime', '+' + str(_int(p['days'], 'days')), '-delete']),
    'k8s.rollout_restart': ('/usr/bin/kubectl', lambda p: ['rollout', 'restart',
        _match(r'^(deployment|statefulset|daemonset)$', p['kind'], 'kind') + '/' +
        _match(r'^[a-z0-9]([a-z0-9.-]{0,251})$', p['name'], 'name'), '-n',
        _match(r'^[a-z0-9]([a-z0-9.-]{0,251})$', p['namespace'], 'namespace')]),
    'shell.run': ('/bin/sh', lambda p: ['-c', _text(p['command'], 'command')]),
}

# Actions that must never be auto-approved. The control plane enforces this in
# decide(); repeating it here means a compromised control plane cannot slip one
# through by simply marking it auto_approvable.
NEVER_AUTO = frozenset({'shell.run', 'file.write', 'file.append', 'file.patch',
                        'file.restore', 'service.start', 'service.stop'})


def payload_hash(asset_id, run_as, steps):
    # params MUST be part of the hash. For file.write the content lives only in
    # params (the argv is just the path), so a hash without params would let a
    # tampered body pass as "approved" — caught on a real host, 2026-10-22.
    material = {'asset_id': asset_id, 'run_as': run_as,
                'steps': [[s['action'], s['program'], s['args'], s['identity'], s.get('params')]
                          for s in steps]}
    blob = json.dumps(material, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
    return hashlib.sha256(blob.encode()).hexdigest()


def validate(task):
    steps = task.get('steps')
    if not isinstance(steps, list) or not 1 <= len(steps) <= 10:
        raise Rejected('CHANGE_SET_SIZE')
    for step in steps:
        if not isinstance(step, dict):
            raise Rejected('CHANGE_SET_SHAPE')
        action = step.get('action')
        if action not in BUILDERS:
            raise Rejected('ACTION_UNKNOWN:' + str(action)[:64])
        program, build = BUILDERS[action]
        params = step.get('params') or {}
        if not isinstance(params, dict):
            raise Rejected('ACTION_PARAMS_INVALID')
        argv = build(params)
        programs = (program,)
        if 'verification' in params:
            if action not in ('file.write', 'file.patch', 'file.append', 'service.restart', 'service.reload'):
                raise Rejected('VERIFIED_CHANGE_ACTION_UNSUPPORTED')
            verification = params.get('verification')
            if (not isinstance(verification, dict)
                    or set(verification) != {'endpoint', 'policy_sha256', 'rollback'}
                    or not isinstance(verification.get('endpoint'), str)
                    or not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', verification['endpoint'])
                    or verification.get('rollback') not in ('manual', 'restore_base')):
                raise Rejected('VERIFICATION_INVALID')
            _sha256(verification.get('policy_sha256'), 'policy_sha256')
            if action.startswith('service.'):
                if verification['rollback'] != 'manual':
                    raise Rejected('VERIFIED_SERVICE_ROLLBACK_MANUAL_ONLY')
                programs = ('__verified_service_v1__',)
            else:
                if action == 'file.write' and params.get('base_sha256') is None:
                    raise Rejected('VERIFIED_FILE_REQUIRES_EXISTING')
                # The old scoped Nginx program name is still accepted from an
                # existing approval; every new verified file change uses the
                # general name and is routed by the target it names.
                programs = ('__verified_file_v1__', '__verified_patch_v1__') if action == 'file.patch' \
                    else ('__verified_file_v1__',)
        # Re-derive independently instead of trusting the wire.
        if step.get('program') not in programs or step.get('args') != argv:
            raise Rejected('ACTION_EXPANSION_MISMATCH:' + action)
        if action == 'file.patch':
            # The argv only names the path; the rest of the instruction lives in
            # params, so it is checked here rather than trusting the builder.
            _sha256(params.get('base_sha256'), 'base_sha256')
            _edits(params.get('edits'), 'edits')
        if action == 'file.restore':
            _sha256(params.get('base_sha256'), 'base_sha256')
            _sha256(params.get('backup_sha256'), 'backup_sha256')
            _match(BACKUP_ID, params.get('backup_id'), 'backup_id')
        if action == 'file.write' and params.get('base_sha256') is not None:
            _sha256(params['base_sha256'], 'base_sha256')
        if action == 'file.append':
            _sha256(params.get('base_sha256'), 'base_sha256')
        if (not os.path.isabs(program) and not program.startswith('__builtin')
                and program not in ('__verified_patch_v1__', '__verified_file_v1__', '__verified_service_v1__')):
            raise Rejected('ACTION_PROGRAM_NOT_ABSOLUTE')
    # The approval must cover exactly this payload.
    expected = payload_hash(task.get('asset_id'), task.get('run_as'), steps)
    approved = (task.get('approval') or {}).get('payload_sha256')
    if not approved or not isinstance(approved, str) or approved != expected:
        raise Rejected('APPROVAL_HASH_MISMATCH')
    return steps


def execute(task, allowed_users, cancel_event=None, output_dir=None, credentials=None, controller=None,
            scoped_nginx_patches=None, health_checks=None):
    claim_id = task.get('claim_id')
    run_as = task.get('run_as')
    if run_as not in (task.get('execution_users') or []) or run_as not in allowed_users:
        return _failed(claim_id, 'USER_NOT_ALLOWED')
    try:
        import pwd
        account = pwd.getpwnam(run_as)
    except (ImportError, KeyError):
        return _failed(claim_id, 'USER_NOT_FOUND')
    # Switching identity needs root. Running the step as whoever owns the
    # daemon while the receipt says run_as would be a lie about who touched the
    # file, so it is refused instead of quietly degraded.
    if _euid() is not None and _euid() != 0 and account.pw_uid != _euid():
        return _failed(claim_id, 'USER_SWITCH_UNAVAILABLE')
    identity = {}
    if _euid() == 0:
        identity = {'user': account.pw_uid, 'group': account.pw_gid,
                    'extra_groups': os.getgrouplist(run_as, account.pw_gid), 'umask': 0o077}
    try:
        steps = validate(task)
    except Rejected as error:
        return _failed(claim_id, 'ACTION_REJECTED:' + error.code)
    scoped = scoped_nginx_patches or {}
    # Canonical aliases must not fall through to the ordinary writer.
    protected = [step for step in steps if step['action'].startswith('file.')
                 and posixpath.normpath('/' + step['params']['path'].lstrip('/')) in scoped]
    if protected:
        step = protected[0]
        path = step['params']['path']
        if (len(steps) != 1 or step['action'] != 'file.patch' or scoped.get(path) != run_as
                or account.pw_uid == 0 or _euid() != 0 or not controller
                or controller.get('trust') != 'own'):
            return _failed(claim_id, 'SCOPED_PATCH_NOT_AUTHORIZED')
        if cancel_event is not None and cancel_event.is_set():
            return _failed(claim_id, 'SCOPED_PATCH_CANCELLED')
        if step['program'] in ('__verified_patch_v1__', '__verified_file_v1__'):
            from . import verified_patch
            return verified_patch.execute(task, output_dir, allowed_users, controller, health_checks, cancel_event)
        # Never inject credentials or fall back to the ordinary writer here.
        from . import scoped_patch
        try:
            result = scoped_patch.apply(step['params'], preview=task.get('preview') is True,
                                        cancelled=cancel_event)
        except Rejected as error:
            return _failed(claim_id, error.code)
        except (OSError, UnicodeError):
            return _failed(claim_id, 'SCOPED_PATCH_IO')
        if task.get('preview') is True:
            return {'claim_id': claim_id, 'status': 'succeeded', 'exit_code': 0,
                    'stdout': '', 'stderr': '', 'previews': [dict(result, step_index=1)]}
        return {'claim_id': claim_id, 'status': result['status'], 'exit_code': result['exit_code'],
                'error_code': result['error_code'], 'stdout': result['output'], 'stderr': '',
                'change_report': [dict(result, step=1, action='file.patch')]}
    if any(s['program'] == '__verified_file_v1__' for s in steps):
        if any(s['program'] != '__verified_file_v1__' for s in steps):
            return _failed(claim_id, 'VERIFIED_CHANGE_MUST_BE_SINGLE')
        from . import verified_file
        return verified_file.execute(task, output_dir, allowed_users, controller, health_checks,
                                     cancel_event, identity=identity, env=None)
    if any(s['program'] == '__verified_service_v1__' for s in steps):
        if len(steps) != 1 or steps[0]['program'] != '__verified_service_v1__':
            return _failed(claim_id, 'VERIFIED_CHANGE_MUST_BE_SINGLE')
        from . import verified_service
        return verified_service.execute(task, output_dir, allowed_users, controller, health_checks,
                                        cancel_event, identity=identity, env=None)
    if any(s['program'] == '__verified_patch_v1__' for s in steps):
        return _failed(claim_id, 'VERIFIED_PATCH_REQUIRES_SCOPE')
    # Credential injection (§42.1 item 1): only the parameters this action table
    # declares as sinks get a value, and only if the local store agrees this
    # controller may see it. Everything else stays a literal placeholder, so a
    # prompt that puts cred:xxx somewhere clever injects nothing.
    literals = []
    if credentials is not None:
        controller_id = _controller_id(controller)
        try:
            steps = [dict(step, params=_inject(step, credentials, controller_id)) for step in steps]
        except CredentialError as error:
            return _failed(claim_id, 'ACTION_REJECTED:' + error.code)
        literals = list(credentials.literals())
    timeout = task.get('timeout_seconds', 120)
    if type(timeout) is not int or not 1 <= timeout <= 3600:
        return _failed(claim_id, 'INVALID_TIMEOUT')
    # Preview: report what the change would do, touch nothing. The human is
    # about to be asked "approve this diff", so the diff has to come from this
    # host, not from the model (docs/file-change-preview.md).
    if task.get('preview'):
        return _preview_run(claim_id, steps, identity)

    env = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
           'HOME': account.pw_dir, 'USER': run_as, 'LOGNAME': run_as, 'LANG': 'C.UTF-8'}
    reports, failed_at = [], None
    for index, step in enumerate(steps, 1):
        if cancel_event is not None and cancel_event.is_set():
            reports.append({'step': index, 'action': step['action'], 'status': 'cancelled',
                            'exit_code': None, 'output': ''})
            failed_at = index
            break
        if failed_at is not None:
            reports.append({'step': index, 'action': step['action'], 'status': 'skipped',
                            'exit_code': None, 'output': ''})
            continue
        try:
            report = _run_step(step, env, identity, timeout, output_dir, cancel_event)
        except OSError as error:
            report = {'status': 'failed', 'exit_code': None,
                      'output': 'exec failed: ' + type(error).__name__, 'error_code': 'ACTION_EXEC_FAILED'}
        except Rejected as error:
            report = {'status': 'failed', 'exit_code': None,
                      'output': '', 'error_code': error.code}
        report.update({'step': index, 'action': step['action']})
        reports.append(report)
        if report['status'] != 'succeeded':
            failed_at = index

    overall = 'succeeded' if failed_at is None else (
        'cancelled' if reports[failed_at - 1]['status'] == 'cancelled' else 'failed')
    body = '\n'.join('[%d] %s %s: %s' % (r['step'], r['action'], r['status'],
                                         _mask((r.get('output') or '').strip()[:2000], literals))
                     for r in reports)
    return {'claim_id': claim_id, 'status': overall,
            'exit_code': 0 if overall == 'succeeded' else (reports[-1].get('exit_code') or 1),
            # The receipt is redacted by the caller's normal pipeline, but see
            # §43.3: it is masked here too because actions print environment
            # and connection strings.
            'stdout': body, 'stderr': '',
            'error_code': None if overall == 'succeeded' else 'ACTION_STEP_FAILED',
            'output_truncated': False,
            'change_report': reports}


def _run_step(step, env, identity, timeout, output_dir, cancel_event):
    action, params = step['action'], step['params']
    # Re-check the injected value: injection puts plaintext into params, so the
    # argv rebuilt for the wire must be rebuilt from the same params, not from
    # whatever the control plane claimed.
    rebuilt = BUILDERS.get(action)
    if rebuilt is not None:
        step = dict(step, args=rebuilt[1](params))
    if action == 'file.write':
        return _write(params['path'], params['content'], params.get('base_sha256'),
                      identity, env)
    if action == 'file.append':
        return _append(params['path'], params['line'], params['base_sha256'], identity, env)
    if action == 'file.patch':
        return _patch(params['path'], params['base_sha256'], params['edits'], identity, env)
    if action == 'file.restore':
        return _restore(params['path'], params['base_sha256'],
                        params['backup_id'], params['backup_sha256'], identity, env)
    proc = subprocess.run([step['program']] + step['args'], cwd='/', env=env,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout, start_new_session=True, **identity)
    text = (proc.stdout + proc.stderr)[:65536].decode('utf-8', 'replace')
    return {'status': 'succeeded' if proc.returncode == 0 else 'failed',
            'exit_code': proc.returncode, 'output': text}


def _euid():
    return os.geteuid() if hasattr(os, 'geteuid') else None


def _write_identity(run_identity):
    """(uid, gid) the write must land as, or None when that is this process.

    A file written "as run_as" while the agent runs as root would come out
    owned by root and would have skipped permissions the account does not
    have: the receipt would name a user that had nothing to do with the write.
    So the rename — the one step that makes new content visible — is handed to
    a child process running as that account.
    """
    if not run_identity or run_identity.get('user') is None:
        return None
    if run_identity['user'] == _euid():
        return None
    return run_identity['user'], run_identity['group']


def _check_owner(path, uid):
    """Refuse to replace a file the target account does not own.

    Renaming over a root-owned file as an unprivileged account would hand that
    account a file it could not otherwise touch, so it is refused instead.
    """
    if uid == 0:
        return
    try:
        owner = os.stat(path).st_uid
    except FileNotFoundError:
        return
    if owner != uid:
        raise Rejected('WRITE_IDENTITY_OWNER_MISMATCH')


def _owner_gate(path, run_identity):
    """Same refusal as the write, raised during preview so it is not approved."""
    who = _write_identity(run_identity)
    if who is not None:
        _check_owner(path, who[0])


_RENAME = ('import os, sys\n'
           'try:\n'
           '    os.replace(sys.argv[1], sys.argv[2])\n'
           'except OSError as error:\n'
           '    sys.stderr.write(type(error).__name__)\n'
           '    sys.exit(1)\n')


def _replace(path, temporary, run_identity, env):
    """Move the new bytes into place, under the identity that was approved.

    The temp file was written by this process; only the rename runs as the
    target account, which is what decides whether that account may put a file
    here at all (directory write permission) and who ends up owning it.
    """
    who = _write_identity(run_identity)
    if who is None:
        os.replace(temporary, path)
        return
    uid, gid = who
    _check_owner(path, uid)
    try:
        # Owned by the account that renames it, or the file it produces would
        # still belong to us.
        os.chown(temporary, uid, gid)
    except OSError:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise Rejected('WRITE_IDENTITY_OWNER_MISMATCH')
    try:
        proc = subprocess.run([sys.executable, '-c', _RENAME, temporary, path],
                              cwd='/', env=env or {}, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=30, **run_identity)
    except OSError:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise Rejected('WRITE_IDENTITY_UNAVAILABLE')
    if proc.returncode != 0:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise Rejected('WRITE_IDENTITY_UNAVAILABLE')


def _atomic_write(path, content, mode='w'):
    """Write via a sibling temp file + rename so a half-written config is never
    live, and keep the original permissions."""
    directory = os.path.dirname(path) or '/'
    stamp = '.aiops-%d.tmp' % os.getpid()
    temporary = os.path.join(directory, stamp)
    try:
        existing = os.stat(path)
        os.chmod(temporary, existing.st_mode & 0o7777) if os.path.exists(temporary) else None
    except FileNotFoundError:
        pass
    with open(temporary, mode, encoding='utf-8') as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.stat(path)
        os.chmod(temporary, os.stat(path).st_mode & 0o7777)
    except FileNotFoundError:
        os.chmod(temporary, 0o644)
    os.replace(temporary, path)
    return {'status': 'succeeded', 'exit_code': 0, 'output': 'wrote %d bytes to %s' % (len(content), path)}


def _write(path, content, base_sha256=None, run_identity=None, env=None):
    """Replace a file's body, or create it when ``base_sha256`` is null.

    The base is what makes the write previewable: without it the model is
    asking to overwrite content nobody was shown, which is the whole failure
    this gate exists to stop. Null base means "this must be a new file" and is
    refused when the file turns out to exist.
    """
    try:
        payload = content.encode('utf-8')
    except UnicodeEncodeError:
        raise Rejected('PATCH_NOT_UTF8')
    if len(payload) > MAX_PATCH_BYTES:
        raise Rejected('PATCH_TARGET_TOO_LARGE')
    if os.path.islink(path):
        raise Rejected('PATCH_SYMLINK')
    if base_sha256 is None:
        if os.path.exists(path):
            raise Rejected('CREATE_TARGET_EXISTS')
        _owner_gate(path, run_identity)
        _atomic_write_bytes(path, payload, run_identity, env)
        return {'status': 'succeeded', 'exit_code': 0,
                'output': 'created %s: %d bytes; result %s'
                          % (path, len(payload), hashlib.sha256(payload).hexdigest()[:12])}
    data = _read_target(path)
    if hashlib.sha256(data).hexdigest() != base_sha256:
        raise Rejected('PATCH_BASE_MISMATCH')
    if payload == data:
        raise Rejected('PATCH_NO_CHANGE')
    backup = _backup_original(path, data)
    _atomic_write_bytes(path, payload, run_identity, env)
    return {'status': 'succeeded', 'exit_code': 0,
            'output': 'rewrote %s: %d -> %d bytes; base %s; result %s; backup %s'
                      % (path, len(data), len(payload), base_sha256[:12],
                         hashlib.sha256(payload).hexdigest()[:12], backup)}


def preview_write(params, run_identity=None):
    """What ``_write`` would do. Reads the file, writes nothing."""
    path, base = params['path'], params.get('base_sha256')
    try:
        payload = params['content'].encode('utf-8')
    except UnicodeEncodeError:
        raise Rejected('PATCH_NOT_UTF8')
    if len(payload) > MAX_PATCH_BYTES:
        raise Rejected('PATCH_TARGET_TOO_LARGE')
    if os.path.islink(path):
        raise Rejected('PATCH_SYMLINK')
    if base is None:
        if os.path.exists(path):
            raise Rejected('CREATE_TARGET_EXISTS')
        data, mode = b'', '0644'
    else:
        data = _read_target(path)
        _owner_gate(path, run_identity)
        if hashlib.sha256(data).hexdigest() != base:
            raise Rejected('PATCH_BASE_MISMATCH')
        mode = '%04o' % (os.stat(path).st_mode & 0o7777)
    if payload == data:
        raise Rejected('PATCH_NO_CHANGE')
    try:
        before = data.decode('utf-8')
        after = payload.decode('utf-8')
    except UnicodeDecodeError:
        raise Rejected('PATCH_NOT_UTF8')
    diff, added, removed = _diff(path, before, after)
    return {'path': path, 'base_sha256': base,
            'result_sha256': hashlib.sha256(payload).hexdigest(),
            'diff': diff, 'added': added, 'removed': removed,
            'file_mode': mode, 'file_size': len(data), 'truncated': False,
            'create': base is None}


def _read_target(path):
    """Read the file a patch is written against, refusing what we cannot judge.

    A symlink makes "this file" ambiguous: what gets replaced is the target of
    the link, which the approver never saw. Binary content cannot be reviewed
    as lines. Both are refused rather than guessed at.
    """
    if os.path.islink(path):
        raise Rejected('PATCH_SYMLINK')
    if not os.path.exists(path):
        raise Rejected('PATCH_TARGET_MISSING')
    if not os.path.isfile(path):
        raise Rejected('PATCH_TARGET_NOT_FILE')
    with open(path, 'rb') as handle:
        data = handle.read(MAX_PATCH_BYTES + 1)
    if len(data) > MAX_PATCH_BYTES:
        raise Rejected('PATCH_TARGET_TOO_LARGE')
    if b'\x00' in data:
        raise Rejected('PATCH_BINARY_FILE')
    return data


def _backup_original(path, data):
    """Keep what a patch replaces, so a bad write is recoverable.

    Named by time and content hash: two patches of the same file never collide,
    and the hash says which content this copy is.
    """
    import time as _time
    os.makedirs(BACKUP_ROOT, mode=0o700, exist_ok=True)
    stamp = _time.strftime('%Y%m%dT%H%M%SZ', _time.gmtime())
    name = '%s-%s-%s' % (stamp, hashlib.sha256(data).hexdigest()[:12],
                         os.path.basename(path) or 'file')
    target = os.path.join(BACKUP_ROOT, name)
    with open(target, 'wb') as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(target, 0o600)
    return target


def _atomic_write_bytes(path, payload, run_identity=None, env=None):
    """Same guarantee as _atomic_write, for content that must stay byte-exact.

    Text mode would translate newlines on write; a config file with CRLF would
    come back as LF and the diff would be a lie about what changed.
    """
    directory = os.path.dirname(path) or '/'
    temporary = os.path.join(directory, '.aiops-%d-%d.tmp' % (os.getpid(), len(payload)))
    with open(temporary, 'wb') as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.chmod(temporary, os.stat(path).st_mode & 0o7777)
    except FileNotFoundError:
        os.chmod(temporary, 0o644)
    _replace(path, temporary, run_identity, env)


def _apply_text(text, edits):
    """Apply each edit once, refusing missing or ambiguous context."""
    result = text
    for index, edit in enumerate(edits, 1):
        old, new = edit['old_text'], edit['new_text']
        count = result.count(old)
        if count == 0:
            raise Rejected('PATCH_CONTEXT_NOT_FOUND:%d' % index)
        if count > 1:
            raise Rejected('PATCH_CONTEXT_AMBIGUOUS:%d' % index)
        result = result.replace(old, new, 1)
    if result == text:
        raise Rejected('PATCH_NO_CHANGE')
    return result


def _diff(path, before, after):
    lines = list(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                      fromfile='a' + path, tofile='b' + path, n=3))
    added = sum(1 for line in lines if line.startswith('+') and not line.startswith('+++'))
    removed = sum(1 for line in lines if line.startswith('-') and not line.startswith('---'))
    return ''.join(lines), added, removed


def preview_patch(params, run_identity=None):
    """What ``_patch`` would do, as a diff. Reads the file, writes nothing."""
    path = params['path']
    data = _read_target(path)
    _owner_gate(path, run_identity)
    if hashlib.sha256(data).hexdigest() != params['base_sha256']:
        raise Rejected('PATCH_BASE_MISMATCH')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise Rejected('PATCH_NOT_UTF8')
    patched = _apply_text(text, params['edits'])
    diff, added, removed = _diff(path, text, patched)
    return {'path': path, 'base_sha256': params['base_sha256'],
            'result_sha256': hashlib.sha256(patched.encode('utf-8')).hexdigest(),
            'diff': diff, 'added': added, 'removed': removed,
            'file_mode': '%04o' % (os.stat(path).st_mode & 0o7777),
            'file_size': len(data), 'truncated': False}


def _preview_run(claim_id, steps, run_identity=None):
    """Report diffs for the file steps and ``previewed`` for everything else.

    Non-file steps are not run: a `service.reload` in the same change set
    depends on the edit that has not been approved yet.
    """
    previews, reports = [], []
    for index, step in enumerate(steps, 1):
        previewer = {'file.patch': preview_patch, 'file.restore': preview_restore,
                     'file.write': preview_write, 'file.append': preview_append}.get(step['action'])
        if previewer is None:
            reports.append({'step': index, 'action': step['action'], 'status': 'previewed',
                            'exit_code': None, 'output': 'not executed during preview'})
            continue
        try:
            preview = previewer(step['params'], run_identity)
        except Rejected as error:
            return {'claim_id': claim_id, 'status': 'failed', 'exit_code': None,
                    'stdout': '', 'stderr': '',
                    'error_code': ('PREVIEW_REJECTED:' + error.code)[:100],
                    'output_truncated': False, 'previews': [],
                    'change_report': reports + [{'step': index, 'action': step['action'],
                                                 'status': 'failed', 'exit_code': None,
                                                 'output': error.code}]}
        except OSError as error:
            return {'claim_id': claim_id, 'status': 'failed', 'exit_code': None,
                    'stdout': '', 'stderr': '',
                    'error_code': 'PREVIEW_OS_ERROR:' + type(error).__name__,
                    'output_truncated': False, 'previews': [],
                    'change_report': reports + [{'step': index, 'action': step['action'],
                                                 'status': 'failed', 'exit_code': None,
                                                 'output': type(error).__name__}]}
        preview['step_index'] = index
        previews.append(preview)
        reports.append({'step': index, 'action': step['action'], 'status': 'previewed',
                        'exit_code': None,
                        'output': 'diff +%d -%d' % (preview['added'], preview['removed'])})
    body = '\n'.join('[%d] %s %s: %s' % (r['step'], r['action'], r['status'], r['output'])
                     for r in reports)
    return {'claim_id': claim_id, 'status': 'succeeded', 'exit_code': 0,
            'stdout': body, 'stderr': '', 'error_code': None,
            'output_truncated': False, 'previews': previews, 'change_report': reports}


def _patch(path, base_sha256, edits, run_identity=None, env=None):
    """Replace named snippets, only on the content the approval was made for.

    Order matters and is deliberate:
      1. the file must still hash to what the human approved against, otherwise
         somebody else's change would be silently overwritten;
      2. every context must occur exactly once, otherwise "replace this" would
         land in a place the approver did not see;
      3. the original is copied aside before the atomic replace.
    """
    data = _read_target(path)
    actual = hashlib.sha256(data).hexdigest()
    if actual != base_sha256:
        raise Rejected('PATCH_BASE_MISMATCH')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise Rejected('PATCH_NOT_UTF8')
    result = _apply_text(text, edits)
    payload = result.encode('utf-8')
    backup = _backup_original(path, data)
    _atomic_write_bytes(path, payload, run_identity, env)
    result_sha256 = hashlib.sha256(payload).hexdigest()
    return {'status': 'succeeded', 'exit_code': 0,
            'output': 'patched %s: %d edit(s), %d -> %d bytes; base %s; result %s; backup %s'
                      % (path, len(edits), len(data), len(payload),
                         base_sha256[:12], result_sha256[:12], backup)}


def _backup_by_id(backup_id):
    """Find one backup this platform wrote, refusing anything else.

    The name carries the moment and the content hash, so a file dropped into
    the backup directory by hand cannot be passed off as one: the params carry
    the full hash and it is checked against the bytes.
    """
    if not isinstance(backup_id, str) or not BACKUP_ID.match(backup_id):
        raise Rejected('RESTORE_BACKUP_ID_INVALID')
    path = os.path.join(BACKUP_ROOT, backup_id)
    if os.path.islink(path):
        raise Rejected('RESTORE_BACKUP_SYMLINK')
    if not os.path.exists(path):
        raise Rejected('RESTORE_BACKUP_MISSING')
    if not os.path.isfile(path):
        raise Rejected('RESTORE_BACKUP_NOT_FILE')
    return path


def _restore_inputs(path, base_sha256, backup_id, backup_sha256):
    data = _read_target(path)
    if hashlib.sha256(data).hexdigest() != base_sha256:
        raise Rejected('PATCH_BASE_MISMATCH')
    backup = _backup_by_id(backup_id)
    with open(backup, 'rb') as handle:
        payload = handle.read(MAX_PATCH_BYTES + 1)
    if len(payload) > MAX_PATCH_BYTES:
        raise Rejected('PATCH_TARGET_TOO_LARGE')
    if b'\x00' in payload:
        raise Rejected('PATCH_BINARY_FILE')
    if hashlib.sha256(payload).hexdigest() != backup_sha256:
        raise Rejected('RESTORE_BACKUP_MISMATCH')
    if payload == data:
        raise Rejected('PATCH_NO_CHANGE')
    try:
        text, restored = data.decode('utf-8'), payload.decode('utf-8')
    except UnicodeDecodeError:
        raise Rejected('PATCH_NOT_UTF8')
    return data, text, payload, restored, backup


def preview_restore(params, run_identity=None):
    """What undoing to a backup would change, without changing it."""
    path = params['path']
    data, text, payload, restored, backup = _restore_inputs(
        path, params['base_sha256'], params['backup_id'], params['backup_sha256'])
    _owner_gate(path, run_identity)
    diff, added, removed = _diff(path, text, restored)
    return {'path': path, 'base_sha256': params['base_sha256'],
            'result_sha256': hashlib.sha256(payload).hexdigest(),
            'diff': diff, 'added': added, 'removed': removed,
            'file_mode': '%04o' % (os.stat(path).st_mode & 0o7777),
            'file_size': len(data), 'truncated': False, 'backup': backup}


def _restore(path, base_sha256, backup_id, backup_sha256, run_identity=None, env=None):
    """Put a backup back. The current content is backed up first, so undoing
    is itself undoable."""
    data, text, payload, restored, backup = _restore_inputs(
        path, base_sha256, backup_id, backup_sha256)
    keep = _backup_original(path, data)
    _atomic_write_bytes(path, payload, run_identity, env)
    return {'status': 'succeeded', 'exit_code': 0,
            'output': 'restored %s from %s: %d -> %d bytes; base %s; result %s; previous %s'
                      % (path, backup_id, len(data), len(payload), base_sha256[:12],
                         hashlib.sha256(payload).hexdigest()[:12], keep)}


def _append(path, line, base_sha256, run_identity=None, env=None):
    """Append one line, only to the content the approval was made against.

    An append that does not name its base would silently drop lines written by
    somebody else between the proposal and the write.
    """
    data = _read_target(path)
    if hashlib.sha256(data).hexdigest() != base_sha256:
        raise Rejected('PATCH_BASE_MISMATCH')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise Rejected('PATCH_NOT_UTF8')
    added_line = line if line.endswith('\n') else line + '\n'
    payload = (text + added_line).encode('utf-8')
    if len(payload) > MAX_PATCH_BYTES:
        raise Rejected('PATCH_TARGET_TOO_LARGE')
    backup = _backup_original(path, data)
    _atomic_write_bytes(path, payload, run_identity, env)
    return {'status': 'succeeded', 'exit_code': 0,
            'output': 'appended to %s: %d -> %d bytes; base %s; result %s; backup %s'
                      % (path, len(data), len(payload), base_sha256[:12],
                         hashlib.sha256(payload).hexdigest()[:12], backup)}


def preview_append(params, run_identity=None):
    path = params['path']
    data = _read_target(path)
    _owner_gate(path, run_identity)
    if hashlib.sha256(data).hexdigest() != params['base_sha256']:
        raise Rejected('PATCH_BASE_MISMATCH')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise Rejected('PATCH_NOT_UTF8')
    added_line = params['line'] if params['line'].endswith('\n') else params['line'] + '\n'
    payload = (text + added_line).encode('utf-8')
    if len(payload) > MAX_PATCH_BYTES:
        raise Rejected('PATCH_TARGET_TOO_LARGE')
    diff, added, removed = _diff(path, text, text + added_line)
    return {'path': path, 'base_sha256': params['base_sha256'],
            'result_sha256': hashlib.sha256(payload).hexdigest(),
            'diff': diff, 'added': added, 'removed': removed,
            'file_mode': '%04o' % (os.stat(path).st_mode & 0o7777),
            'file_size': len(data), 'truncated': False}


def _mask(text, literals):
    """Exact-match mask of every credential value this host holds.

    Runs over the receipt because a legitimatised command prints its own
    arguments (``kubectl`` echoes the deployment, a failing daemon prints the
    connection string it was given), and the receipt is model-visible (§42.1).
    """
    if not text or not literals:
        return text
    for literal in literals:
        if literal and len(literal) >= 4:
            text = text.replace(literal, '[REDACTED]')
    return text


def _controller_id(controller):
    """Stable identity of the asking control plane.

    The config may name it explicitly; otherwise the URL origin is the identity,
    because that is what the operator configured and what the agent contacted.
    """
    if not isinstance(controller, dict):
        return ''
    if controller.get('controller_id'):
        return controller['controller_id']
    import urllib.parse
    parts = urllib.parse.urlsplit(controller.get('url') or '')
    return (parts.scheme + '://' + parts.netloc) if parts.netloc else ''


def _inject(step, store, controller_id):
    """Replace ``cred:<id>`` in declared sink parameters only."""
    from .credentials import CredentialError, SINKS
    params = dict(step['params'])
    for key, value in params.items():
        if isinstance(value, str) and value.startswith('cred:'):
            credential_id = value[5:]
            if key not in SINKS:
                raise CredentialError('CREDENTIAL_SINK_NOT_DECLARED')
            if not store.may_share(controller_id, credential_id):
                raise CredentialError('CREDENTIAL_NOT_SHARED')
            params[key] = store.reveal(credential_id)
    return params


def _failed(claim_id, code):
    return {'claim_id': claim_id, 'status': 'failed', 'exit_code': None, 'stdout': '',
            'stderr': '', 'error_code': code, 'output_truncated': False}

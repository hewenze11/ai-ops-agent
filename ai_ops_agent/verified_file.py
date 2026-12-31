"""Approved file changes with an explicit health gate and optional restore.

This is the general form of the scoped Nginx verified patch. It applies to
ordinary approved file.write/file.patch/file.append steps on an Agent asset:
the host computes the preview, the human approves both payload and preview
hashes, the Agent checks the baseline health, writes once, then probes again.
Only a confirmed unhealthy result and unchanged installed bytes authorize an
automatic restore of the exact original bytes.
"""
import hashlib
import json
import os
from pathlib import Path
import threading
import time

from . import changes, health_probe
from .agent import atomic_json, failure


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _read(path):
    with open(path, 'rb') as handle:
        return handle.read(changes.MAX_PATCH_BYTES + 1)


def _stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def policy_hash(spec):
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _preview(step, identity):
    previewer = {'file.write': changes.preview_write,
                 'file.patch': changes.preview_patch,
                 'file.append': changes.preview_append}[step['action']]
    return previewer(step['params'], identity)


def execute(task, output_dir, allowed, controller, checks, cancel, identity=None, env=None):
    cancel = cancel or threading.Event()
    step = task['steps'][0]
    params = step['params']
    action = step['action']
    path = params['path']
    policy = params.get('verification')
    if env is None:
        try:
            import pwd
            account = pwd.getpwnam(task['run_as'])
            env = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                   'HOME': account.pw_dir, 'USER': task['run_as'], 'LOGNAME': task['run_as'],
                   'LANG': 'C.UTF-8'}
        except (ImportError, KeyError):
            return failure(task, 'VERIFIED_FILE_IDENTITY_UNAVAILABLE')
    try:
        if (action not in ('file.write', 'file.patch', 'file.append')
                or len(task.get('steps') or []) != 1
                or step.get('identity') != 'file:' + path
                or not isinstance(policy, dict)
                or set(policy) != {'endpoint', 'policy_sha256', 'rollback'}
                or policy['rollback'] not in ('manual', 'restore_base')
                or not output_dir
                or task.get('preview', False) not in (True, False)
                or type(task.get('preview', False)) is not bool
                or (action == 'file.write' and params.get('base_sha256') is None)):
            return failure(task, 'VERIFIED_FILE_INVALID')
        endpoint = policy['endpoint']
        spec = health_probe.parse_policy(checks, allowed)[endpoint]
        if (spec['user'] != task['run_as'] or spec['protocol'] not in ('http', 'https')
                or policy_hash(spec) != policy['policy_sha256']):
            return failure(task, 'VERIFIED_FILE_POLICY_MISMATCH')
        preview = _preview(step, identity)
        target = preview['result_sha256']
        if task.get('preview') is True:
            return dict(claim_id=task['claim_id'], status='succeeded', exit_code=0,
                        stdout='', stderr='', previews=[dict(preview, step_index=1)])
        approval = task.get('approval') or {}
        if approval.get('result_sha256') != target:
            return failure(task, 'VERIFIED_FILE_PREVIEW_MISMATCH')
        with open(path, 'rb') as handle:
            before = handle.read(changes.MAX_PATCH_BYTES + 1)
        before_stamp = _stamp(os.stat(path))
        if len(before) > changes.MAX_PATCH_BYTES or _digest(before) != params['base_sha256']:
            return failure(task, 'VERIFIED_FILE_BASE_MISMATCH')
    except (ValueError, KeyError, TypeError, OSError, changes.Rejected, UnicodeError):
        return failure(task, 'VERIFIED_FILE_PREFLIGHT_REJECTED')

    def probe():
        request = dict(kind='readonly', claim_id=task['claim_id'], tool='health_http',
                       program=health_probe.PROGRAM, args=[], params={'endpoint': endpoint},
                       run_as=task['run_as'], execution_users=task['execution_users'])
        result = health_probe.execute(request, allowed, controller, checks, cancel)
        if result['status'] != 'succeeded':
            return result['error_code']
        return json.loads(result['stdout'])['state']

    record = dict(task_id=task['id'], path=path, action=action,
                  base_sha256=params['base_sha256'], result_sha256=target,
                  payload_sha256=(task.get('approval') or {}).get('payload_sha256'),
                  verification=policy, history=[])

    def mark(phase, **fields):
        record['history'].append(dict(phase=phase, at=time.time(), **fields))
        atomic_json(Path(output_dir) / 'verification.json', record)

    def finish(phase, status='failed'):
        mark(phase)
        ok = status == 'succeeded'
        return dict(claim_id=task['claim_id'], status=status, exit_code=0 if ok else None,
                    error_code=None if ok else 'VERIFIED_FILE_' + phase, stdout=phase, stderr='',
                    change_report=[dict(record, step=1, action=action, status=status, phase=phase)])

    try:
        folder = Path(output_dir)
        folder.mkdir(mode=0o700, exist_ok=False)
    except FileExistsError:
        return failure(task, 'VERIFIED_FILE_ALREADY_RESERVED', 'unknown')
    except OSError:
        return failure(task, 'VERIFIED_FILE_JOURNAL_UNAVAILABLE')
    try:
        mark('RESERVED')
        baseline = probe()
        mark('BASELINE', state=baseline)
        if not baseline.startswith('http_2') or cancel.is_set():
            return finish('BASELINE_NOT_READY')
        if _stamp(os.stat(path)) != before_stamp or _digest(_read(path)) != params['base_sha256']:
            return finish('BASE_CHANGED')
        mark('WRITE_INTENT')
        try:
            result = changes._run_step(step, env, identity, task.get('timeout_seconds', 120),
                                       output_dir, cancel)
        except Exception:
            return finish('WRITE_UNKNOWN', 'unknown')
        if result.get('status') != 'succeeded':
            return finish('WRITE_UNKNOWN', 'unknown')
        try:
            with open(path, 'rb') as handle:
                installed = handle.read(changes.MAX_PATCH_BYTES + 1)
            installed_stamp = _stamp(os.stat(path))
        except OSError:
            return finish('WRITE_UNKNOWN', 'unknown')
        if _digest(installed) != target:
            return finish('WRITE_UNKNOWN', 'unknown')
        mark('INSTALLED')
        for attempt in (1, 2):
            if cancel.wait(5.05):
                return finish('INSTALLED_CANCELLED_MANUAL')
            state = probe()
            mark('CHECK', attempt=attempt, state=state)
            if cancel.is_set():
                return finish('INSTALLED_CANCELLED_MANUAL')
            try:
                now = _read(path)
                now_stamp = _stamp(os.stat(path))
            except OSError:
                return finish('DRIFT_MANUAL')
            if now != installed or now_stamp != installed_stamp:
                return finish('DRIFT_MANUAL')
            if state.startswith('http_2'):
                return finish('VERIFIED', 'succeeded')
            if state == 'timeout':
                return finish('CHECK_TIMEOUT_MANUAL')
            if not state.startswith('http_5'):
                return finish('CHECK_INCONCLUSIVE_MANUAL')
        if policy['rollback'] != 'restore_base':
            return finish('UNHEALTHY_MANUAL')
        mark('ROLLBACK_INTENT')
        try:
            if cancel.is_set() or _digest(_read(path)) != target or _stamp(os.stat(path)) != installed_stamp:
                return finish('DRIFT_OR_CANCEL_MANUAL')
        except OSError:
            return finish('DRIFT_MANUAL')
        try:
            changes._atomic_write_bytes(path, before, identity, env)
        except Exception:
            return finish('ROLLBACK_UNKNOWN', 'unknown')
        try:
            restored = _digest(_read(path)) == _digest(before)
        except OSError:
            restored = False
        if not restored:
            return finish('ROLLBACK_UNKNOWN', 'unknown')
        return finish('RESTORED_UNVERIFIED')
    except Exception:
        return failure(task, 'VERIFIED_FILE_INTERRUPTED_MANUAL', 'unknown')

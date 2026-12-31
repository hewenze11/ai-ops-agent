"""One approved scoped patch. A durable intent is never replayed as a write."""
import hashlib
import json
import os
from pathlib import Path
import threading
import time

from . import changes, health_probe, scoped_patch
from .agent import atomic_json, failure


def policy_hash(spec):
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _snapshot(path):
    with scoped_patch._target(path) as (_, _, st, data):
        return data, scoped_patch._stamp(st)


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def execute(task, output_dir, allowed, controller, checks, cancel):
    cancel = cancel or threading.Event()
    step = task['steps'][0]
    params = step['params']
    path, base = params['path'], params['base_sha256']
    policy = params['verification']
    try:
        if (not isinstance(policy, dict) or set(policy) != {'endpoint', 'policy_sha256', 'rollback'}
                or policy['rollback'] not in ('restore_base', 'manual') or not output_dir
                or step['identity'] != 'file:' + path or task.get('preview', False) not in (True, False)
                or type(task.get('preview', False)) is not bool):
            return failure(task, 'VERIFICATION_INVALID')
        endpoint = policy['endpoint']
        spec = health_probe.parse_policy(checks, allowed)[endpoint]
        if (spec['user'] != task['run_as'] or spec['protocol'] not in ('http', 'https')
                or policy_hash(spec) != policy['policy_sha256']):
            return failure(task, 'VERIFICATION_POLICY_MISMATCH')
        preview = scoped_patch.apply(params, preview=True, cancelled=cancel)
        target = preview['result_sha256']
        if task.get('preview') is True:
            return dict(claim_id=task['claim_id'], status='succeeded', exit_code=0,
                        stdout='', stderr='', previews=[dict(preview, step_index=1)])
        folder = Path(output_dir)
        prior = json.loads((folder.parent / (folder.name + '.preview.json')).read_text())
        approval = task['approval']
        if (prior['phase'] not in ('acknowledged', 'result_ready') or prior['controller'] != controller['name']
                or prior['task']['id'] != task['id'] or prior['task'].get('preview') is not True
                or prior['task']['approval']['payload_sha256'] != approval['payload_sha256']
                or prior['result']['status'] != 'succeeded' or prior['result']['previews'] != [dict(preview, step_index=1)]
                or approval['result_sha256'] != target):
            return failure(task, 'VERIFICATION_PREVIEW_MISMATCH')
        before, original_stamp = _snapshot(path)
        if _digest(before) != base:
            return failure(task, 'PATCH_BASE_MISMATCH')
    except (ValueError, KeyError, TypeError, OSError, changes.Rejected, UnicodeError):
        return failure(task, 'VERIFICATION_PREFLIGHT_REJECTED')

    def probe():
        request = dict(kind='readonly', claim_id=task['claim_id'], tool='health_http',
                       program=health_probe.PROGRAM, args=[], params={'endpoint': endpoint},
                       run_as=task['run_as'], execution_users=task['execution_users'])
        result = health_probe.execute(request, allowed, controller, checks, cancel)
        if result['status'] != 'succeeded':
            return result['error_code']
        return json.loads(result['stdout'])['state']

    record = dict(task_id=task['id'], path=path, base_sha256=base, result_sha256=target,
                  payload_sha256=approval['payload_sha256'], verification=policy, history=[])

    def mark(phase, **fields):
        record['history'].append(dict(phase=phase, at=time.time(), **fields))
        atomic_json(folder / 'verification.json', record)

    def finish(phase, status='failed'):
        mark(phase)
        ok = status == 'succeeded'
        return dict(claim_id=task['claim_id'], status=status, exit_code=0 if ok else None,
                    error_code=None if ok else 'VERIFIED_PATCH_' + phase, stdout=phase, stderr='',
                    change_report=[dict(record, step=1, action='file.patch', status=status, phase=phase)])

    try:
        # Exclusive reservation, separate from the outer started/result_ready journal.
        folder.mkdir(mode=0o700, exist_ok=False)
        fd = os.open(folder.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except FileExistsError:
        return failure(task, 'VERIFIED_PATCH_ALREADY_RESERVED', 'unknown')
    except OSError:
        return failure(task, 'VERIFICATION_JOURNAL_UNAVAILABLE')
    try:
        mark('RESERVED')
        baseline = probe()
        mark('BASELINE', state=baseline)
        if not baseline.startswith('http_2') or cancel.is_set():
            return finish('BASELINE_NOT_READY')
        if _snapshot(path) != (before, original_stamp):
            return finish('BASE_CHANGED')
        mark('WRITE_INTENT')
        result = scoped_patch.apply(params, preview=False, cancelled=cancel)
        if result['status'] != 'succeeded':
            return finish('WRITE_UNKNOWN', 'unknown')
        installed, stamp = _snapshot(path)
        if _digest(installed) != target:
            return finish('WRITE_UNKNOWN', 'unknown')
        mark('INSTALLED')
        # Wait for readiness, not another write. Same rate limit as ordinary reads.
        for attempt in (1, 2):
            if cancel.wait(5.05):
                return finish('INSTALLED_CANCELLED_MANUAL')
            state = probe()
            mark('CHECK', attempt=attempt, state=state)
            if cancel.is_set():
                return finish('INSTALLED_CANCELLED_MANUAL')
            if _snapshot(path) != (installed, stamp):
                return finish('DRIFT_MANUAL')
            if state.startswith('http_2'):
                return finish('VERIFIED', 'succeeded')
            if state == 'timeout':
                return finish('CHECK_TIMEOUT_MANUAL')
            if not state.startswith('http_5'):
                return finish('CHECK_INCONCLUSIVE_MANUAL')
        if policy['rollback'] != 'restore_base':
            return finish('UNHEALTHY_MANUAL')
        # Only two explicit 5xx responses, a known durable write and an unchanged
        # installed inode authorize restoration. Never take reverse bytes from the wire.
        mark('ROLLBACK_INTENT')
        with scoped_patch._target(path) as (parent, name, st, current):
            if current != installed or scoped_patch._stamp(st) != stamp or cancel.is_set():
                return finish('DRIFT_OR_CANCEL_MANUAL')
            durable = scoped_patch._replace(parent, name, st, before, cancel)
        if not durable or _snapshot(path)[0] != before:
            return finish('ROLLBACK_UNKNOWN', 'unknown')
        return finish('RESTORED_UNVERIFIED')
    except Exception:
        # Even a journal error after rename must not fall through into rollback.
        return failure(task, 'VERIFIED_PATCH_INTERRUPTED_MANUAL', 'unknown')

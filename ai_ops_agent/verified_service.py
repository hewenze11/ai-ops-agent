"""Approved service actions with a post-change health gate.

A service restart/reload can be checked against a host-owned HTTP health
endpoint. The Agent checks the baseline, runs the approved step once, then
probes twice. It never invents an inverse service action: an unhealthy result
is reported as needing manual rollback, because restarting again is not a
restore of the previous state.
"""
import hashlib
import json
from pathlib import Path
import threading
import time

from . import changes, health_probe
from .agent import atomic_json, failure


def policy_hash(spec):
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def execute(task, output_dir, allowed, controller, checks, cancel, identity=None, env=None):
    cancel = cancel or threading.Event()
    step = task['steps'][0]
    params = step['params']
    policy = params.get('verification')
    if env is None:
        try:
            import pwd
            account = pwd.getpwnam(task['run_as'])
            env = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                   'HOME': account.pw_dir, 'USER': task['run_as'], 'LOGNAME': task['run_as'],
                   'LANG': 'C.UTF-8'}
        except (ImportError, KeyError):
            return failure(task, 'VERIFIED_SERVICE_IDENTITY_UNAVAILABLE')
    try:
        if (step['action'] not in ('service.restart', 'service.reload')
                or len(task.get('steps') or []) != 1
                or not isinstance(policy, dict)
                or set(policy) != {'endpoint', 'policy_sha256', 'rollback'}
                or policy['rollback'] != 'manual'
                or not output_dir):
            return failure(task, 'VERIFIED_SERVICE_INVALID')
        endpoint = policy['endpoint']
        spec = health_probe.parse_policy(checks, allowed)[endpoint]
        if (spec['user'] != task['run_as'] or spec['protocol'] not in ('http', 'https')
                or policy_hash(spec) != policy['policy_sha256']):
            return failure(task, 'VERIFIED_SERVICE_POLICY_MISMATCH')
    except (ValueError, KeyError, TypeError, OSError, changes.Rejected, UnicodeError):
        return failure(task, 'VERIFIED_SERVICE_PREFLIGHT_REJECTED')

    def probe():
        request = dict(kind='readonly', claim_id=task['claim_id'], tool='health_http',
                       program=health_probe.PROGRAM, args=[], params={'endpoint': endpoint},
                       run_as=task['run_as'], execution_users=task['execution_users'])
        result = health_probe.execute(request, allowed, controller, checks, cancel)
        if result['status'] != 'succeeded':
            return result['error_code']
        return json.loads(result['stdout'])['state']

    record = dict(task_id=task['id'], action=step['action'],
                  payload_sha256=(task.get('approval') or {}).get('payload_sha256'),
                  verification=policy, history=[])

    def mark(phase, **fields):
        record['history'].append(dict(phase=phase, at=time.time(), **fields))
        atomic_json(Path(output_dir) / 'verification.json', record)

    def finish(phase, status='failed'):
        mark(phase)
        ok = status == 'succeeded'
        return dict(claim_id=task['claim_id'], status=status, exit_code=0 if ok else None,
                    error_code=None if ok else 'VERIFIED_SERVICE_' + phase, stdout=phase, stderr='',
                    change_report=[dict(record, step=1, action=step['action'], status=status, phase=phase)])

    try:
        Path(output_dir).mkdir(mode=0o700, exist_ok=False)
    except FileExistsError:
        return failure(task, 'VERIFIED_SERVICE_ALREADY_RESERVED', 'unknown')
    except OSError:
        return failure(task, 'VERIFIED_SERVICE_JOURNAL_UNAVAILABLE')
    try:
        mark('RESERVED')
        baseline = probe()
        mark('BASELINE', state=baseline)
        if not baseline.startswith('http_2') or cancel.is_set():
            return finish('BASELINE_NOT_READY')
        mark('WRITE_INTENT')
        try:
            result = changes._run_step(step, env, identity, task.get('timeout_seconds', 30),
                                       output_dir, cancel)
        except Exception:
            return finish('ACTION_UNKNOWN', 'unknown')
        if result.get('status') != 'succeeded':
            return finish('ACTION_UNKNOWN', 'unknown')
        mark('APPLIED')
        for attempt in (1, 2):
            if cancel.wait(5.05):
                return finish('APPLIED_CANCELLED_MANUAL')
            state = probe()
            mark('CHECK', attempt=attempt, state=state)
            if cancel.is_set():
                return finish('APPLIED_CANCELLED_MANUAL')
            if state.startswith('http_2'):
                return finish('VERIFIED', 'succeeded')
            if state == 'timeout':
                return finish('CHECK_TIMEOUT_MANUAL')
            if not state.startswith('http_5'):
                return finish('CHECK_INCONCLUSIVE_MANUAL')
        return finish('UNHEALTHY_MANUAL')
    except Exception:
        return failure(task, 'VERIFIED_SERVICE_INTERRUPTED_MANUAL', 'unknown')

"""Read an authorized process pipe locally. Only a complete masked page travels."""
import os
import selectors
import subprocess
import time

from ._stream.log_stream import LogStream, ScanError


def check(deadline, cancel):
    if cancel is not None and cancel.is_set():
        raise ScanError('CANCELLED_BY_OPERATOR')
    if time.monotonic() >= deadline:
        raise ScanError('READONLY_TIMEOUT')


def pump(proc, scan, deadline, cancel):
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        while True:
            check(deadline, cancel)
            if not sel.select(0.1):
                continue
            block = os.read(proc.stdout.fileno(), 8192)
            if not block:
                break
            scan.feed(block)
    while proc.poll() is None:
        check(deadline, cancel)
        try:
            proc.wait(timeout=0.1)
        except subprocess.TimeoutExpired:
            continue
    check(deadline, cancel)
    if proc.returncode != 0:
        raise ScanError('READONLY_EXIT_' + str(proc.returncode))


def execute(task, argv, env, identity, timeout, cancel, credentials, mask, failed):
    claim = task.get('claim_id')
    deadline = time.monotonic() + timeout
    try:
        literals = list(credentials.literals()) if credentials is not None else []
        literals.extend(task.get('_credential_literals') or [])
        scan = LogStream(task['params']['view'], literals=literals, extra_mask=mask, inline=0)
        check(deadline, cancel)
        # Fixed cat argv from readonly.validate, same account switch and environment.
        # Never buffer raw stderr, and never return a page before both EOF and exit 0.
        with subprocess.Popen(argv, cwd='/', env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              start_new_session=True, **identity) as proc:
            try:
                pump(proc, scan, deadline, cancel)
            finally:
                if proc.poll() is None:
                    proc.kill()
        result = scan.finish({'claim_id': claim, 'status': 'succeeded', 'exit_code': 0,
                              'error_code': None, 'credentials': []})
        check(deadline, cancel)
        return result
    except ScanError as error:
        return failed(claim, str(error), status='cancelled' if str(error) == 'CANCELLED_BY_OPERATOR' else 'failed')
    except PermissionError:
        return failed(claim, 'CANNOT_SWITCH_USER')
    except ValueError:
        return failed(claim, 'VIEW_INVALID')
    except Exception:
        # No raw text or fall back to the ordinary read on scanner/store failure.
        return failed(claim, 'VIEW_SCAN_FAILED')

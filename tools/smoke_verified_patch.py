"""Run as root from a readable checkout; supply a fresh root-owned /var/lib fixture directory."""
import hashlib
import http.server
import json
from pathlib import Path
import re
import sys
import threading
import time
import uuid

from ai_ops_agent import changes, scoped_patch, verified_patch
from ai_ops_agent.agent import atomic_json, dispatch

OLD = b'client_max_body_size 8m;\n'
NEW = b'client_max_body_size 16m;\n'
DRIFT = b'client_max_body_size 32m;\n'

def demo(root, scenario, expected, final):
    folder = root / scenario
    folder.mkdir(mode=0o700)
    path = folder / 'limits.conf'
    path.write_bytes(OLD)
    path.chmod(0o640)
    scoped_patch._PATH = re.compile(re.escape(str(path)))
    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            value = path.read_bytes()
            hits.append(value)
            if value != OLD and scenario == 'timeout':
                time.sleep(3.5)
                return
            if value == NEW and scenario == 'drift':
                path.write_bytes(DRIFT)
            self.send_response(200 if value == OLD or scenario == 'success' else 503)
            self.end_headers()

    with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        # Port reuse between successive independent fixtures is harmless; these
        # are separate logical Agent runs in this smoke process.
        verified_patch.health_probe._next.clear()
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            cid = str(uuid.uuid4())
            out_dir = folder / cid
            controller = dict(name='local-test', trust='own')
            spec = dict(user='nobody', ip='127.0.0.1', port=server.server_port, protocol='http', path='/ready')
            params = dict(path=str(path), base_sha256=hashlib.sha256(OLD).hexdigest(),
                          edits=[dict(old_text=OLD.decode(), new_text=NEW.decode())],
                          verification=dict(endpoint='ready', policy_sha256=verified_patch.policy_hash(spec),
                                            rollback='manual' if scenario == 'manual' else 'restore_base'))
            step = dict(action='file.patch', program='__verified_patch_v1__', args=[str(path)],
                        params=params, identity='file:' + str(path))
            approval = dict(payload_sha256=changes.payload_hash('fixture', 'nobody', [step]))
            task = dict(id=cid, kind='change', asset_id='fixture', claim_id='a' * 24, run_as='nobody',
                        execution_users=['nobody'], steps=[step], approval=approval)
            options = dict(output_dir=out_dir, controller=controller, scoped_nginx_patches={str(path): 'nobody'},
                           health_checks={'ready': spec})
            before = path.stat()
            preview_task = dict(task, preview=True)
            preview = dispatch(preview_task, ['nobody'], **options)
            assert preview['status'] == 'succeeded' and path.read_bytes() == OLD, preview
            atomic_json(folder / (cid + '.preview.json'), dict(task=preview_task, controller='local-test',
                                                              phase='acknowledged', result=preview))
            execution = dict(task, claim_id='b' * 24, approval={**approval, 'result_sha256': preview['previews'][0]['result_sha256']})
            bad = dict(execution, approval={**approval, 'result_sha256': '0' * 64})
            assert dispatch(bad, ['nobody'], **options)['error_code'] == 'VERIFICATION_PREVIEW_MISMATCH'
            assert not hits and path.read_bytes() == OLD
            outcome = dispatch(execution, ['nobody'], **options)
            assert outcome['change_report'][0]['phase'] == expected, outcome
            assert path.read_bytes() == final
            assert (path.stat().st_uid, path.stat().st_gid, path.stat().st_mode) == (before.st_uid, before.st_gid, before.st_mode)
            record = json.loads((out_dir / 'verification.json').read_text())
            phases = [r['phase'] for r in record['history']]
            assert phases.count('WRITE_INTENT') == 1
            assert ('ROLLBACK_INTENT' in phases) == (scenario == 'rollback')
            count = len(hits)
            stamp = path.stat().st_ino
            assert dispatch(execution, ['nobody'], **options)['status'] != 'succeeded'
            assert len(hits) == count and path.stat().st_ino == stamp
            print('PASS', scenario, expected, flush=True)
        finally:
            server.shutdown()
            worker.join(2)


if __name__ == '__main__':
    root = Path(sys.argv[1]).resolve(strict=True)
    if not re.fullmatch(r'/var/lib/aiops-verify-[a-zA-Z0-9]+', str(root)) or any(root.glob('*/limits.conf')):
        raise SystemExit('Use a fresh /var/lib/aiops-verify-XXXXXXXX fixture directory')
    for args in [('success', 'VERIFIED', NEW), ('rollback', 'RESTORED_UNVERIFIED', OLD),
                 ('manual', 'UNHEALTHY_MANUAL', NEW), ('drift', 'DRIFT_MANUAL', DRIFT),
                 ('timeout', 'CHECK_TIMEOUT_MANUAL', NEW)]:
        demo(root, *args)

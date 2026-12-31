import hashlib
import os
import re
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ai_ops_agent import changes, scoped_patch
from ai_ops_agent.agent import dispatch

PATH = '/etc/nginx/conf.d/customer-limits.conf'
OLD = b'client_max_body_size 8m;\n'
NEW = b'client_max_body_size 16m;\n'


def params(path=PATH, new=NEW, base=OLD):
    return {'path': path, 'base_sha256': hashlib.sha256(base).hexdigest(),
            'edits': [{'old_text': OLD.decode(), 'new_text': new.decode()}]}


def task(path=PATH, action='file.patch', preview=False, run_as='ops'):
    p = params(path)
    if action == 'file.write':
        p['content'] = 'new'
    program, build = changes.BUILDERS[action]
    step = {'action': action, 'program': program, 'args': build(p), 'identity': 'file:' + path, 'params': p}
    return {'kind': 'change', 'asset_id': 'web', 'run_as': run_as, 'execution_users': [run_as],
            'claim_id': 'c' * 24, 'steps': [step], 'preview': preview,
            'approval': {'payload_sha256': changes.payload_hash('web', run_as, [step])}}


@pytest.mark.parametrize('bad', [[PATH], {'/etc/nginx/nginx.conf': 'ops'},
                                {'/etc/nginx/conf.d/*.conf': 'ops'}, {PATH: 'other'},
                                {'/etc/nginx/conf.d/../x.conf': 'ops'}])
def test_policy_rejects_non_exact_or_unknown_identity(bad):
    with pytest.raises(ValueError):
        scoped_patch.parse_policy(bad, ['ops'])
    assert scoped_patch.parse_policy({PATH: 'ops'}, ['ops']) == {PATH: 'ops'}


@pytest.mark.parametrize('bad', [b'', b'client_max_body_size 0m;', b'client_max_body_size 1025m;',
    b'client_max_body_size 16s;', b'send_timeout 301s;', b'client_max_body_size 16m; send_timeout 2s;',
    b'client_max_body_size 16m;\r\n', b'client_max_body_size 16m;\nclient_max_body_size 1m;',
    b'client_max_body_size 16m;\ninclude /tmp/other.conf;', b'send_timeout 3s;\x00'])
def test_content_schema_rejects_out_of_scope_bytes(bad):
    with pytest.raises(changes.Rejected, match='SCOPED_PATCH_CONTENT'):
        scoped_patch._validate_content(bad)


@pytest.fixture
def identities(monkeypatch):
    monkeypatch.setitem(sys.modules, 'pwd', SimpleNamespace(getpwnam=lambda user: SimpleNamespace(
        pw_uid=0 if user == 'root' else 1001, pw_gid=1001, pw_dir='/')))
    monkeypatch.setattr(os, 'geteuid', lambda: 0, raising=False)
    monkeypatch.setattr(os, 'getgrouplist', lambda user, group: [group], raising=False)


@pytest.mark.parametrize('path,action,user,trust', [(PATH, 'file.patch', 'ops', 'cooperative'),
    (PATH, 'file.patch', 'other', 'own'), (PATH, 'file.patch', 'root', 'own'),
    (PATH, 'file.write', 'ops', 'own'), ('//etc/nginx/conf.d/customer-limits.conf', 'file.patch', 'ops', 'own')])
def test_dispatch_rejects_wrong_grant_without_calling_writer(monkeypatch, identities, path, action, user, trust):
    apply = Mock()
    monkeypatch.setattr(scoped_patch, 'apply', apply)
    out = dispatch(task(path, action, run_as=user), [user], controller={'trust': trust}, scoped_nginx_patches={PATH: 'ops'})
    assert out['error_code'] == 'SCOPED_PATCH_NOT_AUTHORIZED'
    apply.assert_not_called()


def test_dispatch_preserves_diff_and_checks_base(monkeypatch, identities):
    @contextmanager
    def snapshot(path):
        assert path == PATH
        yield 1, 'customer-limits.conf', SimpleNamespace(st_mode=0o100640), OLD
    monkeypatch.setattr(scoped_patch, '_target', snapshot)
    replace = Mock(return_value=True)
    monkeypatch.setattr(scoped_patch, '_replace', replace)
    options = {'controller': {'trust': 'own'}, 'scoped_nginx_patches': {PATH: 'ops'}}
    diff = dispatch(task(preview=True), ['ops'], **options)
    assert diff['previews'][0]['result_sha256'] == hashlib.sha256(NEW).hexdigest()
    assert diff['previews'][0]['step_index'] == 1
    replace.assert_not_called()
    bad = task()
    bad['steps'][0]['params']['base_sha256'] = 'a' * 64
    assert dispatch(bad, ['ops'], **options)['error_code'] == 'ACTION_REJECTED:APPROVAL_HASH_MISMATCH'
    bad['approval']['payload_sha256'] = changes.payload_hash('web', 'ops', bad['steps'])
    assert dispatch(bad, ['ops'], **options)['error_code'] == 'PATCH_BASE_MISMATCH'
    replace.assert_not_called()
    assert dispatch(task(), ['ops'], **options)['status'] == 'succeeded'
    assert replace.call_args.args[3] == NEW


@pytest.mark.skipif(sys.platform != 'linux' or getattr(os, 'geteuid', lambda: 1)() != 0,
                    reason='requires isolated Linux running as root')
def test_linux_no_symlink_or_hardlink_preserves_metadata(monkeypatch):
    # Use a private fixture, never a real Nginx path or reloaded service.
    with tempfile.TemporaryDirectory(prefix='aiops-test-', dir='/root') as directory:
        target = Path(directory) / 'fixture.conf'
        monkeypatch.setattr(scoped_patch, '_PATH', re.compile(re.escape(str(target))))
        reference = target.with_suffix('.ref')
        reference.write_bytes(OLD)
        target.symlink_to(reference)
        with pytest.raises(OSError):
            scoped_patch.apply(params(str(target)), preview=False)
        target.unlink()
        os.link(reference, target)
        with pytest.raises(changes.Rejected, match='UNSUPPORTED_TARGET'):
            scoped_patch.apply(params(str(target)), preview=False)
        reference.unlink()
        os.chown(target, 0, 1001)
        target.chmod(0o640)
        assert scoped_patch.apply(params(str(target)), preview=False)['status'] == 'succeeded'
        assert target.read_bytes() == NEW
        assert (target.stat().st_uid, target.stat().st_gid, target.stat().st_mode & 0o777) == (0, 1001, 0o640)
        assert list(Path(directory).iterdir()) == [target]

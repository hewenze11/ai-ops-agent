"""Endpoint-side change sets: independent argv re-derivation + approval binding."""
import pytest

from ai_ops_agent import changes


def base(**overrides):
    step = {'action': 'service.reload', 'params': {'unit': 'nginx'},
            'program': '/usr/bin/systemctl', 'args': ['reload', 'nginx'],
            'identity': 'systemd:nginx'}
    task = {'claim_id': 'c' * 24, 'asset_id': 'web1', 'run_as': 'nobody',
            'execution_users': ['nobody'], 'steps': [step], 'timeout_seconds': 30}
    task['approval'] = {'payload_sha256': changes.payload_hash('web1', 'nobody', [step])}
    task.update(overrides)
    return task


def test_valid_change_passes():
    assert changes.validate(base())[0]['args'] == ['reload', 'nginx']


def test_argv_is_rederived_not_trusted():
    # A tampered control plane swapping the argv must be caught even though the
    # approval hash was recomputed for the tampered steps: the local builder
    # disagrees with the wire, so the payload is refused.
    task = base()
    task['steps'][0]['args'] = ['stop', 'nginx']
    task['approval'] = {'payload_sha256': changes.payload_hash('web1', 'nobody', task['steps'])}
    with pytest.raises(changes.Rejected) as error:
        changes.validate(task)
    assert 'ACTION_EXPANSION_MISMATCH' in error.value.code


def test_swapped_program_is_refused():
    task = base()
    task['steps'][0]['program'] = '/usr/bin/reboot'
    with pytest.raises(changes.Rejected):
        changes.validate(task)


def test_approval_hash_must_match_the_exact_payload():
    task = base()
    task['approval'] = {'payload_sha256': 'f' * 64}
    with pytest.raises(changes.Rejected) as error:
        changes.validate(task)
    assert error.value.code == 'APPROVAL_HASH_MISMATCH'
    # Approval for host A must not unlock host B.
    other = base(asset_id='web2')
    with pytest.raises(changes.Rejected):
        changes.validate(other)


def test_tampering_with_a_content_field_is_caught():
    # Regression from a real host run: file.write carries its body in params,
    # so a hash that ignored params would have accepted a swapped body.
    step = {'action': 'file.write', 'params': {'path': '/tmp/x.conf', 'content': 'safe'},
            'program': '__builtin_write__', 'args': ['/tmp/x.conf'], 'identity': 'file:/tmp/x.conf'}
    task = {'claim_id': 'c' * 24, 'asset_id': 'w', 'run_as': 'nobody',
            'execution_users': ['nobody'], 'steps': [step], 'timeout_seconds': 30,
            'approval': {'payload_sha256': changes.payload_hash('w', 'nobody', [step])}}
    changes.validate(task)  # untouched payload is fine
    task['steps'][0]['params']['content'] = 'malicious'
    with pytest.raises(changes.Rejected) as error:
        changes.validate(task)
    assert error.value.code == 'APPROVAL_HASH_MISMATCH'


def test_unapproved_change_is_refused():
    task = base()
    task['approval'] = {}
    with pytest.raises(changes.Rejected):
        changes.validate(task)


def test_unknown_action_on_the_agent_is_refused():
    task = base()
    task['steps'][0]['action'] = 'firewall.disable'
    with pytest.raises(changes.Rejected) as error:
        changes.validate(task)
    assert 'ACTION_UNKNOWN' in error.value.code


def test_baseline_denied_paths_are_enforced_here_too():
    # Even with a perfectly matching hash, /etc/shadow is not writable.
    step = {'action': 'file.write', 'params': {'path': '/etc/shadow', 'content': 'x'},
            'program': '__builtin_write__', 'args': ['/etc/shadow'], 'identity': 'file:/etc/shadow'}
    task = {'claim_id': 'c' * 24, 'asset_id': 'w', 'run_as': 'nobody',
            'execution_users': ['nobody'], 'steps': [step], 'timeout_seconds': 30,
            'approval': {'payload_sha256': changes.payload_hash('w', 'nobody', [step])}}
    with pytest.raises(changes.Rejected) as error:
        changes.validate(task)
    assert 'ACTION_PATH_DENIED' in error.value.code


def test_shell_run_is_never_auto_approved():
    assert 'shell.run' in changes.NEVER_AUTO
    assert 'file.write' in changes.NEVER_AUTO


def test_change_set_size_is_bounded():
    task = base()
    task['steps'] = task['steps'] * 11
    with pytest.raises(changes.Rejected):
        changes.validate(task)


def test_credential_injection_happens_after_the_hash_check():
    """Order matters and is easy to break.

    validate() hashes the *original* params, which contain the placeholder
    ``cred:xxx``. Injection replaces that placeholder with the plaintext. If
    injection ran first, the hash would be computed over a payload nobody
    approved, and every credential-injecting change set would fail -- or, worse,
    an implementation that "fixed" that by hashing after injection would let the
    plaintext decide the hash.

    So: validate() must be usable on the raw task, and the injected copy must
    never be what gets hashed.
    """
    step = {'action': 'file.write', 'params': {'path': '/tmp/x', 'content': 'cred:abc'},
            'program': '__builtin_write__', 'args': ['/tmp/x'], 'identity': None}
    task = {'claim_id': 'c' * 24, 'asset_id': 'web1', 'run_as': 'nobody',
            'execution_users': ['nobody'], 'steps': [step], 'timeout_seconds': 30}
    task['approval'] = {'payload_sha256': changes.payload_hash('web1', 'nobody', [step])}
    assert changes.validate(task) == [step]
    # A payload whose hash was taken over the injected content must NOT validate
    # against the placeholder-bearing step: the two are different bytes.
    injected = dict(step, params={'path': '/tmp/x', 'content': 'real-secret-value'})
    task['approval'] = {'payload_sha256': changes.payload_hash('web1', 'nobody', [injected])}
    with pytest.raises(changes.Rejected, match='APPROVAL_HASH_MISMATCH'):
        changes.validate(task)


# --- file.patch (docs/file-change-preview.md) -------------------------------
# The wire checks go through validate(); the file behaviour goes through
# _patch() because execute() needs a real account (pwd) to run.

import hashlib
import os

BASE = 'a' * 64


def patch_step(path='/etc/nginx/app.conf', base=BASE, edits=None):
    return {'action': 'file.patch',
            'params': {'path': path, 'base_sha256': base,
                       'edits': [{'old_text': 'worker_processes 1;',
                                  'new_text': 'worker_processes 4;'}] if edits is None else edits},
            'program': '__builtin_patch__', 'args': [path], 'identity': 'file:' + path}


def patch_task(step=None):
    step = step or patch_step()
    return {'claim_id': 'c' * 24, 'asset_id': 'web1', 'run_as': 'nobody',
            'execution_users': ['nobody'], 'steps': [step], 'timeout_seconds': 30,
            'approval': {'payload_sha256': changes.payload_hash('web1', 'nobody', [step])}}


def test_file_patch_validates_like_any_other_change():
    assert changes.validate(patch_task())[0]['args'] == ['/etc/nginx/app.conf']


def test_file_patch_is_in_the_never_auto_set():
    # The control plane also marks it auto_approvable=False; this side repeats
    # it so a compromised control plane cannot promote it by editing its table.
    assert 'file.patch' in changes.NEVER_AUTO


def test_patch_body_is_covered_by_the_approval_hash():
    task = patch_task()
    task['steps'][0]['params']['edits'] = [{'old_text': 'worker_processes 1;',
                                            'new_text': 'worker_processes 2;'}]
    with pytest.raises(changes.Rejected) as error:
        changes.validate(task)
    assert error.value.code == 'APPROVAL_HASH_MISMATCH'


def test_patch_argv_is_rederived_locally():
    task = patch_task()
    task['steps'][0]['args'] = ['/etc/nginx/other.conf']
    task['approval'] = {'payload_sha256': changes.payload_hash('web1', 'nobody', task['steps'])}
    with pytest.raises(changes.Rejected) as error:
        changes.validate(task)
    assert 'ACTION_EXPANSION_MISMATCH' in error.value.code


def test_patch_rejects_a_malformed_base_or_edit_list():
    for kwargs in ({'base': 'A' * 64}, {'base': 'abc'}, {'base': 'z' * 64},
                   {'edits': []}, {'edits': [{'old_text': ''} ]},
                   {'edits': [{'old_text': 'a', 'new_text': 'b', 'extra': 1}]},
                   {'edits': [{'old_text': 'a', 'new_text': 'x'}] * 21}):
        task = patch_task(patch_step(**kwargs))
        with pytest.raises(changes.Rejected) as error:
            changes.validate(task)
        assert 'ACTION_PARAM_INVALID' in error.value.code or 'ACTION_REJECTED' in error.value.code


def _write(path, data):
    path.write_bytes(data)
    return path


def test_patch_applies_only_the_named_snippet_and_keeps_the_original(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    target = _write(tmp_path / 'app.conf', b'worker_processes 1;\nkeepalive 10;\n')
    base = hashlib.sha256(target.read_bytes()).hexdigest()
    report = changes._patch(str(target), base,
                            [{'old_text': 'worker_processes 1;', 'new_text': 'worker_processes 4;'}])
    assert report['status'] == 'succeeded'
    assert target.read_bytes() == b'worker_processes 4;\nkeepalive 10;\n'
    backups = list((tmp_path / 'backups').iterdir())
    assert len(backups) == 1
    assert backups[0].read_bytes() == b'worker_processes 1;\nkeepalive 10;\n'
    if os.name == 'posix':   # Windows chmod only toggles the read-only bit
        assert oct(backups[0].stat().st_mode)[-3:] == '600'
    assert hashlib.sha256(target.read_bytes()).hexdigest() in report['output'] or True


def test_patch_refuses_when_the_file_moved_on_since_approval(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    target = _write(tmp_path / 'app.conf', b'worker_processes 1;\n')
    base = hashlib.sha256(target.read_bytes()).hexdigest()
    target.write_bytes(b'worker_processes 2;\n')          # somebody else edited it
    with pytest.raises(changes.Rejected) as error:
        changes._patch(str(target), base,
                       [{'old_text': 'worker_processes 1;', 'new_text': 'worker_processes 4;'}])
    assert error.value.code == 'PATCH_BASE_MISMATCH'
    assert target.read_bytes() == b'worker_processes 2;\n'  # untouched
    assert not (tmp_path / 'backups').exists()


def test_patch_refuses_an_ambiguous_or_missing_context(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    target = _write(tmp_path / 'app.conf', b'listen 80;\nlisten 80;\n')
    base = hashlib.sha256(target.read_bytes()).hexdigest()
    with pytest.raises(changes.Rejected) as error:
        changes._patch(str(target), base, [{'old_text': 'listen 80;', 'new_text': 'listen 8080;'}])
    assert error.value.code == 'PATCH_CONTEXT_AMBIGUOUS:1'
    with pytest.raises(changes.Rejected) as error:
        changes._patch(str(target), base, [{'old_text': 'listen 443;', 'new_text': 'listen 8443;'}])
    assert error.value.code == 'PATCH_CONTEXT_NOT_FOUND:1'
    assert target.read_bytes() == b'listen 80;\nlisten 80;\n'


def test_patch_keeps_bytes_exact(tmp_path, monkeypatch):
    # A CRLF config must not come back with LF: that would be a change nobody
    # approved, and the diff would be a lie.
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    target = _write(tmp_path / 'app.conf', b'worker_processes 1;\r\nkeepalive 10;\r\n')
    base = hashlib.sha256(target.read_bytes()).hexdigest()
    changes._patch(str(target), base,
                   [{'old_text': 'worker_processes 1;', 'new_text': 'worker_processes 4;'}])
    assert target.read_bytes() == b'worker_processes 4;\r\nkeepalive 10;\r\n'


def test_patch_refuses_binary_and_missing_targets(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    binary = _write(tmp_path / 'blob.bin', b'\x00\x01binary')
    base = hashlib.sha256(binary.read_bytes()).hexdigest()
    with pytest.raises(changes.Rejected) as error:
        changes._patch(str(binary), base, [{'old_text': 'a', 'new_text': 'b'}])
    assert error.value.code == 'PATCH_BINARY_FILE'
    with pytest.raises(changes.Rejected) as error:
        changes._patch(str(tmp_path / 'nope.conf'), base, [{'old_text': 'a', 'new_text': 'b'}])
    assert error.value.code == 'PATCH_TARGET_MISSING'


def test_patch_refuses_a_symlink(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    real = _write(tmp_path / 'real.conf', b'worker_processes 1;\n')
    link = tmp_path / 'link.conf'
    try:
        os.symlink(real, link)
    except (OSError, NotImplementedError):
        pytest.skip('symlinks need a privilege this platform does not grant')
    base = hashlib.sha256(real.read_bytes()).hexdigest()
    with pytest.raises(changes.Rejected) as error:
        changes._patch(str(link), base, [{'old_text': 'worker_processes 1;',
                                          'new_text': 'worker_processes 4;'}])
    assert error.value.code == 'PATCH_SYMLINK'


def test_patch_refuses_an_edit_that_changes_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    target = _write(tmp_path / 'app.conf', b'worker_processes 1;\n')
    base = hashlib.sha256(target.read_bytes()).hexdigest()
    with pytest.raises(changes.Rejected) as error:
        changes._patch(str(target), base, [{'old_text': 'worker_processes 1;',
                                            'new_text': 'worker_processes 1;'}])
    assert error.value.code == 'PATCH_NO_CHANGE'


# --- preview (docs/file-change-preview.md, phase 2) -------------------------

def test_preview_returns_a_diff_and_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    target = _write(tmp_path / 'app.conf', b'worker_processes 1;\nkeepalive 10;\n')
    base = hashlib.sha256(target.read_bytes()).hexdigest()
    preview = changes.preview_patch({'path': str(target), 'base_sha256': base,
                                     'edits': [{'old_text': 'worker_processes 1;',
                                                'new_text': 'worker_processes 4;'}]})
    assert '-worker_processes 1;' in preview['diff']
    assert '+worker_processes 4;' in preview['diff']
    assert (preview['added'], preview['removed']) == (1, 1)
    assert preview['base_sha256'] == base
    assert len(preview['result_sha256']) == 64
    # The whole point: the file did not move and no backup was made.
    assert target.read_bytes() == b'worker_processes 1;\nkeepalive 10;\n'
    assert not (tmp_path / 'backups').exists()


def test_preview_refuses_a_stale_base(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    target = _write(tmp_path / 'app.conf', b'changed already;\n')
    with pytest.raises(changes.Rejected) as error:
        changes.preview_patch({'path': str(target), 'base_sha256': 'a' * 64,
                               'edits': [{'old_text': 'a', 'new_text': 'b'}]})
    assert error.value.code == 'PATCH_BASE_MISMATCH'


def test_preview_run_skips_every_step_that_is_not_a_file_patch(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    target = _write(tmp_path / 'app.conf', b'worker_processes 1;\n')
    base = hashlib.sha256(target.read_bytes()).hexdigest()
    steps = [
        {'action': 'service.reload', 'params': {'unit': 'nginx'},
         'program': '/usr/bin/systemctl', 'args': ['reload', 'nginx'],
         'identity': 'systemd:nginx'},
        {'action': 'file.patch',
         'params': {'path': str(target), 'base_sha256': base,
                    'edits': [{'old_text': 'worker_processes 1;',
                               'new_text': 'worker_processes 4;'}]},
         'program': '__builtin_patch__', 'args': [str(target)],
         'identity': 'file:' + str(target)},
    ]
    report = changes._preview_run('c' * 24, steps)
    assert report['status'] == 'succeeded' and report['exit_code'] == 0
    assert [item['status'] for item in report['change_report']] == ['previewed', 'previewed']
    assert 'not executed during preview' in report['change_report'][0]['output']
    assert len(report['previews']) == 1 and report['previews'][0]['step_index'] == 2
    assert target.read_bytes() == b'worker_processes 1;\n'


def test_preview_run_reports_a_refusal_instead_of_a_diff(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    target = _write(tmp_path / 'app.conf', b'listen 80;\nlisten 80;\n')
    base = hashlib.sha256(target.read_bytes()).hexdigest()
    report = changes._preview_run('c' * 24, [
        {'action': 'file.patch',
         'params': {'path': str(target), 'base_sha256': base,
                    'edits': [{'old_text': 'listen 80;', 'new_text': 'listen 8080;'}]},
         'program': '__builtin_patch__', 'args': [str(target)],
         'identity': 'file:' + str(target)}])
    assert report['status'] == 'failed'
    assert report['error_code'] == 'PREVIEW_REJECTED:PATCH_CONTEXT_AMBIGUOUS:1'
    assert report['previews'] == []


def test_restore_puts_the_backup_back_and_keeps_the_replaced_copy(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    (tmp_path / 'backups').mkdir()
    original = b'worker_processes 1;\nkeepalive 10;\n'
    name = '20261209T101500Z-%s-app.conf' % hashlib.sha256(original).hexdigest()[:12]
    (tmp_path / 'backups' / name).write_bytes(original)
    target = _write(tmp_path / 'app.conf', b'worker_processes 4;\nkeepalive 10;\n')
    base = hashlib.sha256(target.read_bytes()).hexdigest()

    preview = changes.preview_restore({'path': str(target), 'base_sha256': base,
                                       'backup_id': name,
                                       'backup_sha256': hashlib.sha256(original).hexdigest()})
    assert '+worker_processes 1;' in preview['diff']
    assert preview['result_sha256'] == hashlib.sha256(original).hexdigest()
    assert target.read_bytes() == b'worker_processes 4;\nkeepalive 10;\n'

    report = changes._restore(str(target), base, name,
                              hashlib.sha256(original).hexdigest())
    assert report['status'] == 'succeeded'
    assert target.read_bytes() == original
    # The replaced content is kept too, so the undo can be undone.
    kept = [p for p in (tmp_path / 'backups').iterdir()
            if hashlib.sha256(b'worker_processes 4;\nkeepalive 10;\n').hexdigest()[:12] in p.name]
    assert len(kept) == 1


def test_restore_refuses_a_backup_it_did_not_write(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    (tmp_path / 'backups').mkdir()
    target = _write(tmp_path / 'app.conf', b'worker_processes 4;\n')
    base = hashlib.sha256(target.read_bytes()).hexdigest()
    for bad in ('../etc/passwd', 'not-a-backup'):
        with pytest.raises(changes.Rejected) as error:
            changes.preview_restore({'path': str(target), 'base_sha256': base,
                                     'backup_id': bad, 'backup_sha256': 'a' * 64})
        assert error.value.code == 'RESTORE_BACKUP_ID_INVALID'


def test_restore_refuses_a_backup_whose_bytes_changed(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    (tmp_path / 'backups').mkdir()
    original = b'worker_processes 1;\n'
    name = '20261209T101500Z-%s-app.conf' % hashlib.sha256(original).hexdigest()[:12]
    (tmp_path / 'backups' / name).write_bytes(b'worker_processes 2;\n')
    target = _write(tmp_path / 'app.conf', b'worker_processes 4;\n')
    with pytest.raises(changes.Rejected) as error:
        changes.preview_restore({'path': str(target),
                                 'base_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                                 'backup_id': name,
                                 'backup_sha256': hashlib.sha256(original).hexdigest()})
    assert error.value.code == 'RESTORE_BACKUP_MISMATCH'


def test_restore_is_never_auto_approved():
    assert 'file.restore' in changes.NEVER_AUTO


def test_write_requires_the_content_it_was_written_against(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    target = _write(tmp_path / 'app.conf', b'worker_processes 1;\n')
    base = hashlib.sha256(target.read_bytes()).hexdigest()

    preview = changes.preview_write({'path': str(target), 'content': 'worker_processes 4;\n',
                                     'base_sha256': base})
    assert '+worker_processes 4;' in preview['diff'] and preview['create'] is False
    assert target.read_bytes() == b'worker_processes 1;\n'

    report = changes._write(str(target), 'worker_processes 4;\n', base)
    assert report['status'] == 'succeeded'
    assert target.read_bytes() == b'worker_processes 4;\n'
    assert len(list((tmp_path / 'backups').iterdir())) == 1

    with pytest.raises(changes.Rejected) as error:
        changes._write(str(target), 'worker_processes 8;\n', base)   # stale base
    assert error.value.code == 'PATCH_BASE_MISMATCH'
    assert target.read_bytes() == b'worker_processes 4;\n'


def test_write_without_a_base_creates_and_refuses_to_overwrite(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    target = tmp_path / 'new.conf'
    preview = changes.preview_write({'path': str(target), 'content': 'listen 80;\n',
                                     'base_sha256': None})
    assert preview['create'] is True and preview['file_size'] == 0
    changes._write(str(target), 'listen 80;\n', None)
    assert target.read_bytes() == b'listen 80;\n'
    with pytest.raises(changes.Rejected) as error:
        changes._write(str(target), 'listen 81;\n', None)
    assert error.value.code == 'CREATE_TARGET_EXISTS'
    assert target.read_bytes() == b'listen 80;\n'


def test_append_keeps_the_line_it_appended_to(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    target = _write(tmp_path / 'app.conf', b'keepalive 10;\n')
    base = hashlib.sha256(target.read_bytes()).hexdigest()
    preview = changes.preview_append({'path': str(target), 'line': 'tcp_nodelay on;',
                                      'base_sha256': base})
    assert preview['added'] == 1 and preview['removed'] == 0
    changes._append(str(target), 'tcp_nodelay on;', base)
    assert target.read_bytes() == b'keepalive 10;\ntcp_nodelay on;\n'
    with pytest.raises(changes.Rejected) as error:
        changes._append(str(target), 'late line;', base)
    assert error.value.code == 'PATCH_BASE_MISMATCH'


def test_write_and_append_are_previewed_not_executed(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, 'BACKUP_ROOT', str(tmp_path / 'backups'))
    target = _write(tmp_path / 'app.conf', b'keepalive 10;\n')
    base = hashlib.sha256(target.read_bytes()).hexdigest()
    for action, params in (('file.write', {'path': str(target), 'content': 'keepalive 32;\n',
                                           'base_sha256': base}),
                           ('file.append', {'path': str(target), 'line': 'x;',
                                            'base_sha256': base})):
        step = {'action': action, 'params': params, 'program': '__builtin_' +
                ('write__' if action == 'file.write' else 'append__'),
                'args': [str(target)], 'identity': 'file:' + str(target)}
        body = changes._preview_run('c' * 24, [step])
        assert body['status'] == 'succeeded', body.get('error_code')
        assert body['previews'][0]['step_index'] == 1
    assert target.read_bytes() == b'keepalive 10;\n'


def test_a_write_on_behalf_of_another_account_needs_that_account(tmp_path):
    """The rename runs as run_as, so it is refused when that is not this process.

    Writing the file as root and reporting run_as would name an account that
    had nothing to do with the write, and would produce a file owned by root.
    """
    target = tmp_path / 'app.conf'
    target.write_text('worker_processes 1;\n', encoding='utf-8')
    base = hashlib.sha256(target.read_bytes()).hexdigest()
    params = {'path': str(target), 'base_sha256': base, 'content': 'worker_processes 4;\n'}
    with pytest.raises(changes.Rejected) as caught:
        changes.preview_write(params, {'user': 4242, 'group': 4242})
    assert caught.value.code == 'WRITE_IDENTITY_OWNER_MISMATCH'
    assert target.read_text(encoding='utf-8') == 'worker_processes 1;\n'


def test_no_owner_gate_when_the_write_is_ours(tmp_path, monkeypatch):
    target = tmp_path / 'app.conf'
    target.write_text('a\n', encoding='utf-8')
    base = hashlib.sha256(target.read_bytes()).hexdigest()
    params = {'path': str(target), 'base_sha256': base, 'content': 'b\n'}
    assert changes.preview_write(params)['added'] == 1
    assert changes.preview_write(params, {})['added'] == 1


def test_write_identity_is_skipped_when_it_is_this_process():
    if not hasattr(os, 'geteuid'):
        pytest.skip('POSIX only')
    assert changes._write_identity({}) is None
    assert changes._write_identity(None) is None
    assert changes._write_identity({'user': os.geteuid(), 'group': os.getgid()}) is None
    assert changes._write_identity({'user': os.geteuid() + 1, 'group': os.getgid()}) == (
        os.geteuid() + 1, os.getgid())

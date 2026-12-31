import io
import json
from pathlib import Path
from types import SimpleNamespace
from threading import Event
from unittest.mock import MagicMock
import sys

import pytest

from ai_ops_agent import readonly, file_view
from ai_ops_agent._stream.log_stream import LogStream, needs_rules
from ai_ops_agent._stream.scrubbing import redact_text


def test_bundled_policy_agrees_with_sibling_checkout():
    import runpy
    tool = Path(__file__).resolve().parents[1] / 'tools' / 'sync_log_rules.py'
    rules = runpy.run_path(str(tool))
    if not rules['SRC'].exists():
        pytest.skip('control plane not checked out')
    for name, source in rules['sources']():
        assert (rules['DEST'] / name).read_text(encoding='utf-8') == source, name


@pytest.mark.parametrize('line', ['INFO completed', 'password=fixture_blue', 'secret: fixture_blue',
    'Authorization: Bearer fixture_blue', 'apiKey=fixture_blue', 'pwd=fixture_blue',
    'https://example:fixture_blue@localhost', 'Basic ' + 'X'*20, 'ghp_' + 'x'*24,
    'github_pat_' + 'z'*24, 'eyJ'+'a'*15+'.'+'b'*15+'.'+'c'*15, 'sk-'+'x'*24,
    'xoxb-'+'a'*15, 'ASIA'+'X'*16, 'AKIA'+'X'*16, 'AIza'+'x'*32, 'credential: fixture_blue',
    '超时 fixture_blue', '正常中文', 'INFO 2026-12-18T09:43:23Z trace request=3'])
def test_fast_path_agrees_with_full_redaction(line):
    expected = readonly.redact(redact_text(line))
    if line != expected:
        assert needs_rules(line)
    s = LogStream({'limit': 1}, inline=0, extra_mask=readonly.redact)
    s.feed(line.encode())
    assert s.finish({})['stdout'] == expected


@pytest.fixture
def task(monkeypatch):
    fake = SimpleNamespace(pw_uid=808, pw_gid=808, pw_dir='/tmp')
    monkeypatch.setitem(sys.modules, 'pwd', SimpleNamespace(getpwnam=lambda name: fake))
    monkeypatch.setattr(readonly.os, 'geteuid', lambda: 0, raising=False)
    monkeypatch.setattr(readonly.os, 'getgrouplist', lambda u, g: [g], raising=False)
    # Simulate the Linux filesystem, not validate(): use the real argv checks.
    monkeypatch.setattr(readonly, 'os', SimpleNamespace(geteuid=lambda: 0,
        getgrouplist=lambda u, g: [g], stat=lambda p: SimpleNamespace(st_mode=0o755),
        X_OK=1, access=lambda p, mode: True))
    monkeypatch.setattr(readonly, '_real', lambda p: p)
    return {'tool': 'read_file', 'claim_id': 'test-claim', 'run_as': 'reader', 'execution_users': ['reader'],
            'stream_policy': 'masked-lines-v1', 'program': '/usr/bin/cat', 'args': ['--number', '--', '/var/log/app.log'],
            'params': {'path': '/var/log/app.log', 'view': {'contains': 'timeout', 'tail': True, 'limit': 1}}}


def pipe(monkeypatch, data, code=0):
    p = MagicMock()
    p.__enter__.return_value = p
    p.poll.return_value = p.returncode = code
    popen = MagicMock(return_value=p)
    monkeypatch.setattr(file_view.subprocess, 'Popen', popen)
    monkeypatch.setattr(file_view.selectors, 'DefaultSelector', MagicMock())
    stream = io.BytesIO(data)
    monkeypatch.setattr(file_view.os, 'read', lambda fd,n: stream.read(n))
    return popen


def test_dispatch_checks_argv_before_streaming(task, monkeypatch):
    from ai_ops_agent.agent import dispatch
    task['kind'] = 'readonly'
    popen = pipe(monkeypatch, b'     1\ttimeout ok\n')
    assert dispatch(task, ['reader'])['stdout'] == '     1\ttimeout ok'
    task['params']['path'] = '/var/log/other.log'
    assert dispatch(task, ['reader'])['error_code'] == 'READONLY_REJECTED:ARGV_NOT_DERIVED_FROM_PARAMS'
    assert popen.call_count == 1


def test_agent_returns_only_page(task, monkeypatch):
    popen = pipe(monkeypatch, b'timeout first\n' + b'INFO ok\n'*20000 + b'timeout last\npassword=timeout\n')
    result = readonly.execute(task, ['reader'])
    assert result['stdout'] == 'timeout last'
    assert result['stream_view'] == {'matches': 2, 'returned': 1, 'offset': 1, 'more': False}
    assert len(json.dumps(result)) < 500
    assert popen.call_args.kwargs['user'] == 808 and popen.call_args.kwargs['group'] == 808
    assert popen.call_args.args[0] == [task['program']] + task['args']


def test_local_literals_apply_before_matching(task, monkeypatch):
    pipe(monkeypatch, b'timeout\n')
    store = SimpleNamespace(literals=lambda: ['timeout'])
    result = readonly.execute(task, ['reader'], credentials=store)
    assert result['stream_view']['matches'] == 0 and result['stdout'] == ''


def test_fail_closed(task, monkeypatch):
    popen = pipe(monkeypatch, b'timeout first\n', 1)
    assert readonly.execute(task, ['reader'])['stdout'] == ''
    event = Event()
    event.set()
    assert readonly.execute(task, ['reader'], event)['status'] == 'cancelled'
    task['params']['view'] = {'limit': False}
    assert readonly.execute(task, ['reader'])['error_code'] == 'VIEW_INVALID'
    assert popen.call_count == 1


def test_unprivileged_identity_must_match(task, monkeypatch):
    monkeypatch.setattr(readonly.os, 'geteuid', lambda: 809)
    assert readonly.execute(task, ['reader'])['error_code'] == 'CANNOT_SWITCH_USER'

"""Linux behaviour of the readonly identity floor (§7).

Windows/dev platforms skip these: they exercise real accounts and a real
execve, which is the only way to know the floor exists.
"""
import os
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != 'linux', reason='needs real accounts and execve')

from ai_ops_agent import agent, readonly, reveal  # noqa: E402


def _account(name):
    import pwd
    try:
        return pwd.getpwnam(name)
    except KeyError:
        return None


def _readonly_task(run_as, path='/etc/hostname'):
    return {'claim_id': 'c' * 24, 'kind': 'readonly', 'run_as': run_as,
            'execution_users': [run_as], 'tool': 'read_file',
            'program': readonly.WHITELIST['read_file'], 'args': ['--', path]}


def test_readonly_as_root_is_refused_unless_opted_in():
    if _account('root') is None:
        pytest.skip('no root account')
    result = readonly.execute(_readonly_task('root', '/etc/shadow'), ['root'])
    assert result['status'] == 'failed'
    assert result['error_code'] == 'READONLY_USER_ROOT'


def test_readonly_as_root_runs_when_opted_in(monkeypatch):
    """Opting in must not be a no-op: the same call then really executes."""
    if _account('root') is None:
        pytest.skip('no root account')
    task = _readonly_task('root', '/etc/hostname')
    if os.geteuid() != 0:
        # A non-root process cannot switch, but it can still run as itself.
        pytest.skip('needs root to switch into root explicitly')
    result = readonly.execute(task, ['root'], allow_root_readonly=True)
    assert result['status'] == 'succeeded', result
    assert result['stdout'].strip()


def _config(**overrides):
    return {'asset_id': 'h1', 'allowed_users': ['root'], 'journal_dir': '/tmp',
            'server_url': 'https://control.example.com', 'agent_token': 't' * 32,
            **overrides}


def test_config_refuses_the_flag_without_a_root_account():
    with pytest.raises(ValueError, match='no allowed account is root'):
        agent.validate_config(_config(allowed_users=['nobody'], allow_root_readonly=True))


def test_config_refuses_an_unknown_account_when_enabling_root_readonly():
    with pytest.raises(ValueError, match='requires valid local allowed_users'):
        agent.validate_config(_config(allowed_users=['root', 'fixture_missing_local_user'],
                                      allow_root_readonly=True))


def test_config_refuses_a_non_boolean_flag():
    with pytest.raises(ValueError, match='must be true or false'):
        agent.validate_config(_config(allow_root_readonly='yes'))


def test_config_default_is_off():
    assert agent.validate_config(_config()).get('allow_root_readonly', False) is False


@pytest.mark.parametrize('executor', [readonly.execute, reveal.execute])
def test_nonroot_daemon_refuses_a_different_allowed_identity(executor, monkeypatch):
    account = _account('nobody')
    assert account is not None and account.pw_uid != 0
    monkeypatch.setattr(os, 'geteuid', lambda: account.pw_uid + 1)

    def unexpected_exec(*args, **kwargs):
        pytest.fail('must not execute using the daemon identity')

    monkeypatch.setattr(subprocess, 'run', unexpected_exec)
    result = executor(_readonly_task('nobody'), ['nobody'])
    assert result['status'] == 'failed'
    assert result['error_code'] == 'CANNOT_SWITCH_USER'

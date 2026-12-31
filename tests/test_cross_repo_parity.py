"""Cross-repository agreement between the two argv derivations.

The control plane and the Agent each own a copy of the readonly table and a
copy of the derivation logic. That duplication is deliberate (§39.2: an
endpoint that trusts code shipped by the thing it is checking is not checking
anything), but duplication drifts. A one-sided edit is exactly how a security
path rots: the Agent starts refusing tasks the control plane happily sends, or
worse, accepts an argv the other side would never produce.

This test is the guard. It lives in the Agent repo because the Agent is the
side that must fail closed, and it skips (rather than fails) when the control
plane source is not checked out next to it -- CI for this repo alone has no
reason to know about the other one.
"""
import importlib.util
from pathlib import Path

import pytest

from ai_ops_agent import readonly

CONTROL_PLANE = Path(__file__).resolve().parents[2] / 'ai-ops' / 'ai_ops' / 'readonly_tools.py'


def _load_control_plane():
    if not CONTROL_PLANE.exists():
        pytest.skip('control-plane source not present next to this repo')
    spec = importlib.util.spec_from_file_location('_cp_readonly_tools', CONTROL_PLANE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_program_table_is_identical():
    cp = _load_control_plane()
    assert cp.PROGRAMS == readonly.WHITELIST, (
        'the two readonly program tables disagree; one side will refuse what '
        'the other sends')


CASES = [
    ('read_file', {'path': '/etc/hosts'}),
    ('read_file', {'path': '/var/log/../log/syslog'}),
    ('list_dir', {'path': '/var'}),
    ('list_dir', {'path': '/', 'long': True}),
    ('file_stat', {'path': '/etc/passwd'}),
    ('disk_usage', {'path': '/var'}),
    ('memory_info', {}),
    ('host_load', {}),
    ('host_uptime', {}),
    ('disk_io_counters', {}),
    ('process_list', {}),
    ('service_status', {'unit': 'nginx.service'}),
    ('journal_logs', {}),
    ('journal_logs', {'lines': 10, 'unit': 'ssh.service'}),
    ('journal_logs', {'lines': 10, 'unit': 'ssh.service', 'priority': 'err', 'since_minutes': 30}),
    ('listening_ports', {}),
    ('network_info', {'what': 'addresses'}),
    ('network_info', {'what': 'routes'}),
    ('network_info', {'what': 'links'}),
    ('network_info', {'what': 'neighbors'}),
    ('package_version', {'package': 'openssl'}),
    ('package_version', {'package': 'libc6:amd64'}),
    ('systemd_service_details', {'unit': 'dbus.service'}),
    ('systemd_service_dependencies', {'unit': 'worker@blue.service'}),
    ('systemd_overview', {'kind': 'failed'}),
    ('systemd_overview', {'kind': 'timers'}),
    ('systemd_overview', {'kind': 'services'}),
    ('k8s_events', {'namespace': 'ops-prod'}),
    ('k8s_rollout_status', {'namespace': 'ops-prod', 'name': 'api.v2'}),
    ('k8s_rollout_history', {'namespace': 'ops-prod', 'name': 'api.v2'}),
    ('k8s_get', {'kind': 'pods'}),
    ('k8s_get', {'kind': 'pods', 'name': 'web-1', 'namespace': 'prod'}),
    ('k8s_logs', {'name': 'web-1'}),
    ('k8s_logs', {'name': 'web-1', 'namespace': 'prod', 'lines': 50}),
]


@pytest.mark.parametrize('tool,params', CASES)
def test_both_sides_derive_the_same_argv(tool, params):
    cp = _load_control_plane()
    _program, control_argv = cp.build(tool, params)
    agent_argv = readonly.derive_argv(tool, params)
    assert agent_argv == control_argv, (
        '%s(%r): control plane produces %r, Agent produces %r'
        % (tool, params, control_argv, agent_argv))


@pytest.mark.parametrize('tool,params', CASES)
def test_agent_program_matches_the_control_plane_selection(tool, params):
    cp = _load_control_plane()
    control_program, _argv = cp.build(tool, params)
    assert readonly.WHITELIST[tool] == control_program


# --- change action table ----------------------------------------------------
# Same argument as above, for the write path: the two tables are hand-kept, so
# a one-sided edit silently produces ACTION_EXPANSION_MISMATCH on a real host.
# That is a safe failure, but it is a failure at 3am, not at review time.

CONTROL_PLANE_ACTIONS = Path(__file__).resolve().parents[2] / 'ai-ops' / 'ai_ops' / 'actions.py'


def _load_control_plane_actions():
    if not CONTROL_PLANE_ACTIONS.exists():
        pytest.skip('control-plane source not present next to this repo')
    spec = importlib.util.spec_from_file_location('_cp_actions', CONTROL_PLANE_ACTIONS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHANGE_CASES = [
    ('service.restart', {'unit': 'nginx'}),
    ('service.reload', {'unit': 'nginx'}),
    ('service.start', {'unit': 'nginx'}),
    ('service.stop', {'unit': 'nginx'}),
    ('file.write', {'path': '/tmp/x.conf', 'content': 'body'}),
    ('file.write', {'path': '/tmp/x.conf', 'content': 'body', 'base_sha256': 'a' * 64}),
    ('file.append', {'path': '/tmp/x.conf', 'line': 'one line', 'base_sha256': 'a' * 64}),
    ('file.restore', {'path': '/tmp/x.conf', 'base_sha256': 'a' * 64,
                      'backup_id': '20261209T101500Z-aaaaaaaaaaaa-x.conf',
                      'backup_sha256': 'b' * 64}),
    ('file.patch', {'path': '/tmp/x.conf', 'base_sha256': 'a' * 64,
                    'edits': [{'old_text': 'a', 'new_text': 'b'}]}),
    ('log.rotate', {'path': '/var/log/app.log'}),
    ('disk.clean_temp', {'path': '/tmp', 'days': 7}),
    ('k8s.rollout_restart', {'kind': 'deployment', 'name': 'web', 'namespace': 'prod'}),
    ('shell.run', {'command': 'uptime'}),
]


def test_change_action_tables_name_the_same_actions():
    from ai_ops_agent import changes
    cp = _load_control_plane_actions()
    assert set(cp.ACTIONS) == set(changes.BUILDERS), (
        'action tables disagree: control plane %r, Agent %r'
        % (sorted(cp.ACTIONS), sorted(changes.BUILDERS)))


@pytest.mark.parametrize('action,params', CHANGE_CASES)
def test_both_sides_derive_the_same_change_argv(action, params):
    from ai_ops_agent import changes
    cp = _load_control_plane_actions()
    step = cp.expand(action, params)
    program, build = changes.BUILDERS[action]
    assert program == step['program'], '%s: program differs' % action
    assert build(params) == step['args'], (
        '%s(%r): control plane %r, Agent %r' % (action, params, step['args'], build(params)))

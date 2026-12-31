import http.server
import json
import sys
from types import SimpleNamespace
import socket
import threading
from unittest.mock import Mock

import pytest

from ai_ops_agent import health_probe as probe
from ai_ops_agent.agent import dispatch

SPEC = dict(user='ops', ip='127.0.0.1', port=54321, protocol='http', path='/ready')
TASK = dict(kind='readonly', tool='health_http', program=probe.PROGRAM, args=[],
            run_as='ops', execution_users=['ops'], params={'endpoint': 'app'})


@pytest.mark.parametrize('fields,policy,trust,code', [
    ({}, None, 'own', 'HEALTH_NOT_AUTHORIZED'),
    ({}, {'app': SPEC}, 'cooperative', 'HEALTH_NOT_AUTHORIZED'),
    ({'params': {'endpoint': 'app', 'port': 9000}}, {'app': SPEC}, 'own', 'HEALTH_NOT_AUTHORIZED'),
    ({'params': {'endpoint': 'unknown'}}, {'app': SPEC}, 'own', 'HEALTH_NOT_AUTHORIZED'),
    ({'run_as': 'other', 'execution_users': ['other']}, {'app': SPEC}, 'own', 'HEALTH_NOT_AUTHORIZED'),
    ({'tool': 'health_tls'}, {'app': SPEC}, 'own', 'HEALTH_NOT_AUTHORIZED'),
    ({'tool': probe.EXPIRY_TOOL}, {'app': SPEC}, 'own', 'HEALTH_NOT_AUTHORIZED'),
    ({'kind': 'reveal'}, {'app': SPEC}, 'own', 'REVEAL_TOOL_NOT_ALLOWED'),
])
def test_dispatch_rejects_before_worker(monkeypatch, fields, policy, trust, code):
    worker = Mock()
    monkeypatch.setattr(probe, '_run', worker)
    assert dispatch({**TASK, **fields}, ['ops', 'other'], controller={'trust': trust},
                    health_checks=policy)['error_code'] == code
    worker.assert_not_called()


@pytest.mark.parametrize('field', [{'ip': '169.254.169.254'}, {'port': True}, {'path': '/ready?debug=1'},
                                   {'path': '//example.test'}, {'host': 'a.example.test\r\n'}])
def test_invalid_local_grants(field):
    with pytest.raises(ValueError):
        probe.parse_policy({'app': {**SPEC, **field}}, ['ops'])


def test_dns_mismatch_prevents_connection(monkeypatch):
    lookup = Mock(return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.2', 54321))])
    connect = Mock(side_effect=AssertionError('must not open a socket'))
    monkeypatch.setattr(probe.socket, 'getaddrinfo', lookup)
    monkeypatch.setattr(probe.socket, 'socket', connect)
    assert probe._worker(dict(SPEC, host='app.example.test'), 'health_http') == 'address_mismatch'
    lookup.assert_called_once_with('app.example.test.', SPEC['port'], type=socket.SOCK_STREAM)
    connect.assert_not_called()


def test_http_reads_status_only():
    requests = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            requests.append(self.path)
            self.send_response(302)
            self.send_header('Location', '/do-not-follow')
            self.end_headers()

    with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        thread = threading.Thread(target=server.handle_request, daemon=True)
        thread.start()
        assert probe._worker(dict(SPEC, port=server.server_port), 'health_http') == 'http_302'
        thread.join(2)
    assert requests == ['/ready']


@pytest.mark.parametrize('state,expected', [
    ('not_after_1893456000', {'state': 'verified', 'healthy': True, 'not_after_unix': 1893456000}),
    ('tls_error', {'state': 'tls_error', 'healthy': False}),
    ('verified', None),
    ('not_after_remote_text', None),
])
def test_expiry_result_is_bounded_and_requires_explicit_timestamp(monkeypatch, state, expected):
    monkeypatch.setattr(probe, 'sys', SimpleNamespace(platform='linux'))
    monkeypatch.setattr(probe, 'os', SimpleNamespace(geteuid=lambda: 0))
    monkeypatch.setitem(sys.modules, 'pwd', SimpleNamespace(getpwnam=lambda _: SimpleNamespace(pw_uid=1, pw_gid=1)))
    monkeypatch.setattr(probe, '_active', set())
    monkeypatch.setattr(probe, '_next', {})
    worker = Mock(return_value=state)
    monkeypatch.setattr(probe, '_run', worker)
    spec = dict(user='ops', ip='127.0.0.1', port=54321, protocol='tls')
    outcome = dispatch(dict(TASK, tool=probe.EXPIRY_TOOL), ['ops'], controller={'trust': 'own'},
                       health_checks={'app': spec})
    assert worker.call_args.args[:2] == (spec, probe.EXPIRY_TOOL)
    if expected is None:
        assert outcome['error_code'] == 'HEALTH_UNAVAILABLE'
    else:
        assert json.loads(outcome['stdout']) == expected

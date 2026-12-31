import json
from threading import Event
from unittest.mock import Mock

import pytest

from ai_ops_agent import docker_read as d
from ai_ops_agent.agent import dispatch

ID = 'a' * 64
OTHER = 'b' * 64
GRANT = {'ops': {ID: 'logs'}}


def run(*, policy=GRANT, trust='own', cancel=None, credentials=None, **fields):
    task = dict(kind='readonly', tool='docker_logs', program=d.PROGRAM, args=[],
                params={'id': ID}, run_as='ops', execution_users=['ops'])
    return dispatch({**task, **fields}, ['ops'], cancel, controller={'trust': trust},
                    docker_read=policy, credentials=credentials)


@pytest.mark.parametrize('fields,code', [
    ({'policy': None}, 'DOCKER_NOT_AUTHORIZED'),
    ({'trust': 'cooperative'}, 'DOCKER_NOT_AUTHORIZED'),
    ({'execution_users': []}, 'DOCKER_NOT_AUTHORIZED'),
    ({'params': {'id': OTHER}}, 'DOCKER_NOT_AUTHORIZED'),
    ({'params': {'id': ID, 'tail': True}}, 'DOCKER_PARAMS'),
    ({'params': {'id': ID, 'follow': True}}, 'DOCKER_PARAMS'),
    ({'credentials': None, 'credential_refs': ['test']}, 'DOCKER_NOT_AUTHORIZED'),
    ({'args': ['/run/docker.sock']}, 'DOCKER_NOT_AUTHORIZED'),
    ({'kind': 'reveal'}, 'REVEAL_TOOL_NOT_ALLOWED'),
    ({'policy': {'ops': {ID: 'metadata'}}}, 'DOCKER_NOT_AUTHORIZED'),
])
def test_refuses_before_socket(monkeypatch, fields, code):
    read = Mock()
    monkeypatch.setattr(d, '_get', read)
    assert run(**fields)['error_code'] == code
    read.assert_not_called()


def frame(text):
    return b'\x01\x00\x00\x00' + len(text).to_bytes(4, 'big') + text


def inspect(cid=ID):
    return json.dumps({'Id': cid, 'State': {'Status': 'running'}, 'Config': {'Tty': False}}).encode()


def test_logs_project_and_mask_before_return(monkeypatch):
    monkeypatch.setattr(d, '_local_identity', lambda _: None)
    read = Mock(side_effect=[inspect(), frame(b'password=fix') + frame(b'ture! my-credential\n'), inspect()])
    monkeypatch.setattr(d, '_get', read)
    out = run(credentials=Mock(literals=lambda: ['my-credential']))
    payload = json.loads(out['stdout'])
    assert payload == {'id': ID, 'status': 'running', 'health': None, 'logs': 'password=[REDACTED] [REDACTED]\n'}
    assert [c.args[1] for c in read.call_args_list] == ['inspect', 'logs', 'inspect']


def test_refuses_log_if_container_identity_changes(monkeypatch):
    monkeypatch.setattr(d, '_local_identity', lambda _: None)
    monkeypatch.setattr(d, '_get', Mock(side_effect=[inspect(), frame(b'not authorized'), inspect(OTHER)]))
    out = run()
    assert out['error_code'] == 'DOCKER_ID_MISMATCH' and not out['stdout']


@pytest.mark.parametrize('raw,code', [(b'\x01', 'INVALID_FRAME'), (frame(b'x' * 32769), 'RESPONSE_SIZE'),
                                     (frame(b'pass\x1bword=text'), 'UNSAFE_LOG'),
                                     (frame(b'-----BEGIN PRIVATE KEY-----'), 'UNSAFE_LOG')],
                         ids=['short-frame', 'oversize', 'control-character', 'private-key'])
def test_malformed_or_unbounded_log_never_returns(raw, code):
    with pytest.raises(d.Denied, match=code):
        d._logs(raw, False, [])


def test_cancellation_happens_before_local_identity(monkeypatch):
    identity = Mock()
    monkeypatch.setattr(d, '_local_identity', identity)
    event = Event()
    event.set()
    assert run(cancel=event)['error_code'] == 'DOCKER_CANCELLED'
    identity.assert_not_called()

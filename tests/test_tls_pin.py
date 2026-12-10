"""Pinning has to be tested against a socket, not against a helper.

The failure this guards is silent: if the pin check runs *after* the request is
written, the bearer token has already reached a stranger, and every other test
still passes. So the test drives the real `request()` against a real TLS server
and asserts the server received no request at all when the pin does not match.

The certificates are made here, not imported from the controller package: the
agent repo must be testable on its own, and the wire format (SPKI pin) is a
contract, not a shared implementation detail.
"""
import base64
import datetime as dt
import hashlib
import http.server
import json
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ai_ops_agent.agent import request, validate_config
from ai_ops_agent.tls import pin_from_file, spki_pin_from_der


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _write_private(path, data):
    path.write_bytes(data)


def _make_certificates(directory, hosts=("127.0.0.1",)):
    """A CA plus one leaf, written to `directory`, with its pin."""
    directory.mkdir(parents=True, exist_ok=True)
    ca_key, leaf_key = _key(), _key()
    now = dt.datetime.now(dt.timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hosts[0])])
    san = x509.SubjectAlternativeName([
        x509.IPAddress(__import__("ipaddress").ip_address(h))
        if _is_ip(h) else x509.DNSName(h) for h in hosts
    ])
    leaf = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(ca.subject).public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_pem = leaf.public_bytes(serialization.Encoding.PEM)
    (directory / "server.pem").write_bytes(leaf_pem)
    (directory / "fullchain.pem").write_bytes(leaf_pem + ca.public_bytes(serialization.Encoding.PEM))
    (directory / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    _write_private(directory / "server.key", leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    spki = leaf.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    pin = "sha256/" + base64.b64encode(hashlib.sha256(spki).digest()).decode()
    return {"ca": str(directory / "ca.pem"), "pin": pin, "dir": directory}


def _is_ip(value):
    import ipaddress
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    received: list = []

    def do_POST(self):  # noqa: N802 - stdlib naming
        length = int(self.headers.get("content-length") or 0)
        self.rfile.read(length)
        type(self).received.append(self.headers.get("authorization"))
        body = json.dumps({"ok": True}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def tls_server(tmp_path):
    info = _make_certificates(tmp_path / "tls")
    handler = type("Handler", (_Handler,), {"received": []})
    httpd = http.server.HTTPServer(("127.0.0.1", 0), handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(info["dir"] / "fullchain.pem"), str(info["dir"] / "server.key"))
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield {"port": httpd.server_address[1], "handler": handler, "info": info}
    httpd.shutdown()
    httpd.server_close()


def _controller(port, **extra):
    controller = {"name": "default", "url": "https://127.0.0.1:%d" % port,
                  "token": "t" * 40}
    controller.update(extra)
    return controller


def test_the_pinned_certificate_is_accepted(tls_server):
    controller = _controller(tls_server["port"], pin=tls_server["info"]["pin"],
                             ca_file=tls_server["info"]["ca"])
    assert request(controller, "/api/v1/agent/heartbeat", {"ts": 1}) == {"ok": True}
    assert tls_server["handler"].received == ["Bearer " + "t" * 40]


def test_a_pin_without_a_ca_file_still_verifies(tls_server):
    """The common deployment has no CA file on the agent: the pin *is* the trust."""
    controller = _controller(tls_server["port"], pin=tls_server["info"]["pin"])
    assert request(controller, "/api/v1/agent/heartbeat", {"ts": 1}) == {"ok": True}


def test_a_wrong_pin_is_rejected_before_the_token_is_sent(tls_server, tmp_path):
    other = _make_certificates(tmp_path / "other")["pin"]
    assert other != tls_server["info"]["pin"]
    with pytest.raises(Exception) as problem:
        request(_controller(tls_server["port"], pin=other), "/x", {"ts": 1})
    assert "pin" in str(problem.value).lower()
    # The whole point: the server never saw the request, so it never saw the token.
    assert tls_server["handler"].received == []


def test_a_ca_that_did_not_sign_the_certificate_is_rejected(tls_server, tmp_path):
    unrelated = _make_certificates(tmp_path / "other")
    with pytest.raises(Exception):
        request(_controller(tls_server["port"], ca_file=unrelated["ca"]), "/x", {"ts": 1})
    assert tls_server["handler"].received == []


def _config(tmp_path, **extra):
    base = {"asset_id": "a1", "allowed_users": ["ops"],
            "journal_dir": str(tmp_path / "journal"),
            "server_url": "https://10.1.2.3", "agent_token": "t" * 40}
    base.update(extra)
    return base


def test_config_accepts_a_well_formed_pin_and_ca(tmp_path):
    info = _make_certificates(tmp_path / "tls")
    validate_config(_config(tmp_path, pin=info["pin"], ca_file=info["ca"]))


def test_config_rejects_a_malformed_pin(tmp_path):
    with pytest.raises(ValueError):
        validate_config(_config(tmp_path, pin="sha256/short"))
    with pytest.raises(ValueError):
        validate_config(_config(tmp_path, pin="sha256/not base64 at all!!!!!!!!!!!!!!!!!!"))


def test_config_rejects_a_missing_ca_file(tmp_path):
    with pytest.raises(ValueError):
        validate_config(_config(tmp_path, ca_file=str(tmp_path / "nope.pem")))


def test_the_pin_is_computable_from_the_file_and_from_the_wire(tmp_path):
    info = _make_certificates(tmp_path / "tls")
    assert pin_from_file(info["dir"] / "server.pem") == info["pin"]
    leaf = x509.load_pem_x509_certificate((info["dir"] / "server.pem").read_bytes())
    assert spki_pin_from_der(leaf.public_bytes(serialization.Encoding.DER)) == info["pin"]

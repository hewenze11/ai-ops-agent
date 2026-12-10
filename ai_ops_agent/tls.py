"""How an agent proves it is talking to *its* controller, without a public CA.

The controller may present a certificate signed by a private CA the agent has
never heard of (``ca_file``), or one whose key the agent already knows
(``pin``), or -- for a real domain with a real certificate -- the system trust
store, which needs neither. All three end in the same place: the certificate
the server presented is the one this agent was told to expect.

Two rules this module refuses to bend:

* **The pin is checked before a single byte of the request is written.** The
  authorization header is the secret; a connection that fails pinning must not
  receive it. ``connect()`` is the only place where that ordering is
  guaranteed.
* **No pin means no pin.** If an operator configures a pin, a certificate that
  merely chains to a public CA is not good enough -- otherwise the pin
  silently stops being a pin the day someone swaps the certificate.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ssl
import urllib.request

PIN_PREFIX = "sha256/"


def spki_pin_from_der(der: bytes) -> str:
    """``sha256/<base64>`` over the SubjectPublicKeyInfo of a DER certificate.

    Pinning the key rather than the certificate lets the controller reissue its
    leaf with the same key without breaking every agent at once -- and the pin
    is computable from what the server presents, which is what makes it
    verifiable at all.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    cert = x509.load_der_x509_certificate(der)
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return PIN_PREFIX + base64.b64encode(hashlib.sha256(spki).digest()).decode()


def pin_from_file(path: str) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    data = open(path, "rb").read()
    try:
        cert = x509.load_pem_x509_certificate(data)
    except ValueError:
        cert = x509.load_der_x509_certificate(data)
    return spki_pin_from_der(cert.public_bytes(serialization.Encoding.DER))


def context_for(ca_file: str | None, pin: str | None) -> ssl.SSLContext:
    """The verification context implied by the controller's configuration.

    * ``ca_file``  -- chain must end at this CA (hostname still checked).
    * ``pin`` alone -- chain is unverifiable (we do not have the CA), so the
      handshake itself only proves *some* certificate; the pin is the anchor.
      Hostname checking is meaningless against a bare IP anyway.
    * neither      -- the system trust store, i.e. a public certificate.
    """
    if ca_file:
        context = ssl.create_default_context(cafile=ca_file)
    elif pin:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    else:
        return ssl.create_default_context()
    if pin:
        context.check_hostname = False
    return context


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that checks the pin before anything is sent."""

    def __init__(self, *args, pin: str | None = None, **kwargs):
        self._pin = pin
        super().__init__(*args, **kwargs)

    def connect(self):
        super().connect()
        if not self._pin:
            return
        der = self.sock.getpeercert(binary_form=True)
        if not der:
            self.close()
            raise ssl.SSLError("controller did not present a certificate")
        actual = spki_pin_from_der(der)
        if not hmac.compare_digest(actual, self._pin):
            # Close first: the request (and its bearer token) has not been
            # written yet, and after this exception it never will be.
            self.close()
            raise ssl.SSLError(
                "controller certificate does not match AI_OPS pin: expected %s, got %s"
                % (self._pin, actual))


class PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext, pin: str | None):
        super().__init__(context=context)
        self._pin = pin

    def https_open(self, req):
        return self.do_open(self._connection, req, context=self._context)

    def _connection(self, host, **kwargs):
        kwargs.pop("check_hostname", None)
        return PinnedHTTPSConnection(host, pin=self._pin, **kwargs)


def opener_for(controller) -> urllib.request.OpenerDirector:
    """Opener for one controller view (``url``, ``token``, ``ca_file``, ``pin``).

    Proxies are deliberately not used: the request carries a credential, and an
    environment-provided proxy would be an unannounced third party.
    """
    from .agent import NoRedirect

    pin = controller.get("pin")
    ca_file = controller.get("ca_file")
    url = controller.get("url") or controller.get("server_url") or ""
    handlers = [urllib.request.ProxyHandler({}), NoRedirect()]
    if url.startswith("https://"):
        handlers.append(PinnedHTTPSHandler(context_for(ca_file, pin), pin))
    return urllib.request.build_opener(*handlers)

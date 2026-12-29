"""An authority for the tests: certificates made to order, as SPIRE makes them for its workloads."""
import hashlib
import itertools
import ssl
import tempfile
import time
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer

from agent_identity_bench.certificate import RSA_SHA256, _integer, _oid, _parts, _value, private_key, public_key, signed
from tests.keys import key

NUMBERS = {"CN": "2.5.4.3", "SERIALNUMBER": "2.5.4.5", "C": "2.5.4.6", "O": "2.5.4.10"}
NO_CHECK_TIME = 0x200000                            # X509_V_FLAG_NO_CHECK_TIME, which Python has no name for
_serial = itertools.count(1000)


def name(*parts):
    """From its parts in the order they are written: ("C", "US"), ("O", "SPIRE"), ("CN", "planner")."""
    return _value(0x30, *(_value(0x31, _value(0x30, _oid(NUMBERS[word]), _value(0x0C, text.encode()))) for word, text in parts))


def key_id(public):
    return hashlib.sha256(_parts(_parts(public)[0][1])[1][1][1:]).digest()[:20]


def moment(at):
    text = datetime.fromtimestamp(at, timezone.utc).strftime("%Y%m%d%H%M%SZ").encode()
    return _value(0x18, text) if text >= b"2050" else _value(0x17, text[2:])


def extension(number, content, critical=False):
    return _value(0x30, _oid(number), *([b"\x01\x01\xff"] if critical else []), _value(0x04, content))


def issue(subject, public, issuer, signer, begin, end, *, uris=(), dns_names=(), authority=False):
    """`authority`: it may sign others. All that a strict reader of RFC 5280 asks for is there."""
    alternatives = [_value(0x86, uri.encode()) for uri in uris] + [_value(0x82, dns.encode()) for dns in dns_names]
    extensions = [extension("2.5.29.19", _value(0x30, *([b"\x01\x01\xff"] if authority else [])), critical=True),
                  extension("2.5.29.15", _value(0x03, b"\x01\x06" if authority else b"\x03\xa8"), critical=True),
                  extension("2.5.29.14", _value(0x04, key_id(public))),
                  extension("2.5.29.35", _value(0x30, _value(0x80, key_id(public_key(signer)))))]
    if not authority:                               # for either end of a connection
        extensions.append(extension("2.5.29.37", _value(0x30, _oid("1.3.6.1.5.5.7.3.1"), _oid("1.3.6.1.5.5.7.3.2"))))
    if alternatives:
        extensions.append(extension("2.5.29.17", _value(0x30, *alternatives)))
    return signed(b"".join((_value(0xA0, b"\x02\x01\x02"), _integer(next(_serial)), RSA_SHA256, issuer,
                            _value(0x30, moment(begin), moment(end)), subject, public, _value(0xA3, _value(0x30, *extensions)))), signer)



def authority_name(number):
    """What SPIRE calls an authority it makes: the same each time but for its number."""
    return name(("C", "US"), ("O", "SPIFFE"), ("SERIALNUMBER", str(number)))


ROOT = authority_name(77)
ROOT_NAME = "SERIALNUMBER=77,O=SPIFFE,C=US"


def authority(subject, its, begin, end, above=None):
    """The authority called `subject`, whose key is `its`. By itself, or by the one `above` it, given as a name and a key."""
    issuer, signer = above or (subject, its)
    return issue(subject, public_key(key(its)), issuer, key(signer), begin, end, authority=True)


def root(begin, end):
    return authority(ROOT, "root", begin, end)


class TlsServer(ThreadingHTTPServer):
    """Asks every caller for a certificate, and takes one of `authority` or none. Its own is for `localhost`, by the same one."""
    daemon_threads = True

    def __init__(self, handler, authority, behind=None):
        """`behind`: the server the handler is to take for its own, where that is another one. Its clock is then not the
        world's, and how long a certificate counts is for it to say."""
        super().__init__(("127.0.0.1", 0), handler)
        self._behind = behind or self
        self.url = f"https://localhost:{self.server_address[1]}"
        self._tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.shows(ROOT, "root")
        self._tls.verify_mode = ssl.CERT_OPTIONAL
        self._tls.load_verify_locations(authority)
        self.trust = lambda pem: self._tls.load_verify_locations(cadata=pem)
        if behind:
            self._tls.verify_flags |= NO_CHECK_TIME

    def asks_nobody(self):
        self._tls.verify_mode = ssl.CERT_NONE

    def shows(self, issuer, signer):
        """From now on a certificate by that authority, given as a name and a key."""
        now = time.time()
        with tempfile.NamedTemporaryFile("w") as file:
            file.write(issue(name(("CN", "localhost")), public_key(key("server")), issuer, key(signer), now - 10, now + 3600, dns_names=["localhost"])
                       + private_key(key("server")))
            file.flush()
            self._tls.load_cert_chain(file.name)

    def finish_request(self, request, client_address):
        """In the caller's own thread, so that nobody waits for somebody else's handshake."""
        try:
            with self._tls.wrap_socket(request, server_side=True) as connection:
                self.RequestHandlerClass(connection, client_address, self._behind)
        except (ssl.SSLError, ConnectionError):
            pass

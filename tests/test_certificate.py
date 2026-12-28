import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path

from agent_identity_bench import certificate
from agent_identity_bench.certificate import CertificateError
from tests.certificates import ROOT, issue, name, root
from tests.keys import key


def openssl(*args, **options):
    return subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, text=True, **options).stdout


class ReadingTests(unittest.TestCase):
    """Certificates OpenSSL made, so that nothing here is only as right as this module's own writing."""

    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.tmp = Path(folder.name)

    def made(self, subject, *options, kind="P-256"):
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", f"ec_paramgen_curve:{kind}", "-nodes", "-keyout", self.tmp / "key", "-out", self.tmp / "crt",
                "-subj", subject, "-days", 2, *options)
        return (self.tmp / "crt").read_text()

    def test_it_reads_what_openssl_reads(self):
        text = self.made("/C=US/O=SPIRE/CN=planner.aib.svc", "-addext", "subjectAltName=DNS:planner.aib.svc,URI:spiffe://aib.local/ns/aib/sa/planner",
                         "-set_serial", 2**127 + 5)
        found = certificate.read(text)
        self.assertEqual((found.subject, found.issuer), ("CN=planner.aib.svc,O=SPIRE,C=US",) * 2)
        self.assertEqual((found.uris, found.dns_names), (("spiffe://aib.local/ns/aib/sa/planner",), ("planner.aib.svc",)))
        self.assertEqual((found.serial, found.not_after - found.not_before), (2**127 + 5, 2 * 86400))
        said = openssl("x509", "-in", self.tmp / "crt", "-noout", "-enddate").partition("=")[2].strip()
        self.assertEqual(found.not_after, ssl.cert_time_to_seconds(said))

    def test_the_key_and_the_one_that_signed_it_have_the_names_openssl_gives_them(self):
        found = certificate.read(self.made("/CN=x"))
        said = openssl("x509", "-in", self.tmp / "crt", "-noout", "-text")
        written = said.partition("Subject Key Identifier:")[2].split()[0].replace(":", "").lower()
        self.assertEqual(found.key_id, written)
        self.assertIn(found.signer_id, ("", written))       # it signed itself, which some releases of OpenSSL write down and some do not
        leaf = certificate.read(issue(name(("CN", "x")), certificate.public_key(key("leaf")), ROOT, key("root"), 0, 9))
        authority = certificate.read(root(0, 9))
        self.assertEqual((leaf.signer_id, len(leaf.key_id)), (authority.key_id, 40))
        self.assertNotEqual(leaf.key_id, authority.key_id)

    def test_a_name_is_written_as_keycloak_writes_it(self):
        for subject, written in (("/C=US/O=SPIFFE/serialNumber=1234", "SERIALNUMBER=1234,O=SPIFFE,C=US"), (r"/O=a, b\+c/CN= x#", r"CN=\ x#,O=a\, b\+c"),
                                 ("/CN=#1", r"CN=\#1"), ("/CN=x ", "CN=x\\ "), ("/title=T", "2.5.4.12=#0c0154")):
            with self.subTest(subject):
                self.assertEqual(certificate.read(self.made(subject)).subject, written)

    def test_it_reads_the_first_one_of_several_and_not_the_key(self):
        first = self.made("/CN=leaf")
        both = (self.tmp / "key").read_text() + first + self.made("/CN=authority")
        self.assertEqual(certificate.read(both).subject, "CN=leaf")
        self.assertEqual([label for label, _ in certificate.blocks(both)], ["PRIVATE KEY", "CERTIFICATE", "CERTIFICATE"])

    def test_what_is_not_a_certificate_is_an_error_of_its_own(self):
        good = self.made("/CN=x")
        data = certificate.blocks(good)[0][1]
        for bad in ("", "s3cret", (self.tmp / "key").read_text(), certificate.pem("CERTIFICATE", b""), certificate.pem("CERTIFICATE", b"\x30\x80\x00\x00"),
                    certificate.pem("CERTIFICATE", b"\x30\x03\x02\x01\x01"), good.replace("MII", "M!I", 1), *(certificate.pem("CERTIFICATE", data[:cut]) for cut in range(1, len(data), 7))):
            with self.assertRaises(CertificateError):
                certificate.read(bad)

    def test_pem_is_written_as_it_was_read(self):
        text = self.made("/CN=x")
        self.assertEqual(certificate.pem(*certificate.blocks(text)[0]), text)


NOW = 1_798_300_000.0


class ForgeryTests(unittest.TestCase):
    """What this module writes, and what the tests' own authority does, read by OpenSSL."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.real = issue(name(("C", "US"), ("O", "SPIRE")), certificate.public_key(key("leaf")), ROOT, key("root"), NOW - 10, NOW + 300,
                          uris=["spiffe://aib.local/x"], dns_names=["a", "b"])

    def verify(self, leaf, at=NOW):
        (self.tmp / "root").write_text(root(NOW - 10, NOW + 86400))
        (self.tmp / "leaf").write_text(leaf)
        return subprocess.run(["openssl", "verify", "-x509_strict", "-purpose", "sslclient", "-attime", str(int(at)), "-CAfile", str(self.tmp / "root"),
                               str(self.tmp / "leaf")], capture_output=True, text=True)

    def test_a_forgery_says_what_the_original_says_and_only_the_signature_is_wrong(self):
        self.assertEqual(self.verify(self.real).returncode, 0, self.verify(self.real).stderr)
        self.assertIn("certificate has expired", self.verify(self.real, NOW + 301).stderr)
        fake = certificate.forged(self.real, key("other"))
        self.assertIn("certificate signature failure", self.verify(fake).stderr)
        was, now = certificate.read(self.real), certificate.read(fake)
        self.assertEqual(replace(now, public_key=was.public_key), was)
        self.assertEqual(now.public_key, certificate.public_key(key("other")))

    def test_what_the_tests_authority_writes_reads_back(self):
        found = certificate.read(self.real)
        self.assertEqual((found.subject, found.issuer), ("O=SPIRE,C=US", "SERIALNUMBER=77,O=SPIFFE,C=US"))
        self.assertEqual((found.not_before, found.not_after, found.uris, found.dns_names), (NOW - 10, NOW + 300, ("spiffe://aib.local/x",), ("a", "b")))
        self.assertEqual(certificate.read(root(NOW, 2524608005)).not_after, 2524608005, "from 2050 on the year has four digits")

    def test_the_key_is_one_openssl_can_use(self):
        (self.tmp / "key").write_text(certificate.private_key(key("leaf")))
        self.assertIn("RSA key ok", openssl("rsa", "-in", self.tmp / "key", "-check", "-noout"))
        self.assertEqual(certificate.blocks(openssl("pkey", "-in", self.tmp / "key", "-pubout"))[0][1], certificate.public_key(key("leaf")))


class ClaimedKeyTests(unittest.TestCase):
    """A certificate presented with a key that is not its own, over a real connection."""

    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.tmp = Path(folder.name)

    def presented(self, crt, secret, version):
        """What a server that trusts the certificate says to whoever presents it with this key."""
        (self.tmp / "client").write_text(crt + secret)
        there, here = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER), ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        there.load_cert_chain(self.tmp / "server")
        there.verify_mode, here.check_hostname, here.verify_mode, here.maximum_version = ssl.CERT_REQUIRED, False, ssl.CERT_NONE, version
        there.load_verify_locations(cadata=crt)
        here.load_cert_chain(self.tmp / "client")
        ours, theirs = socket.socketpair()
        self.addCleanup(theirs.close)

        def serve():
            try:
                with there.wrap_socket(theirs, server_side=True) as connection:
                    connection.sendall(b"welcome")
            except ssl.SSLError:
                pass
        thread = threading.Thread(target=serve)
        thread.start()
        self.addCleanup(thread.join)
        with here.wrap_socket(ours) as connection:
            return connection.recv(100)

    def test_openssl_presents_it_and_the_other_side_is_not_taken_in(self):
        for kind in (("ec", "-pkeyopt", "ec_paramgen_curve:P-256"), ("ec", "-pkeyopt", "ec_paramgen_curve:P-384"), ("rsa:2048",)):
            openssl("req", "-x509", "-newkey", *kind, "-nodes", "-keyout", self.tmp / "key", "-out", self.tmp / "crt", "-subj", "/CN=x", "-days", 2)
            crt, secret = (self.tmp / "crt").read_text(), (self.tmp / "key").read_text()
            (self.tmp / "server").write_text(crt + secret)
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                with self.subTest(kind=kind[-1], version=version.name):
                    self.assertEqual(self.presented(crt, secret, version), b"welcome")
                    with self.assertRaisesRegex(ssl.SSLError, "ALERT_DECRYPT_ERROR|alert decrypt error"):
                        self.presented(crt, certificate.claimed_key(crt), version)

    def test_a_key_of_another_kind_is_said_to_be_one(self):
        openssl("req", "-x509", "-newkey", "ed25519", "-nodes", "-keyout", self.tmp / "key", "-out", self.tmp / "crt", "-subj", "/CN=x", "-days", 2)
        with self.assertRaisesRegex(CertificateError, "no key can be made up for 1.3.101.112"):
            certificate.claimed_key((self.tmp / "crt").read_text())


if __name__ == "__main__":
    unittest.main()

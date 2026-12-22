import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from agent_identity_bench import jose
from agent_identity_bench.jose import PublicKey, TokenError, b64url, b64url_decode, sign_jwt, verify_jwt
from tests.keys import key

# RFC 7515, appendix A.2: the public half of the key, and the complete token.
RFC7515_KEY = {"kty": "RSA", "e": "AQAB", "n": (
    "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs"
    "D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV"
    "MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ")}
RFC7515_INPUT = b"eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
RFC7515_SIGNATURE = (
    "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZ"
    "cAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-e"
    "OkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw")


class SignatureTests(unittest.TestCase):
    def test_the_rfc_7515_example_verifies_and_a_changed_byte_does_not(self):
        public, signature = PublicKey.from_jwk(RFC7515_KEY), b64url_decode(RFC7515_SIGNATURE)
        self.assertTrue(public.verify(RFC7515_INPUT, signature))
        self.assertFalse(public.verify(RFC7515_INPUT + b"x", signature))
        self.assertFalse(public.verify(RFC7515_INPUT, bytes([signature[0] ^ 1]) + signature[1:]))
        self.assertFalse(public.verify(RFC7515_INPUT, signature[1:]))

    def test_the_rfc_7638_thumbprint_of_a_key_ignores_its_other_members(self):
        plain = PublicKey.from_jwk(RFC7515_KEY).thumbprint
        self.assertEqual(PublicKey.from_jwk({**RFC7515_KEY, "kid": "a", "use": "sig"}).thumbprint, plain)
        self.assertEqual(len(b64url_decode(plain)), 32)

    @unittest.skipUnless(shutil.which("openssl"), "openssl is not installed")
    def test_openssl_accepts_what_this_module_signs(self):
        private = key("openssl")
        message = b"signed here, checked there"
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "sig").write_bytes(private.sign(message))
            (folder / "msg").write_bytes(message)
            config = f"asn1=SEQUENCE:k\n[k]\nn=INTEGER:0x{private.public.n:x}\ne=INTEGER:0x{private.public.e:x}\n"
            (folder / "asn1.cnf").write_text(config)
            subprocess.run(["openssl", "asn1parse", "-genconf", folder / "asn1.cnf", "-out", folder / "pkcs1.der", "-noout"],
                           check=True, capture_output=True)
            subprocess.run(["openssl", "rsa", "-RSAPublicKey_in", "-inform", "DER", "-in", folder / "pkcs1.der",
                            "-pubout", "-out", folder / "pub.pem"], check=True, capture_output=True)
            done = subprocess.run(["openssl", "dgst", "-sha256", "-verify", folder / "pub.pem", "-signature", folder / "sig",
                                   folder / "msg"], capture_output=True, text=True)
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "Verified OK"), done.stderr)


class TokenTests(unittest.TestCase):
    def setUp(self):
        self.key = key("issuer")
        self.keys = {"k1": self.key.public}

    def token(self, claims=None, **header):
        return sign_jwt(claims or {"sub": "alice"}, self.key, {"kid": "k1", **header})

    def test_a_signed_token_comes_back_as_its_claims(self):
        self.assertEqual(verify_jwt(self.token({"sub": "alice", "n": 1}), self.keys), {"sub": "alice", "n": 1})

    def refused(self, token, why, keys=None):
        with self.assertRaisesRegex(TokenError, why):
            verify_jwt(token, self.keys if keys is None else keys)

    def test_the_token_does_not_choose_how_it_is_verified(self):
        body = b64url(b'{"sub":"mallory"}')
        self.refused(f"{b64url(json.dumps({'alg': 'none', 'kid': 'k1'}).encode())}.{body}.", "alg 'none'")
        self.refused(self.token(alg="HS256"), "alg 'HS256'")
        self.refused(self.token(crit=["exp"], exp=1), "critical")

    def test_another_key_an_unknown_kid_and_a_missing_kid_are_refused(self):
        self.refused(self.token(), "does not verify", {"k1": key("other").public})
        self.refused(self.token(kid="k2"), "no key 'k2'")
        self.refused(self.token(kid=None), "no key None")

    def test_a_changed_payload_is_refused(self):
        head, _, signature = self.token().split(".")
        bob = b64url(b'{"sub":"bob"}')
        self.refused(f"{head}.{bob}.{signature}", "does not verify")

    def test_malformed_tokens_raise_token_error_and_nothing_else(self):
        for bad in ("", "a.b", "a.b.c.d", "é.b.c", "!!.!!.!!", f"{b64url(b'[]')}.{b64url(b'{}')}.AA", f"{b64url(b'{}')}.{b64url(b'1')}.AA",
                    f"{b64url(b'{')}.{b64url(b'{}')}.AA", f"{b64url(b'[' * 100000)}.{b64url(b'{}')}.AA", None):
            with self.subTest(token=str(bad)[:20]), self.assertRaises(TokenError):
                verify_jwt(bad, self.keys)

    def test_keys_that_are_not_rsa_or_are_short_are_refused(self):
        short = PublicKey((1 << 1023) | 1, 65537).jwk()
        for jwk in ({"kty": "EC"}, {"kty": "RSA", "n": 5, "e": "AQAB"}, short, {**RFC7515_KEY, "e": "AQ"}):
            with self.subTest(kty=jwk.get("kty")), self.assertRaises(TokenError):
                PublicKey.from_jwk(jwk)

    def test_a_private_key_does_not_print_its_secret(self):
        for secret in (self.key.p, self.key.q):
            self.assertNotIn(str(secret), repr(self.key))
        self.assertIn(self.key.public.thumbprint, repr(self.key))

    def test_a_generated_key_has_the_length_asked_for(self):
        self.assertEqual(self.key.public.n.bit_length(), 2048)
        self.assertEqual(jose.PublicKey.from_jwk(self.key.public.jwk()), self.key.public)

"""Certificates on the standard library: what one says, a forgery of it, and a key that only claims to be the one it was made for.

Python can present a certificate and check a server's, but reads only the authorities out of a file and writes nothing. The
checks need a little more: until when a workload's certificate counts, whom it names, and a forgery to try. This is measuring
equipment like jose.py: it reads what SPIRE writes, verifies nothing, and signs with RSA alone.
"""
from __future__ import annotations

import base64
import binascii
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone

from .jose import PrivateKey

_SEQUENCE, _INTEGER, _BITS, _OCTETS, _OID = 0x30, 0x02, 0x03, 0x04, 0x06
_UTF8, _PRINTABLE, _IA5, _UTC, _GENERALIZED = 0x0C, 0x13, 0x16, 0x17, 0x18
_TEXT = {_UTF8, _PRINTABLE, _IA5}
# The parts of a name, as RFC 2253 writes them, and the one more that Keycloak has a word for (CertificateValidator.java).
_WORDS = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "STREET", "2.5.4.10": "O", "2.5.4.11": "OU",
          "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID", "2.5.4.5": "SERIALNUMBER"}
_SAN, _OWN_KEY, _SIGNERS_KEY = "2.5.29.17", "2.5.29.14", "2.5.29.35"
_RSA, _EC = "1.2.840.113549.1.1.1", "1.2.840.10045.2.1"
_DNS, _URI = 0x82, 0x86
_NULL = b"\x05\x00"
_BLOCK = re.compile(r"-----BEGIN ([A-Z ]+)-----\s+(.*?)-----END \1-----", re.S)


class CertificateError(ValueError):
    """Not a certificate, or not one this module can read."""


# --- DER --------------------------------------------------------------------------------------------------------------

def _parts(data: bytes) -> list[tuple[int, bytes, bytes]]:
    """Every value in `data`, one after the other: its tag, its content, and all of its bytes."""
    found, at = [], 0
    while at < len(data):
        if at + 2 > len(data):
            raise CertificateError("a value is cut off")
        tag, size, start = data[at], data[at + 1], at + 2
        if tag & 0x1F == 0x1F or size == 0x80:
            raise CertificateError("a value is not written the way DER writes it")
        if size > 0x80:
            start += size - 0x80
            size = int.from_bytes(data[at + 2:start], "big")
        if start + size > len(data):
            raise CertificateError("a value is cut off")
        found.append((tag, data[start:start + size], data[at:start + size]))
        at = start + size
    return found


def _value(tag: int, *content: bytes) -> bytes:
    body = b"".join(content)
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def _integer(number: int) -> bytes:
    return _value(_INTEGER, number.to_bytes(number.bit_length() // 8 + 1, "big"))


def _number(content: bytes) -> str:
    """An object identifier in its dotted form."""
    values, value = [], 0
    for byte in content:
        value = value << 7 | byte & 0x7F
        if not byte & 0x80:
            values.append(value)
            value = 0
    if not values:
        raise CertificateError("an object identifier is empty")
    first = min(values[0] // 40, 2)
    return ".".join(map(str, (first, values[0] - 40 * first, *values[1:])))


def _oid(dotted: str) -> bytes:
    first, second, *rest = map(int, dotted.split("."))
    out = b""
    for value in (first * 40 + second, *rest):
        groups = [value & 0x7F]
        while value := value >> 7:
            groups.append(value & 0x7F | 0x80)
        out += bytes(reversed(groups))
    return _value(_OID, out)


RSA_SHA256 = _value(_SEQUENCE, _oid("1.2.840.113549.1.1.11"), _NULL)


# --- PEM --------------------------------------------------------------------------------------------------------------

def blocks(text: str) -> list[tuple[str, bytes]]:
    """What a PEM text holds, in its order: the label of each block and its bytes."""
    try:
        return [(label, base64.b64decode("".join(body.split()), validate=True)) for label, body in _BLOCK.findall(text)]
    except binascii.Error as exc:
        raise CertificateError(f"not PEM: {exc}") from exc


def pem(label: str, data: bytes) -> str:
    lines = base64.b64encode(data).decode()
    return "\n".join([f"-----BEGIN {label}-----", *(lines[at:at + 64] for at in range(0, len(lines), 64)), f"-----END {label}-----"]) + "\n"


def shown(text: str) -> str:
    """What the other side sees of a certificate and its key: all but the key."""
    return "".join(each(text))


def each(text: str) -> list[str]:
    """The certificates in a PEM text, each by itself."""
    return [pem(kind, content) for kind, content in blocks(text) if kind == "CERTIFICATE"]


def sequence(data: bytes) -> list[bytes]:
    """The certificates in DER written one after the other, which is how the SPIFFE Workload API hands over a chain."""
    return [whole for _, _, whole in _parts(data)]


# --- reading ----------------------------------------------------------------------------------------------------------

def _written(tag: int, content: bytes) -> str | None:
    try:
        return content.decode("utf-8") if tag in _TEXT else None
    except UnicodeDecodeError:
        return None


def _name(data: bytes) -> str:
    """A name as RFC 2253 writes it, last part first: the form in which Keycloak compares one with what a client was given."""
    out = []
    for _, relative, _ in reversed(_parts(data)):
        pairs = []
        for _, pair, _ in _parts(relative):
            (_, number, _), (tag, content, whole) = _parts(pair)
            kind, text = _number(number), _written(tag, content)
            if kind not in _WORDS or text is None:
                pairs.append(f"{_WORDS.get(kind, kind)}=#{whole.hex()}")
                continue
            text = re.sub(r'([,+"\\<>;])', r"\\\1", text)
            text = re.sub(r"^([ #])", r"\\\1", text)
            pairs.append(f"{_WORDS[kind]}={re.sub(r' $', lambda _: chr(92) + ' ', text)}")
        out.append("+".join(pairs))
    return ",".join(out)


def _time(tag: int, content: bytes) -> float:
    try:
        return datetime.strptime(content.decode("ascii"), {_UTC: "%y%m%d%H%M%SZ", _GENERALIZED: "%Y%m%d%H%M%SZ"}[tag]).replace(tzinfo=timezone.utc).timestamp()
    except (KeyError, ValueError) as exc:
        raise CertificateError("a time in the certificate is not one") from exc


@dataclass(frozen=True)
class Certificate:
    subject: str
    issuer: str
    serial: int
    not_before: float
    not_after: float
    uris: tuple[str, ...]                           # a SPIFFE ID is one of these, and nowhere in the subject
    dns_names: tuple[str, ...]
    public_key: bytes                               # with its algorithm in front
    key_id: str = ""                                # what its own key is called, and the key that signed it: an authority
    signer_id: str = ""                             # that makes itself a new key may keep its name, but not this


def _fields(text: str) -> list[tuple[int, bytes, bytes]]:
    """What the first certificate in a PEM text has signed: version, number, algorithm, issuer, life, subject, key, extensions."""
    found = next((data for label, data in blocks(text) if label == "CERTIFICATE"), None)
    if found is None:
        raise CertificateError("there is no certificate in it")
    try:
        fields = _parts(_parts(_parts(found)[0][1])[0][1])
        if len(fields) < 7 or fields[0][0] != 0xA0:     # without a version it is from before there were extensions
            raise CertificateError("not a certificate this module can read")
        return fields
    except IndexError as exc:
        raise CertificateError("not a certificate this module can read") from exc


def read(text: str) -> Certificate:
    """The first certificate in a PEM text, which is the one whose key the holder has. Nothing about it is verified."""
    try:
        _, (_, serial, _), _, issuer, (_, times, _), subject, key, *more = _fields(text)
        extensions = {number: value for tag, content, _ in more if tag == 0xA3 for number, value in _extensions(content)}
        alternatives = [(tag, name) for tag, name, _ in _parts(_parts(extensions[_SAN])[0][1])] if _SAN in extensions else []
        own = _parts(extensions[_OWN_KEY])[0][1].hex() if _OWN_KEY in extensions else ""
        signers = _parts(_parts(extensions[_SIGNERS_KEY])[0][1]) if _SIGNERS_KEY in extensions else []
        begin, end = (_time(tag, content) for tag, content, _ in _parts(times))
    except (IndexError, ValueError) as exc:
        raise exc if isinstance(exc, CertificateError) else CertificateError("not a certificate this module can read") from exc
    names = {kind: tuple(content.decode("ascii", "replace") for tag, content in alternatives if tag == kind) for kind in (_URI, _DNS)}
    return Certificate(_name(subject[1]), _name(issuer[1]), int.from_bytes(serial, "big"), begin, end, names[_URI], names[_DNS],
                       key[2], own, next((content.hex() for tag, content, _ in signers if tag == 0x80), ""))


def _extensions(data: bytes) -> list[tuple[str, bytes]]:
    """The number of each, and its value."""
    found = []
    for _, extension, _ in _parts(_parts(data)[0][1]):
        number, *_, (_, content, _) = _parts(extension)
        found.append((_number(number[1]), content))
    return found


# --- a forgery --------------------------------------------------------------------------------------------------------

def public_key(key: PrivateKey) -> bytes:
    return _value(_SEQUENCE, _value(_SEQUENCE, _oid(_RSA), _NULL), _value(_BITS, b"\x00", _value(_SEQUENCE, _integer(key.public.n), _integer(key.public.e))))


def signed(fields: bytes, key: PrivateKey) -> str:
    """A certificate that says `fields`, whose algorithm has to be this one, with the signature of `key`."""
    body = _value(_SEQUENCE, fields)
    return pem("CERTIFICATE", _value(_SEQUENCE, body, RSA_SHA256, _value(_BITS, b"\x00", key.sign(body))))


def forged(text: str, key: PrivateKey) -> str:
    """The same certificate for another key, signed with that key too: every name, date and number is the original's."""
    version, serial, _, issuer, times, subject, _, *more = (whole for _, _, whole in _fields(text))
    return signed(b"".join((version, serial, RSA_SHA256, issuer, times, subject, public_key(key), *more)), key)


def private_key(key: PrivateKey) -> str:
    return _rsa_key(key.public.n, key.public.e, key.p, key.q)


def _rsa_key(n: int, e: int, p: int, q: int) -> str:
    d = pow(e, -1, (p - 1) * (q - 1))
    numbers = _value(_SEQUENCE, *map(_integer, (0, n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p))))
    return pem("PRIVATE KEY", _value(_SEQUENCE, _integer(0), _value(_SEQUENCE, _oid(_RSA), _NULL), _value(_OCTETS, numbers)))


def claimed_key(text: str) -> str:
    """A key file for the first certificate in `text`, made by somebody who has only the certificate.

    A key file names the public key beside the secret, and OpenSSL compares that alone with the certificate. So this one lets
    it present a certificate whose key it does not have, and what comes of that is for the other side to say.
    """
    *_, (_, content, _) = _fields(text)[:7]
    algorithm, (_, bits, _) = _parts(content)
    kind = _number(_parts(algorithm[1])[0][1])
    if kind == _RSA:
        own = PrivateKey.generate()
        n, e = (int.from_bytes(number, "big") for _, number, _ in _parts(_parts(bits[1:])[0][1]))
        return _rsa_key(n, e, own.p, own.q)
    if kind != _EC:
        raise CertificateError(f"no key can be made up for {kind}")
    size = (len(bits) - 2) // 2                     # an uncompressed point: 04, and two numbers of the curve's size
    secret = b"\x00" + secrets.token_bytes(size - 1)
    return pem("PRIVATE KEY", _value(_SEQUENCE, _integer(0), algorithm[2], _value(_OCTETS, _value(
        _SEQUENCE, _integer(1), _value(_OCTETS, secret), _value(0xA1, _value(_BITS, bits))))))

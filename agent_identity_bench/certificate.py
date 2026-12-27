"""Certificates on the standard library: what one says, one made to order, and a key that is not the one it was made for.

Python can present a certificate and check a server's, but reads only the authorities out of a file and writes nothing. The
checks need a little more: until when a workload's certificate counts, whom it names, and a forgery to try. This is measuring
equipment like jose.py: it reads what SPIRE writes, verifies nothing, and signs with RSA alone.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone

from .jose import PrivateKey

_SEQUENCE, _SET, _INTEGER, _BITS, _OCTETS, _OID, _BOOLEAN = 0x30, 0x31, 0x02, 0x03, 0x04, 0x06, 0x01
_UTF8, _PRINTABLE, _IA5, _UTC, _GENERALIZED = 0x0C, 0x13, 0x16, 0x17, 0x18
_TEXT = {_UTF8, _PRINTABLE, _IA5}
# The parts of a name, as RFC 2253 writes them, and the one more that Keycloak has a word for (CertificateValidator.java).
_WORDS = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "STREET", "2.5.4.10": "O", "2.5.4.11": "OU",
          "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID", "2.5.4.5": "SERIALNUMBER"}
_NUMBERS = {word: number for number, word in _WORDS.items()}
_SAN, _BASIC, _USAGE, _EXTENDED, _KEY_ID, _AUTHORITY_ID = "2.5.29.17", "2.5.29.19", "2.5.29.15", "2.5.29.37", "2.5.29.14", "2.5.29.35"
_RSA, _RSA_SHA256, _EC = "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.11", "1.2.840.10045.2.1"
_DNS, _URI = 0x82, 0x86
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
    names: tuple[bytes, bytes]                      # issuer and subject as they are written, for a forgery to repeat
    public_key: bytes                               # with its algorithm in front


def read(text: str) -> Certificate:
    """The first certificate in a PEM text, which is the one whose key the holder has. Nothing about it is verified."""
    found = next((data for label, data in blocks(text) if label == "CERTIFICATE"), None)
    if found is None:
        raise CertificateError("there is no certificate in it")
    try:
        body = _parts(_parts(found)[0][1])[0][1]
        fields = _parts(body)
        if fields[0][0] == 0xA0:                    # the version, which only a certificate without extensions leaves out
            fields = fields[1:]
        (_, serial, _), _, issuer, (_, times, _), subject, key = fields[:6]
        alternatives = [name for field in fields[6:] if field[0] == 0xA3 for name in _alternatives(field[1])]
        begin, end = (_time(tag, content) for tag, content, _ in _parts(times))
    except (IndexError, ValueError) as exc:
        raise exc if isinstance(exc, CertificateError) else CertificateError("not a certificate this module can read") from exc
    names = {kind: tuple(content.decode("ascii", "replace") for tag, content in alternatives if tag == kind) for kind in (_URI, _DNS)}
    return Certificate(_name(subject[1]), _name(issuer[1]), int.from_bytes(serial, "big"), begin, end, names[_URI], names[_DNS],
                       (issuer[2], subject[2]), key[2])


def _alternatives(extensions: bytes) -> list[tuple[int, bytes]]:
    for _, extension, _ in _parts(_parts(extensions)[0][1]):
        number, *_, (_, content, _) = _parts(extension)
        if _number(number[1]) == _SAN:
            return [(tag, name) for tag, name, _ in _parts(_parts(content)[0][1])]
    return []

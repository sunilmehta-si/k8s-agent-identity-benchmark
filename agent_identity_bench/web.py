"""One HTTP request at a time, on the standard library, with nothing decided silently: no proxies, no redirects."""
from __future__ import annotations

import http.client
import json
import ssl
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from functools import cache
from http.cookiejar import CookieJar
from pathlib import Path

from .system import SystemFailure

LIMIT = 4 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


@dataclass(frozen=True)
class Response:
    status: int
    headers: http.client.HTTPMessage
    body: bytes
    url: str

    def json(self) -> object:
        try:
            return json.loads(self.body)
        except ValueError as exc:
            raise SystemFailure(f"{self.where}: answered {self.status} without JSON") from exc

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    @property
    def where(self) -> str:
        """The address without its query, which in a login flow carries codes."""
        return self.url.split("?", 1)[0]


class TlsRefused(SystemFailure):
    """The server ended the handshake over what was presented to it. Nothing was asked yet, and nothing answered."""

    def __init__(self, where: str, alert: str) -> None:
        super().__init__(f"{where}: the server ended the handshake: {alert}")
        self.alert = alert


@cache
def _trusted(authority: Path | None) -> ssl.SSLContext:
    """The authorities to accept, read once: left alone, urllib reads the system's again for every client, also for plain HTTP."""
    return ssl.create_default_context(cafile=str(authority) if authority else None)


def _presenting(identity: str, authority: Path | None) -> ssl.SSLContext:
    """With a certificate and its key to present. Python reads those from a file only, so for a moment there is one.

    TLS 1.2 at most: there a server says that it does not take a certificate before the handshake is over. In 1.3 the client is
    done first, and the refusal can be lost behind a request that is already on its way.
    """
    context = ssl.create_default_context(cafile=str(authority) if authority else None)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    with tempfile.NamedTemporaryFile("w", encoding="ascii") as file:        # for its owner alone, and gone at the end
        file.write(identity)
        file.flush()
        try:
            context.load_cert_chain(file.name)
        except ssl.SSLError as exc:
            raise SystemFailure(f"the certificate cannot be presented: {exc.reason or 'it has no key'}") from exc
    return context


def _refused(exc: Exception) -> str | None:
    """What the server said if it was the one to end the handshake: a TLS alert, in OpenSSL's words."""
    cause = getattr(exc, "reason", None)
    said = (cause.reason or "") if isinstance(cause, ssl.SSLError) else ""
    return said.partition("ALERT_")[2].replace("_", " ").lower() or None


class Browser:
    """A client that keeps cookies, as the sign-in pages need. One per sign-in, so no two share a session."""

    def __init__(self, timeout: float = 20, authority: Path | None = None, identity: str | None = None) -> None:
        """`authority`: the only certificate authority to accept, for a server that has its own. `identity`: a certificate and
        its key, in PEM, to present to a server that asks for one."""
        self._open = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect,
                                                 urllib.request.HTTPCookieProcessor(CookieJar()),
                                                 urllib.request.HTTPSHandler(context=_presenting(identity, authority) if identity else _trusted(authority))).open
        self._timeout = timeout

    def open(self, method: str, url: str, *, form: dict[str, str] | None = None, body: object = None,
             headers: dict[str, str] | None = None) -> http.client.HTTPResponse:
        """The answer with its body still to be read, for one that has no end. Whoever asked closes it."""
        if not url.startswith(("http://", "https://")):
            raise SystemFailure("refusing to open an address that is not http(s)")
        headers = {"User-Agent": "aib", **(headers or {})}
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
        elif body is not None:
            data = json.dumps(body).encode()
            headers.setdefault("Content-Type", "application/json")
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            return self._open(request, timeout=self._timeout)
        except urllib.error.HTTPError as error:             # 3xx, 4xx and 5xx are answers like any other here
            return error
        except (OSError, http.client.HTTPException) as exc:
            where = url.split("?", 1)[0]
            if said := _refused(exc):
                raise TlsRefused(where, said) from exc
            raise SystemFailure(f"{where}: {exc}") from exc

    def request(self, method: str, url: str, **options) -> Response:
        where = url.split("?", 1)[0]
        try:
            with self.open(method, url, **options) as answer:
                content = answer.read(LIMIT + 1)
                if len(content) > LIMIT:
                    raise SystemFailure(f"{where}: answered with more than {LIMIT} bytes")
                return Response(answer.status, answer.headers, content, url)
        except (OSError, http.client.HTTPException) as exc:
            raise SystemFailure(f"{where}: {exc}") from exc


def request(method: str, url: str, **options) -> Response:
    return Browser().request(method, url, **options)

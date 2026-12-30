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


def _presenting(identity: str | None, authority: Path | str | None) -> ssl.SSLContext:
    """With a certificate and its key to present, or none to a server that may want one. Python reads those from a file only, so
    for a moment there is one. `authority` is a file, or the text of one.

    TLS 1.2 at most: there a server says that it does not take a certificate before the handshake is over. In 1.3 the client is
    done first, and the refusal can be lost behind a request that is already on its way.
    """
    try:
        context = ssl.create_default_context(**({"cadata": authority} if isinstance(authority, str) else {"cafile": str(authority) if authority else None}))
    except ssl.SSLError as exc:
        raise SystemFailure(f"the authority to check the server by cannot be read: {exc.reason or exc}") from exc
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    if identity is None:
        return context
    with tempfile.NamedTemporaryFile("w", encoding="ascii") as file:        # for its owner alone, and gone at the end
        file.write(identity)
        file.flush()
        try:
            context.load_cert_chain(file.name)
        except ssl.SSLError as exc:
            raise SystemFailure(f"the certificate cannot be presented: {exc.reason or 'it has no key'}") from exc
    return context


def _refused(exc: Exception) -> str | None:
    """What the server said if it was the one to end the handshake: a TLS alert, in OpenSSL's words. urllib wraps the error."""
    cause = exc if isinstance(exc, ssl.SSLError) else getattr(exc, "reason", None)
    said = (cause.reason or "") if isinstance(cause, ssl.SSLError) else ""
    return said.partition("ALERT_")[2].replace("_", " ").lower() or None


class Browser:
    """A client that keeps cookies, as the sign-in pages need. One per sign-in, so no two share a session."""

    def __init__(self, timeout: float = 20, authority: Path | str | None = None, identity: str | None = None) -> None:
        """`authority`: the only certificate authority to accept, for a server that has its own: a file, or the text of one, which
        is for a server that may want a certificate. `identity`: that certificate and its key, in PEM, or None to come without."""
        shown = identity is not None or isinstance(authority, str)
        self._open = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect,
                                                 urllib.request.HTTPCookieProcessor(CookieJar()),
                                                 urllib.request.HTTPSHandler(context=_presenting(identity, authority) if shown else _trusted(authority))).open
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


class Ended(SystemFailure):
    """The connection is over: the server closed it, or had said with its last answer that there would be no other on it."""

    def __init__(self, where: str, why: str) -> None:
        super().__init__(f"{where}: {why}")
        self.why = why


class Connection:
    """One connection for as many requests as it lasts. When it is gone it stays gone: opening another is for the caller to do,
    because a server looks at a certificate only when a connection is opened."""

    def __init__(self, url: str, authority: str | None = None, identity: str | None = None, timeout: float = 20) -> None:
        """`authority`: whose word to take for the server's certificate, in PEM. `identity`: a certificate and its key, likewise."""
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise SystemFailure("refusing to open an address that is not http(s)")
        self.url = f"{parts.scheme}://{parts.netloc}"
        if parts.scheme == "https":
            self._http = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=timeout, context=_presenting(identity, authority))
        else:
            self._http = http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout)
        try:
            self._http.connect()
        except OSError as exc:
            self.close()
            if said := _refused(exc):
                raise TlsRefused(self.url, said) from exc
            raise SystemFailure(f"{self.url}: {exc}") from exc
        self._http.auto_open = 0                    # or it would quietly connect again
        self._why = "the server closed the connection"
        host, port = self._http.sock.getsockname()[:2]
        self.address = f"{host}:{port}"             # this end of it, as the server sees the caller where nothing is in between

    @property
    def server(self) -> str | None:
        """The certificate the server showed, in PEM, or None where it had none to show."""
        shown = self._http.sock.getpeercert(binary_form=True) if isinstance(self._http.sock, ssl.SSLSocket) else None
        return ssl.DER_cert_to_PEM_cert(shown) if shown else None

    def request(self, method: str, url: str, headers: dict[str, str] | None = None) -> Response:
        if not url.startswith(f"{self.url}/"):
            raise SystemFailure(f"the connection is to {self.url}, and not to where this is for")
        where = url.split("?", 1)[0]
        try:
            self._http.request(method, url.removeprefix(self.url), headers={"User-Agent": "aib", **(headers or {})})
            with self._http.getresponse() as answer:
                if answer.will_close:
                    self._why = "the last answer said it was the last on this connection" if answer.version > 10 else \
                        "the last answer was one of HTTP/1.0, after which there is no other"
                content = answer.read(LIMIT + 1)
                if len(content) > LIMIT:
                    raise SystemFailure(f"{where}: answered with more than {LIMIT} bytes")
                return Response(answer.status, answer.headers, content, url)
        except (http.client.NotConnected, http.client.RemoteDisconnected, ConnectionError, ssl.SSLEOFError) as exc:
            self.close()
            raise Ended(where, self._why) from exc
        except (OSError, http.client.HTTPException) as exc:
            self.close()
            raise SystemFailure(f"{where}: {exc}") from exc

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> Connection:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

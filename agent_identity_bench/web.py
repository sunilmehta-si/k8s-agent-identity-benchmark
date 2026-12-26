"""One HTTP request at a time, on the standard library, with nothing decided silently: no proxies, no redirects."""
from __future__ import annotations

import http.client
import json
import ssl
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


@cache
def _trusted(authority: Path | None) -> ssl.SSLContext:
    """The authorities to accept, read once: left alone, urllib reads the system's again for every client, also for plain HTTP."""
    return ssl.create_default_context(cafile=str(authority) if authority else None)


class Browser:
    """A client that keeps cookies, as the sign-in pages need. One per sign-in, so no two share a session."""

    def __init__(self, timeout: float = 20, authority: Path | None = None) -> None:
        """`authority`: the only certificate authority to accept, for a server that has its own."""
        self._open = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect,
                                                 urllib.request.HTTPCookieProcessor(CookieJar()),
                                                 urllib.request.HTTPSHandler(context=_trusted(authority))).open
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
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            return self._open(request, timeout=self._timeout)
        except urllib.error.HTTPError as error:             # 3xx, 4xx and 5xx are answers like any other here
            return error
        except (OSError, http.client.HTTPException) as exc:
            raise SystemFailure(f"{url.split('?', 1)[0]}: {exc}") from exc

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

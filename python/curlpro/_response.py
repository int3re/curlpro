"""Buffered responses and metadata shared by sync and async sessions."""
from __future__ import annotations

import json
import time
from typing import Any, TypedDict

from ._headers import Headers
from .challenge import Challenge, detect as detect_challenge
from .errors import ChallengeError, HTTPError
from .encoding import detect as detect_encoding, without_bom


class Preflight:
    """A CORS preflight the session sent before a request: the ``OPTIONS``
    and what the server answered. ``cached`` means no OPTIONS went out —
    an earlier answer, within its ``Access-Control-Max-Age``, still covered
    the method and the headers, which is how a browser avoids one per request."""

    __slots__ = ("url", "status", "headers", "cached")

    def __init__(self, url: str, status: int, headers: dict[str, list[str]], cached: bool = False):
        headers = Headers(headers)
        self.url = url
        self.status = status
        self.headers = headers
        self.cached = cached

    def __repr__(self) -> str:
        mark = " (cached)" if self.cached else ""
        return f"<Preflight {self.status} {self.url}{mark}>"


def _response(payload: dict, content: bytes, url: str, started: float) -> "Response":
    """A Response from a native answer; ``started`` is when the request began."""
    return Response(
        status=payload["status"],
        proto=payload.get("proto", ""),
        headers=payload.get("headers") or {},
        content=content,
        url=payload.get("url") or url,
        elapsed=time.perf_counter() - started,
        history=[Redirect(h.get("status", 0), h.get("url", ""), h.get("location", ""), h.get("headers"))
                 for h in payload.get("history") or []],
        preflights=_preflights(payload.get("preflights")),
        cache=payload.get("cache"),
    )


def _preflights(items: Any) -> list[Preflight]:
    return [Preflight(p.get("url", ""), p.get("status", 0), p.get("headers") or {}, bool(p.get("cached")))
            for p in items or []]


class Redirect:
    """One hop of a redirect chain: where the server answered, with what status
    and with which headers.

    ``headers`` is that hop's own response headers, a :class:`Headers` as the
    final response has. A ``Set-Cookie`` on an intermediate 302, the mark of an
    anti-bot that redirected, a ``Retry-After`` — all of it used to be gone by
    the time the last response arrived, and only the cookie jar remembered
    anything. ``r.history[0].header("set-cookie")`` reads one as a string.
    """

    __slots__ = ("status", "url", "location", "headers")

    def __init__(self, status: int, url: str, location: str, headers: Any = None):
        self.status = status
        self.url = url
        self.location = location
        #: This hop's response headers, looked up by any case.
        self.headers = Headers(headers)

    def header(self, name: str) -> "str | None":
        """The first value of one of this hop's headers, or None."""
        return self.headers.first(name)

    def __repr__(self) -> str:
        return f"<Redirect {self.status} {self.url} → {self.location}>"


class CacheInfo(TypedDict):
    """What :meth:`Session.cache_info` reports.

    ``enabled`` is False for a session without a cache, and the rest zero.
    ``dir`` is where the cache lives, ``""`` in memory; ``entries`` and
    ``bytes`` are what it holds now and ``max_bytes`` its limit. The counters
    are this session's: ``hits`` answered with no request, ``revalidated``
    answered by a 304, ``misses`` fetched whole, ``stored`` kept.
    """

    enabled: bool
    dir: str
    entries: int
    bytes: int
    max_bytes: int
    hits: int
    revalidated: int
    misses: int
    stored: int


#: A response's challenge before it was looked for.
_UNREAD = object()


class Response:
    """A server response."""

    __slots__ = ("status", "proto", "headers", "content", "url", "elapsed",
                 "history", "preflights", "cache", "_encoding", "_challenge")

    def __init__(self, status: int, proto: str, headers: dict[str, list[str]],
                 content: bytes, url: str = "", elapsed: float = 0.0,
                 history: list | None = None, preflights: list | None = None,
                 cache: str | None = None):
        self.status = status
        self.proto = proto
        #: Every header of the response; lookups ignore case (see Headers).
        self.headers = Headers(headers)
        self.content = content
        self.url = url
        #: Time of the whole request, redirects and retries included, in seconds.
        self.elapsed = elapsed
        #: The intermediate responses of a redirect chain, first to last.
        self.history: list[Redirect] = history or []
        #: The CORS preflights sent before the request and its hops, in
        #: order; empty when a browser would have sent none.
        self.preflights: list[Preflight] = preflights or []
        #: How the session's cache served it: ``"hit"`` (no request went
        #: out), ``"revalidated"`` (a conditional request, answered 304, and
        #: the stored body), ``"miss"`` (fetched whole) — or None when the
        #: cache took no part: none on the session, a POST, ``cache="no-store"``.
        self.cache: str | None = cache or None
        self._encoding: str | None = None
        self._challenge: Any = _UNREAD

    @property
    def challenge(self) -> "Challenge | None":
        """The anti-bot challenge or block this response is, or None.

        Read from the response on first use and remembered: Cloudflare's
        ``cf-mitigated: challenge``, a vendor's header, cookie or page (see
        :mod:`curlpro.challenge`, and ``docs/ANTIBOT.md`` for every rule).
        ``.vendor``, ``.kind`` (``challenge``, ``captcha``, ``block``,
        ``rate-limit``, ``no-verdict``), ``.solvable``, ``.ray``,
        ``.evidence``.
        """
        if self._challenge is _UNREAD:
            self._challenge = detect_challenge(self.status, self.headers, self.content, self.url)
        return self._challenge

    def raise_for_challenge(self) -> "Response":
        """Raises :class:`ChallengeError` when the response is a challenge or
        a block; returns the response otherwise."""
        if self.challenge is not None:
            raise ChallengeError(f"{self.challenge}", self.challenge, self)
        return self

    @property
    def preflight(self) -> "Preflight | None":
        """The CORS preflight that preceded this request, or None."""
        return self.preflights[0] if self.preflights else None

    @property
    def from_cache(self) -> bool:
        """The body came out of the cache: a hit, or a 304 that confirmed it."""
        return self.cache in ("hit", "revalidated")

    @property
    def cookies(self) -> dict[str, str]:
        """The cookies this response set.

        This response, not the whole session: the session has its own
        ``cookies``, which also holds cookies from earlier requests.
        """
        out: dict[str, str] = {}
        for name, values in self.headers.items():
            if name.lower() != "set-cookie":
                continue
            for v in values:
                pair = v.split(";", 1)[0]
                key, _, value = pair.partition("=")
                if key.strip():
                    out[key.strip()] = value.strip()
        return out

    @property
    def encoding(self) -> str:
        """Body charset: from Content-Type, then the BOM, then the document.

        Detected once and remembered. Assigning to it overrides the detected
        value — a site may declare the charset wrongly, and then the choice
        belongs to the caller.
        """
        if self._encoding is None:
            self._encoding = detect_encoding(self.content, self.header("content-type"))
        return self._encoding

    @encoding.setter
    def encoding(self, value: str) -> None:
        self._encoding = value

    @property
    def text(self) -> str:
        return without_bom(self.content, self.encoding).decode(self.encoding, errors="replace")

    def json(self, **kwargs: Any) -> Any:
        """Parses the body as JSON; keyword arguments go to :func:`json.loads`.

        The bytes are handed over untouched: json.loads recognises UTF-8,
        UTF-16 and UTF-32 itself, per RFC 8259. The header charset is no help
        here — sites declare anything in it while the body is UTF-8 anyway.
        """
        return json.loads(self.content, **kwargs)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    def raise_for_status(self) -> "Response":
        """Raises :class:`HTTPError` on a 4xx or 5xx status."""
        if not self.ok:
            raise HTTPError(f"HTTP {self.status} for {self.url}", response=self)
        return self

    def header(self, name: str) -> str | None:
        """The first value of a header, matched case-insensitively."""
        return self.headers.first(name)

    def __repr__(self) -> str:
        return f"<Response {self.status} {self.proto} {len(self.content)}b>"

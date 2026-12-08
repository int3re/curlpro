"""The session and the requests-style module-level functions."""

from __future__ import annotations

import math
import base64
import json
import os
import sys
import threading
import time
import traceback
from typing import TYPE_CHECKING, Any, Callable, Iterable, Literal, Mapping, TypedDict
from urllib.parse import urlencode, urlsplit, urlunsplit

from ._ffi import _call, call_framed, encode
from ._headers import Headers
from .challenge import Challenge, detect as detect_challenge
from .errors import ChallengeError, HTTPError
from .cookies import Cookies
from .encoding import detect as detect_encoding, without_bom
from .expect import Expect
from .fingerprint import Fingerprint
from .headers import SessionHeaders
from .page import Page, PageResource, css_fonts, discover, is_html, ordered, request_args
from .profiles import ensure_loaded
from .proxies import proxy_for as env_proxy
from .stream import StreamResponse
from .timeouts import split_timeout as _split_timeout
from .websocket import WebSocket, connect as ws_connect

# The newest Chrome captured whole (155.0.8059.39, 2026-10-10).
DEFAULT_PROFILE = "chrome-158-windows"


def _ms(value: float | None, name: str) -> int | None:
    """Seconds to whole milliseconds, with the answers a float can smuggle in.

    ``int(nan * 1000)`` raised a bare ValueError and ``int(inf * 1000)`` an
    OverflowError, both from three frames deep with no mention of the option.
    NaN is not a duration and is refused by name; infinity is what "no limit"
    means and is passed down as None, which is how no limit is spelled at the
    boundary; a negative value is refused here with the same words the native
    side uses, so the message does not depend on which side sees it first.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        raise TypeError(f"{name} must be a number of seconds, not a bool")
    v = float(value)
    if math.isnan(v):
        raise ValueError(f"{name} must be a number of seconds, got nan")
    if math.isinf(v):
        if v < 0:
            raise ValueError(f"{name} cannot be negative, got {value}")
        return None
    if v < 0:
        raise ValueError(f"{name} cannot be negative, got {value}")
    return int(v * 1000)


def _request_ms(value: float | None, name: str) -> int | None:
    """A request's own limit: as _ms, and zero refused.

    The native side reads a zero as "no limit" (ABI 0.31, what the C ABI had
    always promised for the session); here a zero keeps meaning what it meant
    — a mistake, as in requests — and no limit stays float("inf").
    """
    ms = _ms(value, name)
    if ms == 0:
        from .errors import ConfigurationError

        raise ConfigurationError(
            f"{name.replace('_', ' ')} must be positive, got {value} "
            f"(float('inf') is no limit; leave it unset for the session's)",
            "configuration",
        )
    return ms


if TYPE_CHECKING:
    from typing_extensions import Unpack

    from ._kwargs import OneOffKwargs, RequestKwargs, _OneOffRest

#: The body limit a buffered response gets when ``max_response_size`` is not
#: given: 100 MiB. Streams are not bound by it — reading in chunks is how a
#: large body is meant to be handled.
DEFAULT_MAX_RESPONSE_SIZE = 100 * 1024 * 1024


def _size(value: Any, name: str = "max_response_size") -> int:
    """A byte limit: 0 means none, and the native side reads a signed 64-bit.

    A negative limit used to slip through as "no limit"; 2**63 came back as a
    JSON unmarshal error naming a Go struct field. Both are the caller's mistake
    and are named as such, here.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int of bytes, got {value!r}")
    if value < 0:
        raise ValueError(f"{name} cannot be negative, got {value}")
    if value > 2**63 - 1:
        raise ValueError(f"{name} is too large, got {value}")
    return value


def _count(value: Any, name: str) -> Any:
    """A non-negative int, or None for "not set"."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, got {value!r}")
    if value < 0:
        raise ValueError(f"{name} cannot be negative, got {value}")
    return value


def _split_headers(
    headers: "Mapping[str, str | None] | None",
) -> tuple[dict[str, str], list[str]]:
    """Splits the caller's headers into values to send and names to remove.

    ``None`` removes a header the profile or the session would send — the way
    to drop one navigation-only name without ``default_headers=False``, which
    drops the User-Agent and the order with it. An empty string is a value and
    goes out as one, the way a browser's ``fetch()`` sends an empty header when
    told to. Both used to be sent empty, without a word.
    """
    values: dict[str, str] = {}
    suppress: list[str] = []
    for name, value in (headers or {}).items():
        if value is None:
            suppress.append(name)
        elif isinstance(value, str):
            values[name] = value
        else:
            raise TypeError(
                f"header {name!r}: the value must be a string, or None to remove "
                f"the header; got {type(value).__name__}")
    return values, suppress


def _page_override(page: str | bool | None) -> str | None:
    """The page argument as the native side expects it: ``None`` inherits the
    session's page, ``False`` means no initiator, a string names the page."""
    if page is None:
        return None
    if page is False:
        return ""
    if not isinstance(page, str):
        raise TypeError(f"page must be a URL, None or False, got {type(page).__name__}")
    return page


def _top_level_override(top_level: str | bool | None) -> str | None:
    """The top_level argument as the native side expects it: ``None`` inherits
    the session's, ``False`` takes the page for the top level, a string names
    the address bar's page. The URL itself is checked natively, where the
    session's is, so both refuse it in the same words."""
    if top_level is None:
        return None
    if top_level is False:
        return ""
    if top_level is True:
        raise ValueError("top_level=True is meaningless: pass the address bar's URL, "
                         "or False to take the page for the top level")
    if not isinstance(top_level, str):
        raise TypeError(f"top_level must be a URL, None or False, got {type(top_level).__name__}")
    return top_level


#: fetch()'s cache modes, the names a request's ``cache=`` takes. The native
#: side checks them; here they only stop a mode passed where the session
#: expects its cache's switch.
_CACHE_MODES = ("default", "no-store", "no-cache", "force-cache", "only-if-cached")


def _cache_mode(cache: str | None) -> str:
    """A request's cache mode as it travels: "" is "default".

    The names are checked natively, with ``mode`` and ``credentials``. A bool
    is refused here: it is the session's switch passed to a request, and as a
    JSON ``true`` it would come back as an unmarshal error naming a Go field.
    """
    if cache is None:
        return ""
    if not isinstance(cache, str):
        raise TypeError(
            f"a request's cache is a mode ({', '.join(_CACHE_MODES)}), got "
            f"{type(cache).__name__}; the cache itself is switched on for the "
            f"session: Session(cache=True)")
    return cache


def _cache_config(cache: bool | str | os.PathLike[str], size: int | None) -> dict[str, Any] | None:
    """The session's cache as the native side takes it: None keeps it off.

    ``True`` keeps it in memory, a path on disk. A size without a cache has
    nowhere to go, and dropping it in silence would leave the caller believing
    in a cache that is not there; it is refused instead.
    """
    if cache is False or cache is None:
        if size is not None:
            raise ValueError("cache_size needs the cache on: pass cache=True for one in "
                             "memory, or a directory to keep it on disk")
        return None
    if cache is True:
        directory = ""
    elif isinstance(cache, (str, os.PathLike)):
        directory = os.fspath(cache)
        if not isinstance(directory, str):
            raise TypeError(f"cache must be True or a directory path, got {cache!r}")
        if not directory:
            raise ValueError("cache='' names no directory: pass True for a cache in memory")
        if isinstance(cache, str) and cache in _CACHE_MODES:
            # A request's mode given to the session would make a directory of
            # that name in the working directory and cache into it, quietly.
            raise ValueError(
                f"cache={cache!r} is a request's cache mode; the session's cache is True "
                f"(in memory) or a directory — pass './{cache}' for a directory of that name")
    else:
        raise TypeError(f"cache must be True, False or a directory path, got {type(cache).__name__}")
    max_bytes = 0
    if size is not None:
        max_bytes = _size(size, "cache_size")
        if max_bytes == 0:
            raise ValueError("cache_size must be a positive number of bytes, got 0; leave it "
                             "out for the default (64 MiB in memory, 256 MiB on disk)")
    return {"max_bytes": max_bytes, "dir": directory}


def _reload_kw(reload: bool, kw: dict[str, Any]) -> dict[str, Any]:
    """The document request's arguments for load_page: a reload is the
    document sent with ``cache="no-cache"``. Shared by the sync and async
    loaders, so that a reload means the same on both."""
    if not reload:
        return kw
    if kw.get("cache") not in (None, "no-cache"):
        raise ValueError(f"reload=True sends the document with cache='no-cache'; "
                         f"cache={kw['cache']!r} contradicts it — pass one or the other")
    return {**kw, "cache": "no-cache"}


def _proxy_override(proxy: str | bool | None) -> str | None:
    """Turns the proxy argument into what the native side expects.

    Three states, and they have to stay distinct: ``None`` inherits the
    session proxy, ``False`` goes directly, bypassing it, and a string uses
    the address given. One string cannot express that, because the empty
    string already means "directly".
    """
    if proxy is None:
        return None
    if proxy is False:
        return ""
    if proxy is True:
        raise ValueError("proxy=True is meaningless: pass an address or False")
    if not isinstance(proxy, str):
        raise TypeError(f"proxy must be a string, False or None, got {type(proxy).__name__}")
    return proxy


def _retry_config(
    retries: int | None,
    statuses: Iterable[int] | None,
    methods: Iterable[str] | None,
    backoff: float | None,
    max_backoff: float | None,
    respect_retry_after: bool,
) -> dict[str, Any] | None:
    """Builds the retry policy.

    ``None`` means "not set": for a session that is "no retries", for a
    request it is "take the session's". Zero is an explicit "no retries",
    which is how a request switches off the retries its session configured.
    Zero used to collapse into ``None``, and turning them off for one request
    was impossible.

    Only idempotent methods are retried by default: repeating a POST can
    create a second order, because the server may have processed the request
    and failed to answer in time. An explicit ``retry_methods`` list allows it.
    """
    if retries is None:
        return None
    if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
        raise ValueError(f"retries must be a non-negative int, got {retries!r}")
    for name, value in (("retry_backoff", backoff), ("retry_max_backoff", max_backoff)):
        if value is not None and value < 0:
            raise ValueError(f"{name} cannot be negative, got {value}")
    return {
        "attempts": int(retries),
        "statuses": list(statuses) if statuses else None,
        "methods": list(methods) if methods else None,
        # None keeps the native default; 0 is honoured as no pause (it used
        # to be read as "not given", and retry_backoff=0 slept 0.2 s).
        "backoff_ms": None if backoff is None else int(backoff * 1000),
        "max_backoff_ms": None if max_backoff is None else int(max_backoff * 1000),
        "respect_retry_after": respect_retry_after,
    }


def _build_multipart(
    fields: Mapping[str, str] | None,
    files: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], bytes]:
    """Prepares the form description and the concatenated file contents.

    The multipart boundary is generated natively in the profile's style: its
    shape tells Chrome from Firefox, so it belongs to the fingerprint rather
    than to encoding details.

    A ``files`` value is either ``bytes`` or a tuple
    ``(filename, content)`` / ``(filename, content, content_type)``.
    """
    fields = dict(fields or {})
    described: list[dict[str, str]] = []
    sizes: list[int] = []
    chunks: list[bytes] = []

    for field, value in (files or {}).items():
        content_type = ""
        if isinstance(value, (bytes, bytearray, memoryview)) or hasattr(value, "read"):
            filename, content = getattr(value, "name", None) or field, value
            if not isinstance(filename, str):
                filename = field
            else:
                filename = filename.replace("\\", "/").rsplit("/", 1)[-1]
        elif isinstance(value, tuple):
            if len(value) == 2:
                filename, content = value
            elif len(value) == 3:
                filename, content, content_type = value
            else:
                raise ValueError(f"files[{field!r}]: expected a tuple of 2 or 3 items")
        else:
            raise TypeError(f"files[{field!r}]: expected bytes, a file object or a tuple")

        # A file object (open(...), BytesIO) is read, as requests reads it.
        if hasattr(content, "read"):
            content = content.read()
        if isinstance(content, str):
            content = content.encode("utf-8")
        content = bytes(content)
        described.append(
            {"field": field, "filename": filename, "content_type": content_type}
        )
        sizes.append(len(content))
        chunks.append(content)

    meta = {
        "fields": fields,
        "order": list(fields),
        "files": described,
        "file_sizes": sizes,
    }
    return meta, b"".join(chunks)


def _with_params(url: str, params: Mapping[str, Any] | Iterable[tuple[str, Any]] | None) -> str:
    """Appends query parameters to the URL.

    An existing query string is kept: requests behaves the same way, and a
    URL like "/search?lang=ru" does not lose its lang when params are added.
    """
    if not params:
        return url
    if isinstance(params, (str, bytes)):
        # A ready query string, as requests takes it: appended as it is.
        raw = params.decode("utf-8") if isinstance(params, bytes) else params
        parts = urlsplit(url)
        query = parts.query + "&" + raw.lstrip("?&") if parts.query else raw.lstrip("?")
        return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))
    items: list[tuple[str, Any]] = []
    pairs = params.items() if hasattr(params, "items") else params
    for key, value in pairs:
        if value is None:
            continue
        if isinstance(value, (list, tuple, set)):
            items.extend((key, v if isinstance(v, bytes) else str(v)) for v in value if v is not None)
        elif isinstance(value, bool):
            items.append((key, "true" if value else "false"))
        elif isinstance(value, bytes):
            # Percent-encoded as bytes; str() gave "b'v'".
            items.append((key, value))
        else:
            items.append((key, str(value)))
    if not items:
        return url
    parts = urlsplit(url)
    query = urlencode(items, doseq=False)
    if parts.query:
        query = parts.query + "&" + query
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _auth_header(auth: tuple[str, str] | str | None) -> str | None:
    """Basic auth: a pair becomes a header, a string is passed through as is."""
    if auth is None:
        return None
    if isinstance(auth, str):
        return auth
    user, password = auth
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return "Basic " + token


#: What people call the protocols. The canonical value goes to the core.
_PROTOCOLS = {
    "http1": "http1", "http/1.1": "http1", "http1.1": "http1",
    "h1": "http1", "1.1": "http1", "1": "http1",
    "h2": "h2", "http2": "h2", "http/2": "h2", "2": "h2", "2.0": "h2",
    "h3": "h3", "http3": "h3", "http/3": "h3", "3": "h3", "3.0": "h3",
}


def _protocol(value: str | float | None) -> str:
    """Maps a protocol name onto what the core understands.

    Numbers are accepted too: ``protocol=2`` reads no worse than
    ``protocol="h2"``, and that is the form people ask for.
    """
    if value is None:
        return ""
    key = str(value).strip().lower()
    if key not in _PROTOCOLS:
        raise ValueError(
            f"protocol={value!r}: use http1 (1.1), h2 (2) or h3 (3)"
        )
    return _PROTOCOLS[key]


def _order(header_order: Iterable[Any] | None) -> list[str] | None:
    """The header order as it travels: names as given, ``...`` as the string.

    ``...`` (the Ellipsis) marks where the profile's own order goes, so a
    pattern edits the browser's order instead of restating it.
    """
    if not header_order:
        return None
    out: list[str] = []
    for item in header_order:
        if item is Ellipsis:
            out.append("...")
        elif isinstance(item, str):
            out.append(item)
        else:
            raise TypeError(
                f"header_order: entries are header names or ..., got {type(item).__name__}")
    return out


def _request_meta(
    method: str,
    url: str,
    *,
    headers: Mapping[str, str | None] | None = None,
    params: Mapping[str, Any] | Iterable[tuple[str, Any]] | None = None,
    auth: tuple[str, str] | str | None = None,
    data: bytes | str | None = None,
    json_body: Any = None,
    files: Mapping[str, Any] | None = None,
    fields: Mapping[str, str] | None = None,
    body_file: str | Any = None,
    header_order: Iterable[Any] | None = None,
    default_headers: bool | None = None,
    cookies: bool | None = None,
    session_headers: bool | None = None,
    protocol: str | float | None = None,
    timeout: float | tuple[float, float] | None = None,
    connect_timeout: float | None = None,
    response_timeout: float | None = None,
    allow_redirects: bool | None = None,
    max_redirects: int | None = None,
    retries: int | None = None,
    retry_statuses: Iterable[int] | None = None,
    retry_methods: Iterable[str] | None = None,
    retry_backoff: float | None = None,
    retry_max_backoff: float | None = None,
    respect_retry_after: bool = True,
    proxy: str | bool | None = None,
    mode: str | None = None,
    page: str | bool | None = None,
    top_level: str | bool | None = None,
    credentials: str | None = None,
    preflight: bool | None = None,
    resource: str | None = None,
    crossorigin: str | None = None,
    cache: str | None = None,
) -> tuple[dict[str, Any], bytes]:
    # params and auth are the familiar requests arguments; here they turn
    # into a URL with a query string and an ordinary header, nothing special.
    pair_connect, timeout = _split_timeout(timeout)
    # The named limit wins over the pair's first element: it is the more
    # specific statement of the two, and a caller writing both meant it.
    if connect_timeout is None:
        connect_timeout = pair_connect
    url = _with_params(url, params)
    if basic := _auth_header(auth):
        headers = dict(headers or {})
        if not any(k.lower() == "authorization" for k in headers):
            headers["Authorization"] = basic
    """Builds the request frame. Shared by request() and stream(): the stream
    used to keep its own cut-down copy without timeout, proxy, retries or files."""
    hdrs, suppress = _split_headers(headers)
    multipart = None

    if body_file is not None:
        if data is not None or json_body is not None or files or fields:
            raise ValueError("body_file cannot be combined with data, json_body or multipart")
        body_file = str(body_file)
    elif files or fields:
        if data is not None or json_body is not None:
            raise ValueError("multipart cannot be combined with data or json_body")
        multipart, data = _build_multipart(fields, files)
    elif json_body is not None:
        if data is not None:
            raise ValueError("pass either data or json_body, not both")
        data = encode(json_body)
        # The caller's Content-Type in any spelling wins: "Content-Type:
        # text/plain" is how a page avoids a CORS preflight, and the default
        # used to overwrite it because it looked for the lowercase name only.
        if not any(k.lower() == "content-type" for k in hdrs):
            hdrs["content-type"] = "application/json"

    if isinstance(data, str):
        data = data.encode("utf-8")

    meta = {
        "method": method.upper(),
        "url": url,
        "headers": hdrs,
        "suppress_headers": suppress,
        "header_order": _order(header_order),
        # None follows the session; True and False override it either way.
        "default_headers": default_headers,
        # The session memory: the cookie jar and the session headers. False
        # isolates the request from them, and for cookies in both directions.
        "cookies": cookies,
        "session_headers": session_headers,
        "protocol": _protocol(protocol),
        "multipart": multipart,
        "body_file": body_file or "",
        # None means "take the session's"; zero is a meaningful value, so
        # absence is what travels, not a substituted default.
        "timeout_ms": _request_ms(timeout, "timeout"),
        "connect_timeout_ms": _request_ms(connect_timeout, "connect_timeout"),
        "response_timeout_ms": _request_ms(response_timeout, "response_timeout"),
        "follow_redirects": allow_redirects,
        "max_redirects": max_redirects,
        "retry": _retry_config(
            retries, retry_statuses, retry_methods,
            retry_backoff, retry_max_backoff, respect_retry_after,
        ),
        # None takes the session's, False goes directly bypassing the
        # session proxy, a string uses the address given.
        "proxy": _proxy_override(proxy),
        # None is the session mode; "navigate" or "fetch" pick a header set.
        "mode": mode or "",
        # None takes the session's page, False means no initiator for this
        # request, a URL names the page it is made from.
        "page": _page_override(page),
        # None takes the session's top level, False takes the page for it, a
        # URL names the address bar's page when the page is a frame's.
        "top_level": _top_level_override(top_level),
        # None takes the session's credentials mode; "same-origin", "include"
        # or "omit" set it for this fetch-mode request.
        "credentials": credentials or "",
        # None takes the session's; False sends a cross-origin fetch without
        # the OPTIONS a browser would send first, True sends it when needed.
        "preflight": preflight,
        # A resource kind ("image", "script", "style", "font", "iframe", ...)
        # takes that kind's set; crossorigin is the element's attribute.
        "resource": resource or "",
        "crossorigin": crossorigin or "",
        # fetch()'s cache option; "" is "default". Without a session cache
        # only "no-cache" changes anything: a reload's header.
        "cache_mode": _cache_mode(cache),
    }
    return meta, data or b""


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


def _note_hook_failure(exc: BaseException, hook: Any, hook_exc: BaseException) -> None:
    """Attaches an error hook's own failure to the exception that survives it.

    From Python 3.11 the remark rides along as a PEP 678 note and prints under
    the traceback. Older versions have nowhere to put it, so it goes to stderr
    the way an unraisable exception does — anything else would lose it.
    """
    name = getattr(hook, "__name__", None) or repr(hook)
    text = (f"on_error hook {name!r} itself failed with "
            f"{type(hook_exc).__name__}: {hook_exc}; the request error above is "
            f"what was raised")
    add_note = getattr(exc, "add_note", None)
    if add_note is not None:
        add_note(text)
        return
    print(text, file=sys.stderr)
    traceback.print_exception(type(hook_exc), hook_exc, hook_exc.__traceback__)



def _post_quantum(value: Any) -> bool | str:
    """``post_quantum``: True, False or "mlkem" — anything else is a mistake
    the library would refuse, said here with the choices."""
    if value is True or value is False or value == "mlkem":
        return value
    from .errors import ConfigurationError
    raise ConfigurationError(f"post_quantum={value!r}: True, False or \"mlkem\"")

class Session:
    """A session with one profile and reused connections.

    :param impersonate: profile name
    :param verify: verify the server certificate. ``True`` uses the system
        roots, a path to a PEM file trusts only that root, ``False`` skips
        verification entirely
    :param cert: a ``(certificate, key)`` path pair for mutual TLS
    :param trust_env: take the proxy from the ``HTTPS_PROXY`` and
        ``ALL_PROXY`` environment variables, honouring ``NO_PROXY``. An
        explicit ``proxy`` always wins
    :param max_response_size: body size limit in bytes; 0 means no limit.
        Without one, a server with an endless response eats the process memory.
        Not given, a buffered response is capped at 100 MiB
        (:data:`DEFAULT_MAX_RESPONSE_SIZE`, since 0.12) and a stream is not
        capped; given, the number binds both, a stream's ``read()`` included
    :param timeout: limit for the whole request including redirects, in
        seconds. A ``(connect, total)`` pair sets a separate limit on
        establishing the connection — name resolution, TCP and the TLS
        handshake. Here the second element caps the whole request rather than
        the silence between bytes as in requests: that is stricter, so the
        familiar value is safe to keep
    :param connect_timeout: the connecting limit by name — name resolution,
        TCP and the TLS handshake. Wins over the pair's first element
    :param response_timeout: how long to wait for the response headers after
        the request went out. The gap the other two leave: a server that
        accepts the connection and then thinks for a minute is past the
        connecting limit and still inside the total one. The body is not
        bounded by it — once the headers are in, only ``timeout`` applies.
        Raises :class:`Timeout` with the words "response headers"
    :param proxy: ``http://``, ``https://``, ``socks5://``, ``socks5h://`` or
        ``masque://``, with ``user:pass`` allowed. An address with no scheme is
        read as ``http://``: a bare one says nothing about SOCKS, and guessing
        wrong would open a connection speaking the wrong protocol. The first
        CONNECT carries no credentials and adds them after a 407, as a browser
        does; a proxy that hangs up instead of challenging, or answers the 407
        and then closes without saying so, gets the CONNECT with them on a
        fresh connection. An ``https://`` proxy is greeted with the profile's
        own ClientHello and tunnels over HTTP/2 when it offers ``h2``;
        ``masque://`` is a proxy reached over HTTP/3 and carries ``http3=True``
        to the target; a ``socks5://`` one carries it over UDP ASSOCIATE when it
        relays UDP, and never takes an ``Alt-Svc`` guess, as browsers behind
        SOCKS stay on TCP
    :param default_headers: send the profile's headers. Turn it off to control
        the set and the order yourself — anti-bot systems look at the order
        too. Without your own ``user-agent`` no such header is sent at all:
        the library will not substitute Go's default. An individual request
        overrides this either way
    :param header_order: the send order as a pattern: names, with ``...`` for
        "the profile's own order here". ``[..., "accept", "x-api-key", ...]``
        puts a custom header right after Accept and leaves the rest as the
        browser sends it; ``["x-api-key", ...]`` puts it first, ``[...,
        "accept-language", "accept", ...]`` swaps two profile headers.
        Several ``...`` are allowed: an unlisted profile header stays beside
        the listed neighbour it follows in the profile. A list without
        ``...`` is the list followed by the rest of the profile. Names the
        request does not carry are skipped, so one pattern serves every
        request; a name listed twice is refused
    :param allow_redirects: follow 3xx responses
    :param max_redirects: limit on the length of a redirect chain
    :param cookies: enable the cookie jar shared by the session's requests
    :param force_http1: do not offer h2, even when the profile lists it
    :param post_quantum: ``False`` drops the X25519MLKEM768 group and its
        1216-byte key share from the ClientHello — the hello of a browser
        with post-quantum key agreement switched off by policy. JA4 is
        unchanged, JA3 and the size move: a ~1.9 KB hello that spans two TCP
        segments becomes one that fits in one. On by default, because the
        browser sends the share. ``"mlkem"`` (0.40) does the opposite for a
        profile whose browser predates ML-KEM: Chrome 124–130's
        X25519Kyber768Draft00 is renamed X25519MLKEM768, and a hello with no
        hybrid group (Chrome 98–123, Chrome 131 for Android) gets it first in
        ``supported_groups`` and ``key_share``, as Chrome 131+ sends it. Some
        anti-bots (ServicePipe) refuse every hello without ML-KEM; the price
        is a hello the profile's version never sent, which a check of the
        User-Agent's version against the TLS can see —
        ``fingerprint().hello_edits`` lists the edit and :func:`audit`
        reports ``hello_not_the_browsers``. A profile that sends ML-KEM
        itself is left as it is
    :param resume: reuse TLS session tickets, as a browser does. A browser
        talking to one host resumes constantly, and a client that never
        resumes is an observable anomaly that no fingerprint measures —
        JA3, JA4, JA4H and the Akamai string all come from the first
        handshake, while the tell lives in the second. On by default since
        the resuming hello was measured (Chrome 153 and Firefox 156,
        2026-09-19): it is the first hello plus ``pre_shared_key`` last,
        no early data, and for Firefox without ``session_ticket`` — which is
        what goes out here. The first hello of a session is untouched, so
        every fingerprint stays what it was. A connection resumes only a
        session issued to a connection of its own kind (0.41): both browsers
        keep tickets by the top-level site and by whether the connection
        carries credentials, so the first ``credentials="omit"`` request to a
        host, a preflight, or the first request to it from a page of another
        site is a full handshake
    :param http3: send requests over QUIC instead of TCP. The profile must
        describe an ``http3`` section or the session will not be created.
        This is a separate transport, not an ALPN variant, so it is explicit
    :param alt_svc: upgrade to HTTP/3 after seeing an ``Alt-Svc`` header in a
        response. That is what a browser does: the first request to a site
        always goes over TCP, and it moves to QUIC only after the
        advertisement. A failed attempt postpones the next one and falls back
        to TCP. Requires a profile with an ``http3`` section; does not apply
        through a proxy. Off, no HTTP/3 goes unasked: neither an ``Alt-Svc``
        header nor an HTTPS record's ``alpn=h3`` leads to QUIC (0.37) — only
        ``http3=True`` or a request's ``protocol="h3"`` does
    :param resolve: address override for a host:
        ``{"example.com:443": "10.0.0.7"}``. The name in SNI and in the Host
        header stays the same — only the socket destination changes. The
        equivalent of curl's ``--resolve``: it is how you reach one specific
        server behind a balancer. Does not apply through a proxy, which
        resolves names itself
    :param ip_version: restrict the address family: ``"4"`` or ``"6"``. Needed
        where a name has an AAAA record but there is no IPv6 route
    :param dns: what resolves names, and whether HTTPS records (RFC 9460) are
        asked for first, as the browser asks: ``None`` — the system's servers
        for the records, addresses as always; ``"off"`` — no records, the
        client of 0.17; ``"1.1.1.1"`` or ``"1.1.1.1,8.8.8.8:53"`` — those
        servers, for addresses and records alike; ``"https://…"`` — DNS over
        HTTPS (RFC 8484) for both, through a session of the same profile.
        Chromium 108+ and Firefox 133+ ask for the records on a direct
        connection: an ``alpn=h3`` record sends the first request to HTTP/3, as
        Chrome's does. Behind a proxy nothing is resolved here at all
    :param keep_alive: reuse the connection between requests. On by default:
        that is what a browser does, and the TLS handshake is not repeated per
        request. ``False`` closes the connection right after the response —
        useful when a balancer pins a client to one node. No
        ``Connection: close`` header is sent either way: a browser does not
        send one
    :param device: the phone the session pretends to be: a name from the
        profile's ``devices`` section, or ``"random"``. Modern Chrome cut the
        model out of ``User-Agent`` (everyone reports ``Android 10; K``), so
        the device is disclosed through the ``sec-ch-ua-model`` and
        ``sec-ch-ua-platform-version`` hints — and only after the site asked
        for them with ``Accept-CH``. Chosen once per session
    :param devices: your own device list instead of the profile's; each entry
        is ``{"name": ..., "model": ..., "platform_version": ...}``, and on a
        desktop Chromium may name the machine for the hints a site asks for
        besides the User-Agent ones: ``device_memory`` (``"8"``), ``dpr``
        (``"1.25"``), ``viewport`` (``"1536x753"``), ``color_scheme``
        (``"light"``/``"dark"``), ``reduced_motion`` and
        ``reduced_transparency`` (``"no-preference"``/``"reduce"``), ``rtt``
        (ms) and ``downlink`` (Mbps) — the network estimate, to which the
        session adds Chromium's per-site noise — and ``ect`` (``"4g"``)
    :param retries: how many retries to make after the first attempt
    :param page: the page the requests are made from — the initiator. Sets
        ``Referer``, ``Origin`` and ``sec-fetch-site`` the way a browser does
        for a request from that page; see :attr:`page`. Must be an absolute
        http(s) URL
    :param top_level: the address bar's page when ``page`` is a frame's
        document — a captcha's or a widget's iframe, whose requests are made
        from the frame and under the page that embeds it. Both browsers key
        three things by the top-level site rather than by the page: the
        cache, the connections and the partitioned cookies, so a frame of b
        under a and the same frame under c share none of them. Not given,
        the page is its own top level; a top-level navigation is always
        under its own URL. See :attr:`top_level`
    :param mode: which header set to use: ``"navigate"`` for a page load,
        ``"fetch"`` for a fetch/XHR request from a page, ``"auto"`` to decide
        from the request itself (a method other than GET/HEAD/POST, a
        non-form body or a custom header mean fetch). The profile needs a
        ``fetch`` section
    :param cache: keep an HTTP cache, as a browser does. ``True`` keeps it in
        memory; a directory keeps it on disk, and the next session opened on
        that directory starts as a returning visitor, with the last run's
        stylesheets and scripts already in hand. A fresh response comes back
        with no request at all; a stale one, or one the server marked
        ``no-cache``, goes out as a conditional request — ``If-None-Match``
        and ``If-Modified-Since``, in the positions the browser puts them —
        and a 304 hands back the stored body. Partitioned by the top-level
        site, as both browsers partition it (measured on Chrome 154 and
        Firefox 156): a resource cached under one site is fetched anew under
        another. Off by default, because a cache that answers without the
        network is a change of behaviour the caller should choose; a client
        that downloads every resource on every page load, though, looks like
        no browser. See :attr:`Response.cache`, a request's ``cache=`` and
        :meth:`cache_info`
    :param cache_size: the cache's limit in bytes; the entries used longest
        ago go first. Not given: 64 MiB in memory, 256 MiB on disk. One entry
        takes at most an eighth of it and never more than 32 MiB — a video
        is not what the cache is for. Needs ``cache``
    :param solver: what to do when a response is an anti-bot's challenge:
        an object with ``solve(request)`` — :class:`curlpro.solvers.BrowserSolver`
        passes it in the Chrome installed here — called with the challenge,
        the page to open and the session's identity. The session loads the
        cookies it gets and sends the request again; requests to the same
        site wait for one solve instead of each starting its own. A block is
        not handed over, and a challenge the solver does not get past raises
        :class:`ChallengeError`. None — the default — returns the challenge
        page as the response; :attr:`Response.challenge` says what it is
    :param identity: the visitor beyond the browser — a
        :class:`curlpro.Identity` with country, time zone and languages, such
        as ``Identity.lookup(proxy)`` finds for the proxy's exit address. The
        session sends its languages as ``Accept-Language`` (in the profile's
        place for the header), and a browser it opens or hands a challenge to
        keeps the same languages and time zone: one visitor, as the address
        says
    """

    def __init__(
        self,
        impersonate: str = DEFAULT_PROFILE,
        *,
        verify: bool | str = True,
        cert: tuple[str, str] | None = None,
        trust_env: bool = True,
        max_response_size: int | None = None,
        timeout: float | tuple[float, float] = 30.0,
        connect_timeout: float | None = None,
        response_timeout: float | None = None,
        proxy: str | None = None,
        default_headers: bool = True,
        header_order: Iterable[Any] | None = None,
        allow_redirects: bool = True,
        max_redirects: int = 20,
        cookies: bool = True,
        force_http1: bool = False,
        post_quantum: bool | Literal["mlkem"] = True,
        resume: bool = True,
        http3: bool = False,
        alt_svc: bool = True,
        resolve: Mapping[str, str] | None = None,
        ip_version: str | None = None,
        dns: str | None = None,
        keep_alive: bool = True,
        hooks: Mapping[str, Iterable[Callable[..., Any]]] | None = None,
        device: str | None = None,
        devices: Iterable[Mapping[str, str]] | None = None,
        max_idle_conns: int = 0,
        idle_conn_timeout: float = 0.0,
        retries: int = 0,
        retry_statuses: Iterable[int] | None = None,
        retry_methods: Iterable[str] | None = None,
        retry_backoff: float = 0.2,
        retry_max_backoff: float = 10.0,
        respect_retry_after: bool = True,
        mode: str = "auto",
        page: str | None = None,
        top_level: str | None = None,
        credentials: str = "same-origin",
        samesite: bool = True,
        preflight: bool = True,
        cache: bool | str | os.PathLike[str] = False,
        cache_size: int | None = None,
        solver: Any = None,
        identity: Any = None,
    ):
        # The bundled profiles are loaded on first use: after pip install
        # the library has to work without any extra steps.
        ensure_loaded()
        session_connect, session_total = _split_timeout(timeout)
        if connect_timeout is not None:
            session_connect = connect_timeout
        self._id = _call(
            "curlpro_session_new",
            encode(
                {
                    "profile": impersonate,
                    # verify=True uses the system roots, a string picks one
                    # root of your own, False skips verification entirely.
                    "insecure_skip_verify": verify is False,
                    "ca_cert": verify if isinstance(verify, str) else "",
                    "client_cert": cert[0] if cert else "",
                    "client_key": cert[1] if cert else "",
                    # Python reads the environment: on Linux the native part
                    # sees it as it was when the process started, so an
                    # os.environ change at runtime never reaches it.
                    "trust_env": False,
                    "max_response_size": (DEFAULT_MAX_RESPONSE_SIZE if max_response_size is None
                                          else _size(max_response_size)),
                    "timeout_ms": _ms(session_total, "timeout") or 0,
                    "connect_timeout_ms": _ms(session_connect, "connect_timeout") or 0,
                    "response_timeout_ms": _ms(response_timeout, "response_timeout") or 0,
                    "proxy": proxy or "",
                    "default_headers": default_headers,
                    "header_order": _order(header_order),
                    "follow_redirects": allow_redirects,
                    "max_redirects": _count(max_redirects, "max_redirects"),
                    "cookies": cookies,
                    "force_http1": force_http1,
                    "post_quantum": _post_quantum(post_quantum),
                    "resume": resume,
                    "http3": http3,
                    "alt_svc": alt_svc,
                    "resolve": dict(resolve) if resolve else None,
                    "ip_version": ip_version or "",
                    "dns": dns or "",
                    "keep_alive": keep_alive,
                    "device": device or "",
                    "devices": [dict(d) for d in devices] if devices else None,
                    "max_idle_conns": max_idle_conns,
                    "idle_conn_timeout_ms": _ms(idle_conn_timeout, "idle_conn_timeout") or 0,
                    "retry": _retry_config(
                        retries or None, retry_statuses, retry_methods,
                        retry_backoff, retry_max_backoff, respect_retry_after,
                    ),
                    "mode": "" if mode == "auto" else mode,
                    "page": page or "",
                    "top_level": top_level or "",
                    "credentials": credentials,
                    "samesite": samesite,
                    "preflight": preflight,
                    # None keeps the cache off; True is memory, a path disk.
                    "cache": _cache_config(cache, cache_size),
                }
            ),
        )["session"]
        self.impersonate = impersonate
        self._trust_env = trust_env
        #: The session's own proxy: it beats the environment (see _route).
        self._proxy = proxy or ""
        self._closed = False
        # Kept for the streaming path: the limit lives in the native part,
        # which never sees a stream read as a whole body. The default binds
        # buffered responses only.
        self._max_response_size = 0 if max_response_size is None else _size(max_response_size)
        #: Headers added to every request of the session. Kept apart from
        #: the profile's, so clear() restores the plain fingerprint.
        self.headers = SessionHeaders(self._id)
        #: The page the requests are made from; see :attr:`page`.
        self._page = page or ""
        #: The address bar's page when that one is a frame's; see :attr:`top_level`.
        self._top_level = top_level or ""
        if solver is not None and not callable(getattr(solver, "solve", None)):
            raise TypeError(f"solver must have a solve(request) method, got {type(solver).__name__}")
        #: What passes an anti-bot's challenge; see the ``solver`` parameter.
        self.solver = solver
        from .identity import Identity
        if identity is not None and not isinstance(identity, Identity):
            raise TypeError(f"identity must be a curlpro.Identity, got {type(identity).__name__}")
        #: The visitor's country, time zone and languages; see the ``identity`` parameter.
        self.identity = identity
        if identity is not None and identity.languages:
            # In place of the profile's value: the header keeps its position.
            self.headers["Accept-Language"] = identity.accept_language
        # One solve per site at a time, and when each site was last solved:
        # a request that met the challenge while another was solving it
        # tries again with the new cookies before starting a solve of its own.
        self._solve_guard = threading.Lock()
        self._solve_locks: dict[str, threading.Lock] = {}
        self._solved_at: dict[str, float] = {}
        #: Session cookies: reading, editing, saving and loading from a file.
        self.cookies = Cookies(self._id)
        #: Hooks: "request" runs before sending and receives the request
        #: description, "response" runs after with the finished response,
        #: "error" runs when the request fails and receives the exception.
        #: request and response hooks may return a replacement; an error hook
        #: may return another exception to raise instead. Returning None
        #: changes nothing.
        self.hooks: dict[str, list[Callable[..., Any]]] = {
            "request": [], "response": [], "error": [],
        }
        for event, fns in (hooks or {}).items():
            if event not in self.hooks:
                raise ValueError(f"unknown hook event {event!r}: available events are request, response and error")
            self.hooks[event].extend(fns)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str | None] | None = None,
        params: Mapping[str, Any] | Iterable[tuple[str, Any]] | None = None,
        auth: tuple[str, str] | str | None = None,
        data: bytes | str | None = None,
        json_body: Any = None,
        files: Mapping[str, Any] | None = None,
        fields: Mapping[str, str] | None = None,
        body_file: str | Any = None,
        header_order: Iterable[Any] | None = None,
        default_headers: bool | None = None,
        cookies: bool | None = None,
        session_headers: bool | None = None,
        protocol: str | float | None = None,
        timeout: float | tuple[float, float] | None = None,
        connect_timeout: float | None = None,
        response_timeout: float | None = None,
        allow_redirects: bool | None = None,
        max_redirects: int | None = None,
        retries: int | None = None,
        retry_statuses: Iterable[int] | None = None,
        retry_methods: Iterable[str] | None = None,
        retry_backoff: float | None = None,
        retry_max_backoff: float | None = None,
        respect_retry_after: bool = True,
        proxy: str | bool | None = None,
        mode: str | None = None,
        page: str | bool | None = None,
        top_level: str | bool | None = None,
        credentials: str | None = None,
        preflight: bool | None = None,
        resource: str | None = None,
        crossorigin: str | None = None,
        cache: str | None = None,
        expect: "Expect | None" = None,
        rollback_cookies: bool = False,
    ) -> Response:
        """Sends a request and returns the response.

        Beyond the familiar requests arguments:

        :param headers: your own headers. A value of ``None`` removes a header
            the profile or the session would send — one navigation-only name
            gone, the rest of the set and its order intact; an empty string
            is sent as an empty header, the way a browser's ``fetch()`` sends
            one
        :param header_order: the send order for this request as a pattern —
            ``[..., "accept", "x-api-key", ...]`` puts a custom header right
            after Accept, the rest stays as the browser sends it; see
            :class:`Session` for the rules
        :param page: the page this request is made from, overriding the
            session's; ``False`` sends it with no initiator at all
        :param top_level: the address bar's page for this request, when
            ``page`` is a frame's document, overriding the session's;
            ``False`` takes the page for the top level. See :attr:`top_level`
        :param cache: how this request uses the session's cache, in the words
            of fetch()'s ``cache`` option: ``"default"`` — a fresh entry
            answers, a stale one is revalidated; ``"no-cache"`` — whatever is
            stored is revalidated first, which is a reload, with the
            ``cache-control: max-age=0`` a reload carries where the browser
            sends one (Chrome does, Firefox does not); ``"no-store"`` — the
            cache is neither read nor written; ``"force-cache"`` — anything
            stored answers, stale or not, and only what is not goes to the
            network; ``"only-if-cached"`` — the same, but nothing stored is a
            504, with no request at all. Without a session cache only
            ``"no-cache"`` changes anything
        :param cookies: use the session jar for this request. ``False`` isolates
            the request in both directions: stored cookies are not sent and
            ``Set-Cookie`` from the response is not remembered
        :param session_headers: add the headers set on the session. ``False``
            leaves only the profile headers and the ones passed here
        :param default_headers: add the profile headers, overriding the session
            setting either way
        :param protocol: force the transport for this request: ``"http1"``,
            ``"h2"`` or ``"h3"`` (``1.1``, ``2`` and ``3`` also work)
        :param resource: load the URL the way a page loads one of its
            resources — ``"image"``, ``"script"``, ``"style"``, ``"font"``,
            ``"iframe"`` and the rest :func:`~curlpro.capabilities` lists under
            ``resources``: that kind's Accept, ``sec-fetch-dest``,
            ``sec-fetch-mode``, ``priority`` and header order, with
            ``Referer``, ``sec-fetch-site`` and cookies from ``page``
        :param crossorigin: the element's ``crossorigin`` attribute,
            ``"anonymous"`` or ``"use-credentials"``: the resource becomes a
            CORS request, with ``Origin`` and the credentials that attribute
            gives. A font and a module script are CORS without it
        :param expect: an :class:`~curlpro.Expect` describing what the response
            must and must not contain; a mismatch raises
            :class:`~curlpro.ExpectationFailed`
        :param rollback_cookies: undo what this request wrote into the jar if it
            fails — including a failed expectation. A half-finished login is
            worse than none
        """
        if self._closed:
            raise RuntimeError("session is closed")

        proxy = self._route(url, proxy)

        meta, body = _request_meta(
            method, url, headers=headers, params=params, auth=auth,
            data=data, json_body=json_body,
            files=files, fields=fields, body_file=body_file,
            header_order=header_order, default_headers=default_headers,
            cookies=cookies, session_headers=session_headers,
            protocol=protocol, timeout=timeout, connect_timeout=connect_timeout,
            response_timeout=response_timeout, allow_redirects=allow_redirects,
            max_redirects=max_redirects, retries=retries,
            retry_statuses=retry_statuses, retry_methods=retry_methods,
            retry_backoff=retry_backoff, retry_max_backoff=retry_max_backoff,
            respect_retry_after=respect_retry_after, proxy=proxy, mode=mode, page=page,
            top_level=top_level, credentials=credentials,
            preflight=preflight, resource=resource, crossorigin=crossorigin, cache=cache,
        )
        if rollback_cookies:
            # The native side logs what this request changes in the jar and
            # undoes it itself when the request fails; the log comes back for
            # the failures only Python sees (an expectation, a hook).
            meta["track_cookies"] = True
        for hook in self.hooks["request"]:
            replaced = hook(meta)
            if replaced is not None:
                meta = replaced

        started = time.perf_counter()
        changes: list | None = None
        try:
            payload, content = call_framed("curlpro_request", self._id, body=body, meta=meta)
            changes = payload.get("cookie_changes")
            response = _response(payload, content, url, started)
            if self.solver is not None:
                response = self._through_challenge(response, method, url, page, proxy, meta, body, started)
            return self._after(response, expect)
        except BaseException as exc:
            raise self._failed(exc, changes if rollback_cookies else None) from None

    def _through_challenge(self, response: "Response", method: str, url: str, page: Any,
                           proxy: Any, meta: dict, body: bytes, started: float) -> "Response":
        """The response past an anti-bot's challenge, with the session's
        solver; the response itself when it is none, or a block."""
        found = response.challenge
        if found is None or not found.solvable:
            return response
        site = (urlsplit(response.url or url).hostname or "").lower()
        with self._solve_guard:
            lock = self._solve_locks.setdefault(site, threading.Lock())

        def again() -> "Response":
            payload, content = call_framed("curlpro_request", self._id, body=body, meta=meta)
            return _response(payload, content, url, started)

        with lock:
            # Solved by another request while this one waited: its cookies
            # are in the jar already.
            if self._solved_at.get(site, 0.0) > started:
                retried = again()
                if retried.challenge is None:
                    return retried
            passed: list = []

            def verify(cookies: list) -> bool:
                self.cookies.load(cookies)
                retried = again()
                if retried.challenge is None:
                    passed.append(retried)
                    return True
                return False

            # Lowercased: over HTTP/1.1 the names come in the wire's case.
            sent = {k.lower(): v for k, v in self.headers_for(method, url, page=page).items()}
            # The browser opens what a person would: the URL itself for a
            # GET, else the page the request is made from, else the site.
            if method.upper() == "GET":
                opener = url
            elif isinstance(page, str) and page:
                opener = page
            elif self._page and page is None:
                opener = self._page
            else:
                parts = urlsplit(url)
                opener = f"{parts.scheme}://{parts.netloc}/"
            if proxy is None:
                route = self._proxy
            else:
                route = proxy if isinstance(proxy, str) else ""
            from .solvers import SolveRequest
            solution = self.solver.solve(SolveRequest(
                challenge=found, url=opener, impersonate=self.impersonate,
                user_agent=sent.get("user-agent", ""), accept_language=sent.get("accept-language", ""),
                proxy=route, verify=verify,
                timezone=self.identity.timezone if self.identity is not None else ""))
            if solution is None or not passed:
                raise ChallengeError(f"{found}: the solver did not get past it", found, response)
            self._solved_at[site] = time.perf_counter()
            return passed[-1]

    def _failed(self, exc: BaseException, changes: "list[dict[str, Any]] | None") -> BaseException:
        """Handles a failed request: rolls the cookies back and runs the hooks.

        The rollback comes first: an error hook may itself go to the network,
        and it must see the jar the request started with rather than the half
        of a login the failed request managed to write.

        Returns the exception to raise — a hook may replace it, which is how a
        library error is turned into one of the caller's own.
        """
        # A request that failed natively was undone there; a response that
        # failed here (an expectation, a hook) is undone from its own log.
        if changes:
            self.cookies._undo(changes)
        # Cancellation and Ctrl+C are not request failures but control flow:
        # a hook returning its own exception in their place would swallow the
        # cancellation, and the task would never stop.
        if not isinstance(exc, Exception):
            return exc
        for hook in self.hooks["error"]:
            try:
                replaced = hook(exc)
            except Exception as hook_exc:  # noqa: BLE001
                # A hook that fails must not hide why the request failed: the
                # caller acts on the network error, not on a typo in their own
                # logging. Replacing the exception is what returning one is
                # for; raising from a hook used to do it by accident. The
                # remaining hooks still run — one broken hook disables itself,
                # not the others.
                _note_hook_failure(exc, hook, hook_exc)
                continue
            if isinstance(replaced, BaseException):
                exc = replaced
        return exc

    def _after(self, response: Response, expect: "Expect | None" = None) -> Response:
        """Runs the response through the hooks and the expectations.

        The expectations come last: a hook may replace the response, and it is
        the replacement the caller receives — so it is the one to check.
        """
        for hook in self.hooks["response"]:
            replaced = hook(response)
            if replaced is not None:
                response = replaced
        if expect is not None:
            expect.check(response)
        return response

    def on_request(self, fn: Callable[..., Any]) -> Callable[..., Any]:
        """Adds a request hook. Works as a decorator too."""
        self.hooks["request"].append(fn)
        return fn

    def on_error(self, fn: Callable[..., Any]) -> Callable[..., Any]:
        """Adds an error hook. Works as a decorator too.

        Runs on every request failure: a network error, a timeout, a failed
        expectation. Handy for logging, metrics and rotating a proxy — and,
        by returning an exception, for turning a library error into one of
        the caller's own.
        """
        self.hooks["error"].append(fn)
        return fn

    def on_response(self, fn: Callable[..., Any]) -> Callable[..., Any]:
        """Adds a response hook. Works as a decorator too."""
        self.hooks["response"].append(fn)
        return fn

    def stream(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str | None] | None = None,
        params: Mapping[str, Any] | Iterable[tuple[str, Any]] | None = None,
        auth: tuple[str, str] | str | None = None,
        data: bytes | str | None = None,
        json_body: Any = None,
        files: Mapping[str, Any] | None = None,
        fields: Mapping[str, str] | None = None,
        body_file: str | Any = None,
        header_order: Iterable[Any] | None = None,
        default_headers: bool | None = None,
        cookies: bool | None = None,
        session_headers: bool | None = None,
        protocol: str | float | None = None,
        timeout: float | tuple[float, float] | None = None,
        connect_timeout: float | None = None,
        response_timeout: float | None = None,
        allow_redirects: bool | None = None,
        max_redirects: int | None = None,
        retries: int | None = None,
        retry_statuses: Iterable[int] | None = None,
        retry_methods: Iterable[str] | None = None,
        retry_backoff: float | None = None,
        retry_max_backoff: float | None = None,
        respect_retry_after: bool = True,
        proxy: str | bool | None = None,
        mode: str | None = None,
        page: str | bool | None = None,
        top_level: str | bool | None = None,
        credentials: str | None = None,
        preflight: bool | None = None,
        resource: str | None = None,
        crossorigin: str | None = None,
        cache: str | None = None,
    ) -> "StreamResponse":
        """Opens a response for reading in chunks.

        Takes the same arguments as :meth:`request`. The stream holds its
        connection until closed, so use it through ``with``. Closing a stream
        with the body unread drops the connection instead of draining the
        rest: reading a kilobyte and closing is cheap.
        """
        if self._closed:
            raise RuntimeError("session is closed")

        proxy = self._route(url, proxy)
        meta, body = _request_meta(
            method, url, headers=headers, params=params, auth=auth, data=data, json_body=json_body,
            files=files, fields=fields, body_file=body_file,
            header_order=header_order, default_headers=default_headers,
            cookies=cookies, session_headers=session_headers,
            protocol=protocol, timeout=timeout, connect_timeout=connect_timeout,
            response_timeout=response_timeout, allow_redirects=allow_redirects,
            max_redirects=max_redirects, retries=retries,
            retry_statuses=retry_statuses, retry_methods=retry_methods,
            retry_backoff=retry_backoff, retry_max_backoff=retry_max_backoff,
            respect_retry_after=respect_retry_after, proxy=proxy, mode=mode, page=page,
            top_level=top_level, credentials=credentials,
            preflight=preflight, resource=resource, crossorigin=crossorigin, cache=cache,
        )
        # The request hooks see a stream's frame too, as they do on the async
        # side: a hook that adds a signature header must not miss downloads.
        for hook in self.hooks["request"]:
            replaced = hook(meta)
            if replaced is not None:
                meta = replaced
        payload, _ = call_framed("curlpro_stream_open", self._id, body=body, meta=meta)
        return StreamResponse(payload, self._max_response_size)

    def websocket(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        subprotocols: Iterable[str] | None = None,
        timeout: float | tuple[float, float] = 30.0,
        max_message_size: int = 0,
    ) -> "WebSocket":
        """Opens a WebSocket whose handshake headers come from the profile.

        ``timeout`` caps the handshake and the wait for a single message; a
        ``(connect, total)`` pair caps establishing the connection separately,
        exactly as for an ordinary request. ``max_message_size`` limits an
        incoming message in bytes (zero means 64 MiB). The connection is held
        until closed — use ``with``.
        """
        if self._closed:
            raise RuntimeError("session is closed")
        return ws_connect(self._id, url, headers=headers, subprotocols=subprotocols,
                          timeout=timeout, max_message_size=max_message_size,
                          proxy=self._route(url))

    def get(self, url: str, **kw: Unpack[RequestKwargs]) -> Response:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw: Unpack[RequestKwargs]) -> Response:
        return self.request("POST", url, **kw)

    def put(self, url: str, **kw: Unpack[RequestKwargs]) -> Response:
        return self.request("PUT", url, **kw)

    def patch(self, url: str, **kw: Unpack[RequestKwargs]) -> Response:
        return self.request("PATCH", url, **kw)

    def delete(self, url: str, **kw: Unpack[RequestKwargs]) -> Response:
        return self.request("DELETE", url, **kw)

    def head(self, url: str, **kw: Unpack[RequestKwargs]) -> Response:
        return self.request("HEAD", url, **kw)

    def options(self, url: str, **kw: Unpack[RequestKwargs]) -> Response:
        return self.request("OPTIONS", url, **kw)

    def _route(self, url: str, proxy: str | bool | None = None) -> str | bool | None:
        """The proxy a request, stream or socket to ``url`` goes through.

        The request's own ``proxy`` wins; ``None`` means "the session's". A
        session with a proxy of its own keeps it — the native side applies it
        when the request names none. Without one, ``trust_env`` reads the
        environment for this URL, ``NO_PROXY`` included. Until 0.12 the
        environment beat an explicit session proxy on requests, and streams
        and WebSockets never read it: they went direct, from the real address.
        """
        if proxy is not None or self._proxy:
            return proxy
        if not self._trust_env:
            return None
        scheme, sep, rest = url.partition("://")
        plain = {"ws": "http", "wss": "https"}.get(scheme.lower(), scheme) + sep + rest
        # "" is "go direct": NO_PROXY excluded the host, or nothing is set.
        return env_proxy(plain) or ""

    def load_page(
        self,
        url: str,
        *,
        page: str | bool | None = False,
        reload: bool = False,
        css: bool = False,
        favicon: bool = True,
        frames: bool = True,
        max_resources: int = 100,
        timeout: float | tuple[float, float] | None = None,
        **kw: Any,
    ) -> Page:
        """Loads a page the way a browser loads it: the document, then the
        resources its markup names.

            page = s.load_page("https://example.com/")
            page.document.text
            [(r.kind, r.url, r.status) for r in page.resources]

        The document goes out as a top-level navigation (``page`` names the
        page a link was followed from; the default is a typed address). Then
        every stylesheet, script, preload, image and frame the markup names
        is asked for at once, in the order the markup names it, as the kind
        of resource it is — its own ``Accept``, ``sec-fetch-dest``,
        ``priority`` and header order, ``Referer`` and ``sec-fetch-site``
        from the document — and the icon and prefetches after them, when
        the page has loaded. ``css=True`` also loads the fonts the
        stylesheets declare, with the stylesheet as the referrer. A resource
        that fails does not fail the page: it comes back with ``error`` set.

        Nothing runs a script or lays the page out: what a script would load
        and what only a rendered page asks for (lazy images, background
        images) are not guessed. See :mod:`curlpro.page`.

        :param reload: load it the way the reload button does. The document
            goes out with ``cache="no-cache"`` — revalidated even when fresh,
            with ``cache-control: max-age=0`` where the browser sends one —
            and the resources then go by their own freshness, so the fresh
            ones come out of the cache: a reload revalidates the document
            alone, in both browsers (measured on Chrome 154 and Firefox 156).
            Without a session ``cache`` there is nothing to revalidate, and
            the document is fetched again with the reload's header
        :param frames: load the documents of the page's ``<iframe>``s
        :param favicon: ask for the icon (``/favicon.ico`` without a
            ``<link rel=icon>``), as both browsers do
        :param max_resources: at most this many resources
        :param timeout: the limit for each request, the document's included
        :param kw: the document request's other arguments
        """
        from concurrent.futures import ThreadPoolExecutor

        doc = self.request("GET", url, page=page, mode="navigate", timeout=timeout,
                           **_reload_kw(reload, kw))
        result = Page(doc)
        if not is_html(doc):
            return result
        found = discover(doc.text, doc.url, favicon=favicon)
        if not frames:
            found = [f for f in found if f[1] != "iframe"]
        now, after = ordered(found[:max_resources])
        extra: dict[str, Any] = {} if timeout is None else {"timeout": timeout}

        def fetch(item: PageResource) -> PageResource:
            try:
                item.response = self.request("GET", item.url, **request_args(
                    item.url, item.kind, item.crossorigin, doc.url, extra, item.initiator))
            except Exception as exc:  # noqa: BLE001 — a failed resource does not fail the page
                item.error = exc
            return item

        items = [PageResource(u, k, c) for u, k, c in now]
        result.resources.extend(items)
        seen = {it.url for it in items}
        # The workers take the requests in the order they were submitted, so
        # they reach the wire in the markup's order, all at once.
        with ThreadPoolExecutor(max_workers=max(1, min(32, len(items) + 8))) as pool:
            futures = [pool.submit(fetch, it) for it in items]
            if css:
                for i, it in enumerate(items):
                    if it.kind not in ("style", "style-preload"):
                        continue
                    futures[i].result()
                    if not it.ok or it.response is None:
                        continue
                    sheet = it.response.url or it.url
                    for font in css_fonts(it.response.text, sheet):
                        if font in seen or len(result.resources) >= max_resources:
                            continue
                        seen.add(font)
                        f = PageResource(font, "font", None, initiator=sheet)
                        result.resources.append(f)
                        futures.append(pool.submit(fetch, f))
            for fut in futures:
                fut.result()
            # After the load: the icon, then what the page prefetches.
            late = [PageResource(u, k, c) for u, k, c in after if u not in seen]
            result.resources.extend(late)
            for fut in [pool.submit(fetch, it) for it in late]:
                fut.result()
        return result

    def fingerprint(self, url: str = "https://example.com/") -> "Fingerprint":
        """What a server would see from this session — without sending anything.

        The URL decides only the SNI and the Host header. It moves neither JA4
        nor JA3N — that independence is why JA4 replaced JA3 — but it does
        change the length of the ClientHello, so a name is used rather than
        nothing.

            with curlpro.Session("chrome-151-windows") as s:
                print(s.fingerprint().ja4)

        The session's own options are taken into account: ``force_http1``
        restricts ALPN, and ALPN is two characters of JA4. A fingerprint that
        ignored that would describe a different session.
        """
        if self._closed:
            raise RuntimeError("session is closed")
        return Fingerprint(_call("curlpro_session_fingerprint", self._id, url.encode("utf-8")))

    def browser(self, url: str = "", *, headless: bool = False, executable: str | None = None,
                profile_dir: str | None = None, gpu: str = "") -> Any:
        """Opens the session in the Chrome installed here — the browser of its
        profile's version, with its proxy, languages, time zone and cookies —
        and brings what the browser gets back into the session::

            with s.browser("https://example.com/login") as b:
                b.wait()                       # a person logs in; the window closes
            s.get("https://example.com/api/me")    # with the browser's cookies

        ``b.sync()`` brings the cookies at any moment, ``b.push()`` sends the
        session's newer ones to the browser, ``b.local_storage(origin)`` reads
        what a single-page app keeps there. A session whose profile is not the
        installed browser's version is refused: the cookies would go on under
        a fingerprint that betrays them. ``gpu="high-performance"`` opens it on
        the discrete GPU of a dual-GPU machine. See
        :mod:`curlpro.browser.handoff`.
        """
        if self._closed:
            raise RuntimeError("session is closed")
        from .browser.handoff import Handoff

        return Handoff(self, url, headless=headless, executable=executable, profile_dir=profile_dir,
                       gpu=gpu)

    @property
    def page(self) -> str | None:
        """The page the session's requests are made from — the initiator.

        With a page set, three headers are derived the way a browser derives
        them (measured on Chrome 153 and Firefox 156, identical): ``Referer``
        is the page's URL to its own origin and the page's origin elsewhere;
        ``Origin`` is the page's origin, on every cross-origin fetch and on
        any request with a body; ``sec-fetch-site`` is the relation between
        the page and the URL — same-origin, same-site or cross-site — and
        degrades along a redirect chain. Without a page the profile's own
        values go out: a navigation typed into the bar and a fetch from the
        request's own origin.

        A scraper sets it as it moves::

            r = s.get("https://example.com/app")     # the navigation
            s.page = r.url                            # from here on, from that page
            s.post("https://api.example.com/v1/x", json_body=...)   # Origin, Referer, cross-site

        ``None`` clears it. A request's own ``page=`` argument wins for that
        request; ``page=False`` sends one request with no initiator.
        """
        return self._page or None

    @page.setter
    def page(self, url: str | None) -> None:
        if self._closed:
            raise RuntimeError("session is closed")
        value = url or ""
        if not isinstance(value, str):
            raise TypeError(f"page must be a URL or None, got {type(url).__name__}")
        _call("curlpro_session_set_page", self._id, value.encode("utf-8"))
        self._page = value

    @property
    def top_level(self) -> str | None:
        """The address bar's page while :attr:`page` is a frame's document.

        A captcha or a widget lives in an iframe: its requests are made from
        the frame — that is the page, and ``Referer``, ``Origin`` and
        ``sec-fetch-site`` come from it — but under the page that embeds it.
        Both browsers key three things by the top-level site rather than by
        the page: the HTTP cache, the connection pool and the partitioned
        cookies (Chromium's ``Partitioned`` ones, and in Firefox every cookie
        a third party sets — Total Cookie Protection). Measured on Chrome 154
        and Firefox 156 (the hcapture -cache and -chips stands): b under a, b
        at the top level and b under c went on three connections in both, a
        resource cached under one site was fetched anew under another, and a
        partitioned cookie the frame set under a went back under a alone.
        Only the caller knows that a page is a frame's, so it is said here::

            s.page = "https://captcha.example/frame"        # the frame
            s.top_level = "https://shop.example/checkout"   # the page it is in
            s.post("https://captcha.example/api/check", json_body=...)

        ``None`` takes the page for the top level again. A top-level
        navigation is always under its own URL, whatever is set here; a
        request's own ``top_level=`` wins for that request.
        """
        return self._top_level or None

    @top_level.setter
    def top_level(self, url: str | None) -> None:
        if self._closed:
            raise RuntimeError("session is closed")
        value = url or ""
        if not isinstance(value, str):
            raise TypeError(f"top_level must be a URL or None, got {type(url).__name__}")
        _call("curlpro_session_set_top_level", self._id, value.encode("utf-8"))
        self._top_level = value

    def cache_info(self) -> CacheInfo:
        """What the session's cache holds and how it has served.

            s = curlpro.Session(cache=True)
            s.get(url); s.get(url)
            s.cache_info()["hits"]      # 1, when the response was fresh

        ``enabled`` is False for a session made without ``cache``; see
        :class:`CacheInfo` for the rest.
        """
        if self._closed:
            raise RuntimeError("session is closed")
        info = _call("curlpro_session_cache_info", self._id)
        # The native side leaves dir out for a cache in memory; a key that
        # is sometimes missing is a KeyError waiting for the caller.
        info.setdefault("dir", "")
        return info

    def clear_cache(self) -> None:
        """Empties the session's cache, its files on disk too.

        What a browser's "clear cached images and files" does: the next
        request of every resource goes out whole. The counters in
        :meth:`cache_info` are kept — they describe what the session did.
        """
        if self._closed:
            raise RuntimeError("session is closed")
        _call("curlpro_session_clear_cache", self._id)

    def headers_for(
        self,
        method: str = "GET",
        url: str = "https://example.com/",
        *,
        headers: Mapping[str, str | None] | None = None,
        header_order: Iterable[Any] | None = None,
        mode: str | None = None,
        page: str | bool | None = None,
        top_level: str | bool | None = None,
        credentials: str | None = None,
        protocol: str | float | None = None,
        default_headers: bool | None = None,
        session_headers: bool | None = None,
        resource: str | None = None,
        crossorigin: str | None = None,
        cache: str | None = None,
    ) -> dict[str, str]:
        """The headers this request would carry, without sending it.

            s.headers_for("POST", api_url, mode="fetch", page=page_url)
            # {'sec-ch-ua-platform': '"Windows"', ..., 'referer': ..., 'origin': ...}

        The same assembly the request itself runs — profile set, session
        headers, removals, order pattern, the page's ``Referer``, ``Origin``
        and ``sec-fetch-site`` — so the answer is what goes out, not a second
        implementation of the rules. Insertion order is send order.

        :meth:`fingerprint` answers the same question for a plain GET in the
        session's own mode; this one takes the request. The transport matters,
        so it follows ``protocol``: HTTP/1.1 adds ``Host`` and ``Connection``
        and uses the browser's letter case, HTTP/2 and HTTP/3 have neither.

        Refuses what the request would refuse: ``mode="fetch"`` on a profile
        without a fetch set raises :class:`~curlpro.ProfileCapabilityError`
        here too, which makes this the cheap way to ask before committing.

        ``cache="no-cache"`` shows a reload's ``cache-control: max-age=0``
        where the profile sends one. The validators a stored response would
        add are not shown: they depend on what the cache holds when the
        request goes, not on the request.
        """
        if self._closed:
            raise RuntimeError("session is closed")
        hdrs, suppress = _split_headers(headers)
        data = _call("curlpro_session_preview", self._id, encode({
            "method": method.upper(),
            "url": url,
            "headers": hdrs,
            "suppress_headers": suppress,
            "header_order": _order(header_order),
            "mode": mode or "",
            "page": _page_override(page),
            "top_level": _top_level_override(top_level),
            "credentials": credentials or "",
            "protocol": _protocol(protocol),
            "default_headers": default_headers,
            "session_headers": session_headers,
            "resource": resource or "",
            "crossorigin": crossorigin or "",
            "cache_mode": _cache_mode(cache),
        }))
        return {h["name"]: h["value"] for h in data["headers"]}

    def preflight_for(
        self,
        method: str = "GET",
        url: str = "https://example.com/",
        *,
        headers: Mapping[str, str | None] | None = None,
        mode: str | None = None,
        page: str | bool | None = None,
        top_level: str | bool | None = None,
        credentials: str | None = None,
        protocol: str | float | None = None,
        session_headers: bool | None = None,
    ) -> "dict[str, str] | None":
        """The CORS preflight this request would be preceded by, or None.

            s.preflight_for("POST", api_url, headers={"Content-Type": "application/json"}, page=page_url)
            # {'accept': '*/*', 'access-control-request-method': 'POST',
            #  'access-control-request-headers': 'content-type', 'origin': ..., ...}

        None means a browser would send the request straight out: it is not
        a fetch from a page to another origin, or it is a simple one — GET,
        HEAD or POST with nothing outside the CORS safelist. The same
        assembly the real preflight runs, so what this shows is what goes
        out — the request's own headers are not on it, only their names in
        ``access-control-request-headers``. The request is sent with the
        preflight automatically; this is for looking before sending.
        """
        if self._closed:
            raise RuntimeError("session is closed")
        hdrs, suppress = _split_headers(headers)
        data = _call("curlpro_session_preview", self._id, encode({
            "method": method.upper(),
            "url": url,
            "headers": hdrs,
            "suppress_headers": suppress,
            "mode": mode or "",
            "page": _page_override(page),
            # Taken for the request's sake: a preflight carries no cookie and
            # nothing of the top level, but a bad one is refused as the
            # request would refuse it.
            "top_level": _top_level_override(top_level),
            "credentials": credentials or "",
            "protocol": _protocol(protocol),
            "session_headers": session_headers,
            "preflight": True,
        }))
        if not data.get("needed"):
            return None
        return {h["name"]: h["value"] for h in data["headers"]}

    def audit(self, mode: str | None = None) -> list:
        """Contradictions in what this session would send.

        The second question, after "does my fingerprint look right": does
        anything here disagree with anything else. See :mod:`curlpro.audit`.

        The session is judged by what it has actually sent — the header
        sets its requests went out with — as well as by how it was built;
        ``mode="fetch"`` asks about fetch requests before any has gone out.
        """
        from .audit import audit as _audit
        return _audit(self, mode)

    def close(self) -> None:
        if not self._closed:
            _call("curlpro_session_close", self._id)
            self._closed = True
            # The jar has no handle of its own: it reads the session that is
            # now gone, and has to say so rather than name a stale number.
            self.cookies._closed = True

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        # The session holds open sockets on the Go side: without closing
        # they outlive the Python object.
        try:
            self.close()
        except Exception:
            pass


def request(method: str, url: str, *, impersonate: str = DEFAULT_PROFILE,
            verify: bool = True, timeout: float | tuple[float, float] = 30.0, proxy: str | None = None,
            **kw: Unpack[_OneOffRest]) -> Response:
    """A one-off request. For a series of them use Session."""
    session_kw: dict[str, Any] = {
        k: kw.pop(k)  # type: ignore[misc]
        for k in ("default_headers", "header_order", "allow_redirects",
                  "max_redirects", "cookies", "force_http1", "http3", "post_quantum")
        if k in kw
    }
    with Session(impersonate, verify=verify, timeout=timeout, proxy=proxy,
                 **session_kw) as s:
        # The session switches were popped into session_kw above.
        return s.request(method, url, **kw)  # type: ignore[misc]


def get(url: str, **kw: Unpack[OneOffKwargs]) -> Response:
    return request("GET", url, **kw)


def post(url: str, **kw: Unpack[OneOffKwargs]) -> Response:
    return request("POST", url, **kw)


def put(url: str, **kw: Unpack[OneOffKwargs]) -> Response:
    return request("PUT", url, **kw)


def patch(url: str, **kw: Unpack[OneOffKwargs]) -> Response:
    return request("PATCH", url, **kw)


def delete(url: str, **kw: Unpack[OneOffKwargs]) -> Response:
    return request("DELETE", url, **kw)


def head(url: str, **kw: Unpack[OneOffKwargs]) -> Response:
    return request("HEAD", url, **kw)


def options(url: str, **kw: Unpack[OneOffKwargs]) -> Response:
    return request("OPTIONS", url, **kw)

"""Shared option validation and request serialization for sync and async sessions."""
from __future__ import annotations

import base64
import math
import os
from typing import Any, Iterable, Mapping
from urllib.parse import urlencode, urlsplit, urlunsplit

from ._ffi import encode
from .timeouts import split_timeout as _split_timeout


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
    cookie_partition: Mapping[str, Any] | None = None,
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
        "cookie_partition": cookie_partition,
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

"""What a server sees, computed without sending anything.

Until this existed the only way to learn one's own fingerprint was to ask an
oracle — tls.browserleaks.com and the like. That made every check depend on
someone else's service being up, and it made "why am I being detected" a
question answerable only online.

The ClientHello is ours to build, so the same values are computed locally, from
the marshalled bytes rather than from the profile: key_share, ECH and padding
materialise only when the handshake is assembled, and their sizes are part of
the fingerprint. Checked against 50 captures in ``reference/baselines`` — JA4,
JA3N and the Akamai string all match what the oracle reported.
"""

from __future__ import annotations

import base64
import json
from typing import Any


class Fingerprint:
    """The network identity of a session.

        with curlpro.Session("chrome-151-windows") as s:
            fp = s.fingerprint()
            print(fp.ja4)       # t13d1516h2_8daaf6152771_806a8c22fdea
            print(fp.akamai)    # 1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p
    """

    __slots__ = ("_d",)

    def __init__(self, data: dict[str, Any]):
        self._d = data

    # -- TLS ---------------------------------------------------------------

    @property
    def ja4(self) -> str:
        """JA4 — stable across connections and across domains.

        The one to compare against a reference: extensions are sorted, so
        Chrome's per-connection shuffling does not move it.
        """
        return self._d.get("ja4", "")

    @property
    def ja4_r(self) -> str:
        """JA4 with the lists spelled out instead of hashed — for reading a diff."""
        return self._d.get("ja4_r", "")

    @property
    def ja3n(self) -> str:
        """JA3 with the extensions sorted. Stable, unlike plain JA3."""
        return self._d.get("ja3n", "")

    @property
    def ja3(self) -> str:
        """JA3 in send order.

        For a profile that shuffles its extensions — every Chrome since 110 —
        this legitimately differs between connections: twelve builds give
        twelve values. That is not a defect to be fixed; a frozen order is
        itself an anomaly. Compare :attr:`ja3n` or :attr:`ja4` instead.
        """
        return self._d.get("ja3", "")

    @property
    def ja3_text(self) -> str:
        """The string JA3 is the MD5 of — where a mismatch becomes readable."""
        return self._d.get("ja3_text", "")

    @property
    def akamai(self) -> str:
        """The HTTP/2 fingerprint: SETTINGS|WINDOW_UPDATE|PRIORITY|pseudo-order."""
        return self._d.get("akamai", "")

    @property
    def http2_frames(self) -> list[dict[str, Any]]:
        """The HTTP/2 connection's opening, frame by frame.

        What the session sends before and with its first request: the
        SETTINGS, the WINDOW_UPDATE, any PRIORITY frames, and the HEADERS
        frame of the same plain GET :attr:`headers` describes::

            [{"type": "SETTINGS", "stream": 0, "settings": ["1:65536", "2:0", "4:131072", "5:16384"]},
             {"type": "WINDOW_UPDATE", "stream": 0, "increment": 12517377},
             {"type": "HEADERS", "stream": 3, "flags": ["END_STREAM", "END_HEADERS", "PRIORITY"],
              "priority": {"weight": 42, "depends_on": 0, "exclusive": False}}]

        :attr:`akamai` keeps three things of this and drops the rest — where
        the request went, how its frame was flagged and what it weighed. The
        stream is the one to look at: a browser's first request goes on
        stream 1 in Chromium and Safari and on stream 3 in Firefox (and in
        okhttp), and the Akamai string reads the same for both. A weight is
        as RFC 7540 counts it, 1–256. The shape is the one ``hcapture``
        records a browser's opening in (``h2_opening``), so a capture
        compares with it as it is; an echo service that lists the frames it
        received (``sent_frames`` at tls.peet.ws) says the same in its own
        words. Empty on a session forced to HTTP/1.1. Part of :meth:`diff`.
        """
        return [dict(f) for f in self._d.get("http2_frames") or []]

    @property
    def first_stream(self) -> int:
        """The stream the connection's first request goes on — the HEADERS
        frame's in :attr:`http2_frames`; 0 on a session forced to HTTP/1.1."""
        for f in self._d.get("http2_frames") or []:
            if f.get("type") == "HEADERS":
                return int(f.get("stream", 0))
        return 0

    # -- the raw material --------------------------------------------------

    @property
    def ciphers(self) -> list[str]:
        return list(self._d.get("ciphers") or [])

    @property
    def extensions(self) -> list[str]:
        return list(self._d.get("extensions") or [])

    @property
    def curves(self) -> list[str]:
        return list(self._d.get("curves") or [])

    @property
    def sigalgs(self) -> list[str]:
        return list(self._d.get("sigalgs") or [])

    @property
    def alpn(self) -> list[str]:
        return list(self._d.get("alpn") or [])

    @property
    def client_hello(self) -> bytes:
        """The ClientHello handshake message the values above were read from.

        The bytes a server's first read would contain, without the 5-byte TLS
        record header: ``client_hello[0] == 1``. Key shares and GREASE are
        drawn afresh per call, so two calls differ in those bytes while
        agreeing in everything a fingerprint hashes — which is why the field
        is not part of :meth:`diff`. ``len()`` of it answers whether the
        hello fits one TCP segment: with a post-quantum key share it does not,
        for a browser and for this client alike (see ``post_quantum``).
        """
        return base64.b64decode(self._d.get("client_hello") or "")

    # -- HTTP --------------------------------------------------------------

    @property
    def headers(self) -> list[str]:
        """Header names in send order, as an ordinary GET would send them."""
        return list(self._d.get("headers") or [])

    @property
    def headers_http1(self) -> list[str]:
        """The same over HTTP/1.1, where the set differs.

        Chrome sends no ``priority`` there and Firefox no ``TE``, so this is a
        different list rather than the same one reordered.
        """
        return list(self._d.get("headers_http1") or [])

    @property
    def ja4h(self) -> str:
        """JA4H — the fingerprint of the request, for a plain GET.

        Licensed differently from everything else here. JA4 for TLS is BSD-3
        and free; JA4H falls under the FoxIO License 1.1 and is patent-pending:
        internal and academic use is free, commercial monetisation needs an OEM
        licence from FoxIO. Computing it in a product is therefore a decision,
        not a detail — which is why it is said here rather than buried.

        Two clients with identical TLS can still differ here, which is why the
        two are scored together.

        Empty in a library built with ``-tags nofoxio``, where none of the
        FoxIO-licensed code is compiled in — see :attr:`ja4h_available`.
        """
        return self._d.get("ja4h", "")

    @property
    def ja4h_http1(self) -> str:
        """The same over HTTP/1.1, where the header set and the version differ."""
        return self._d.get("ja4h_http1", "")

    @property
    def ja4h_available(self) -> bool:
        """Whether this build computes JA4H at all.

        False in a library built with ``-tags nofoxio``: a dependency review
        that objects to the FoxIO License 1.1 can drop JA4H without dropping
        the library, and everything else is computed as before. Reported rather
        than inferred from an empty string, which the real implementation never
        returns.
        """
        return bool(self._d.get("ja4h_available", True))

    @property
    def user_agent(self) -> str:
        return self._d.get("user_agent", "")

    @property
    def profile(self) -> str:
        return self._d.get("profile", "")

    @property
    def device(self) -> str:
        """The identity this session presents itself as — the name chosen
        from the profile's list, also when it was chosen with
        ``device="random"`` — or ``""`` when none was chosen. What a parser
        records beside the profile name to see which devices get banned;
        :attr:`device_kind` says whether that is a phone."""
        return self._d.get("device", "")

    @property
    def devices(self) -> list[str]:
        """The names the profile offers; empty on a profile without a pool."""
        return list(self._d.get("devices") or [])

    @property
    def device_kind(self) -> str:
        """What the devices are: ``"phone"`` (a model and its Android),
        ``"desktop"`` (a Windows or macOS release, a CPU and a Chrome build),
        ``"iphone"`` (an iOS version) or ``"distro"`` (a Linux distribution
        token); ``""`` on a profile without a pool. Until 0.11 every pool was
        phones, so "has devices" meant "is a phone"; since then it does not."""
        return self._d.get("device_kind", "")

    @property
    def measured(self) -> bool:
        """True when every part of the profile was captured from the browser.

        False for a transcribed profile — one taken from another project's
        description (``source`` says which) rather than seen on the wire
        here. The audit reports the same as ``transcribed_profile``."""
        return not self._d.get("source")  # a covers-only mark counts: that part was not measured

    @property
    def source(self) -> dict[str, Any] | None:
        """Where a transcribed profile came from: ``kind``, ``from``, ``ref``,
        ``path``, ``date`` and a ``note`` on what was taken; ``None`` for a
        captured profile."""
        return self._d.get("source") or None

    @property
    def hello_edits(self) -> list[str]:
        """What a session option changed in the profile's ClientHello, so that
        it is no longer the one the browser sent — ``post_quantum="mlkem"`` on
        a browser before ML-KEM. Empty when the hello is the profile's. The
        audit reports it as ``hello_not_the_browsers``."""
        return list(self._d.get("hello_edits") or [])

    def to_dict(self) -> dict[str, Any]:
        """Everything as plain data — serialisable, storable, comparable."""
        return dict(self._d)

    #: Fields whose order is drawn per connection rather than fixed.
    #:
    #: Only the extension list: Chrome ≥110 shuffles it on every handshake, so
    #: two sessions of the same profile legitimately send it in different
    #: orders. Comparing those lists as written reports noise on every call —
    #: which is exactly why JA4 sorts them. Everything else keeps its order,
    #: the header list above all: there the order *is* the fingerprint.
    _UNORDERED = ("extensions",)

    #: What :meth:`diff`, ``==`` and ``hash()`` compare. ``http2_frames``
    #: joined them in 0.41: the Akamai string was the only HTTP/2 value
    #: compared until then, and it does not carry the stream the first
    #: request goes on — a Firefox profile on stream 1 equalled the browser,
    #: which opens on 3.
    _COMPARED = ("ja4", "ja3n", "akamai", "http2_frames", "ja4h", "ja4h_http1", "user_agent",
                 "ciphers", "extensions", "curves", "sigalgs", "alpn",
                 "headers", "headers_http1")

    def diff(self, other: "Fingerprint") -> dict[str, tuple[Any, Any]]:
        """What differs between two fingerprints.

        Answers the question a profile edit actually raises: did this change
        anything a server can see, and what exactly.

            a = curlpro.Session("chrome-151-windows").fingerprint()
            b = curlpro.Session("chrome-152-windows").fingerprint()
            for field, (mine, theirs) in a.diff(b).items():
                print(field, mine, "->", theirs)

        Prints, among other things, that Chrome 152 added the extension
        ``ca34`` — trust_anchors — rather than merely that two hashes are
        unequal.
        """
        out: dict[str, tuple[Any, Any]] = {}
        for key in self._COMPARED:
            mine, theirs = self._d.get(key), other._d.get(key)
            if key in self._UNORDERED and isinstance(mine, list) and isinstance(theirs, list):
                if sorted(mine) == sorted(theirs):
                    continue
            if mine != theirs:
                out[key] = (mine, theirs)
        return out

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Fingerprint):
            return NotImplemented
        # Plain JA3 is deliberately excluded: it moves between connections for
        # every shuffling profile, so comparing it would make two identical
        # sessions look different.
        return not self.diff(other)

    def __hash__(self) -> int:
        """Hashable, and consistent with equality.

        Defining ``__eq__`` alone makes a class unhashable in Python, so a set
        of fingerprints or a dict keyed by one raised ``TypeError`` — found by
        lint, not by a user, which is the cheap way to find it. The hash covers
        the same fields ``diff`` compares, with the unordered ones sorted, so
        equal fingerprints always hash alike.
        """
        parts = []
        for key in self._COMPARED:
            v = self._d.get(key)
            if key == "http2_frames":
                v = json.dumps(v, sort_keys=True)  # a list of dicts
            elif isinstance(v, list):
                v = tuple(sorted(v) if key in self._UNORDERED else v)
            parts.append((key, v))
        return hash(tuple(parts))

    def _opening(self) -> str:
        """The opening frames on one line: ``SETTINGS, WINDOW_UPDATE,
        HEADERS on stream 3 (weight 42)``."""
        parts = []
        for f in self._d.get("http2_frames") or []:
            text = str(f.get("type", "?"))
            if f.get("stream"):
                text += f" on stream {f['stream']}"
            prio = f.get("priority")
            if prio:
                text += f" (weight {prio.get('weight')}{', exclusive' if prio.get('exclusive') else ''})"
            parts.append(text)
        return ", ".join(parts) or "-"

    def __repr__(self) -> str:
        return f"<Fingerprint {self.profile or '?'} ja4={self.ja4}>"

    def __str__(self) -> str:
        lines = [
            f"profile  {self.profile}",
            f"JA4      {self.ja4}",
            f"JA3N     {self.ja3n}",
            f"Akamai   {self.akamai}",
            f"H2 open  {self._opening()}",
            f"JA4H     {self.ja4h}",
            f"ALPN     {', '.join(self.alpn)}",
            f"headers  {' '.join(self.headers)}",
        ]
        return "\n".join(lines)

# Request headers in the Go API

Set `Request.CaptureRequestHeaders = true` to retain the header fields encoded
by the HTTP/1.1, HTTP/2 or HTTP/3 transport. The default is false.

`Response.RequestHeaders` and `Stream.RequestHeaders` contain ordered
`[][2]string` name/value pairs for the final request. Each entry in `History`
and `Preflights` has its own `RequestHeaders`, `RawHeaders` and `Proto`.
Repeated fields remain separate; HTTP/2 and HTTP/3 pseudo-headers are included.
Values are unmasked, including Cookie and Authorization. The library does not
write them to a log or disk.

The capture includes cookies added by the jar, updated cookies on redirects,
transport-generated body headers and conditional cache validators. A fresh
cache hit has no outgoing block. A cached preflight likewise has none.
Revalidation returns the headers of the conditional request; the response
itself retains the existing merged cache semantics.

This is the last encoded request block for each returned hop, not a history
of every internal retry or proof that the peer received each byte. Failed
requests without a returned response do not expose a header capture. WebSocket
handshakes use a separate API and are not covered by this option.

The API is available from curlPro 0.42.1. It is an opt-in Go feature; the C ABI
and Python request JSON remain unchanged.

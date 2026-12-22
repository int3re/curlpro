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

This option alone keeps the last encoded request block for each returned hop.
Encoding does not prove that the peer received each byte.

The API is available from curlPro 0.42.1. It is an opt-in Go feature; the C ABI
and Python request JSON remain unchanged.

## Exchange and WebSocket events in 0.42.2

Set `Request.OnExchange` to a `func(curlpro.Exchange)` for a synchronous
timeline. Sequence numbers start at one for every Do or DoStream. The hook
enables header capture even on failure. The following kinds distinguish
the decisions made during a request.

| Kind | Meaning |
|---|---|
| redirect, preflight | Intermediate response or network OPTIONS |
| retry-status, retry-error | Policy retry after a response or transport error, with RetryDelay |
| stale-connection, h3-fallback | Resend on a fresh socket or fallback from HTTP/3 to TCP |
| critical-ch | Navigation restarted for critical client hints |
| response, failure | Final headers or a failed exchange |

The final body and trailers still belong to the caller. A positive
`TraceBodyLimit` opts into reading otherwise discarded intermediate bodies
up to that many bytes under the request deadlines. This can add read time
and change connection reuse. Check BodyIncomplete and Err. RequestBody
is the prepared in-memory payload, excluding file and streaming inputs.
No events are generated for validation before a send, individual dial
candidates, TLS handshake retries or packet retransmissions.

Set `WebSocketOptions.OnTrace` to a `func(curlpro.WebSocketEvent)`. The
handshake event carries the encoded request and the actual response,
including on refused upgrades. WebSocketOptions.TraceBodyLimit enables
the refused response body. Frame events carry direction, opcode, FIN,
RSV1, masking state, unmasked payload and close details. Compressed or
fragmented messages also produce a decoded message event. Errors are
reported separately. Incoming events are observed as Recv consumes bytes.
The hooks do not start a background reader. Socket hooks can run concurrently
on the reader and writer, so synchronize shared state and never re-enter
the socket. Treat callback data as read-only and copy borrowed payloads
before keeping them. All tracing is off by default.

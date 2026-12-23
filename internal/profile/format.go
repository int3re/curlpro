package profile

// FormatVersion is the oldest native library that reads every field a
// profile may carry, and what a profile bundle asks for as min_abi.
//
// The library reads a profile strictly — a field it does not know fails the
// load (DisallowUnknownFields) — so a bundle has to name the release that
// brought the newest field or value its profiles can hold. It must not name
// a later one: since 0.34.0 the library's version is the package's, and
// asking for the release a bundle is published from would cut every older
// minor off the profile updates while it could read them all. The format
// was 0.33.0 (the HPACK, PRIORITY-frame and DATA-frame fields) until 0.40.0
// brought http2.stream_weights and stream_weight_urgency: a library before
// it would refuse the Firefox and Chromium profiles that carry them. 0.40.1
// raised it with no new field: Safari 27's http3 section advertises an
// active_connection_id_limit of 64, which a library before it reads and
// cannot keep — uquic held four and closed the connection on the fifth ID a
// server issued, after the handshake, under the request — and it sent a
// 6:10485760 SETTINGS Safari does not. A value an older library mishandles
// counts as one it refuses. 0.41.0 brought http2.first_stream_id, which the
// Gecko and okhttp profiles carry.
//
// Raise it to the coming release when a profile field is added, or a value
// an older library refuses. TestTheProfileFormatIsDeclared fails when the
// fields change, so the question is asked at least for those.
// 0.42.4 adds explicit TLS version bounds, ECH policy and dynamic hint values.
const FormatVersion = "0.42.4"

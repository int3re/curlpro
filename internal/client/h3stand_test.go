package client

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	quic "github.com/curlpro/curlpro/third_party/uquic"
	"github.com/curlpro/curlpro/third_party/uquic/quicvarint"
	utls "github.com/curlpro/curlpro/third_party/utls"
	"github.com/quic-go/qpack"

	cqpack "github.com/curlpro/curlpro/internal/qpack"
)

// An HTTP/3 stand of our own, for tests.
//
// Header order over HTTP/3 used to be observed by nothing: public oracles
// return `perk` — SETTINGS, pseudo-headers, transport parameters — and not the
// order of ordinary fields. cmd/hcapture can see it, but it is driven by hand
// against a live browser and captures references rather than checking us.
//
// So the order of the headers our own client puts on the wire was taken on
// trust. That is exactly how a real bug once survived: the custom-header anchor
// worked only over HTTP/1.1, because every Python header test runs with
// force_http1=True (docs/STAGE13-RESULTS.md).
//
// This stand closes that. It speaks the little of HTTP/3 a test needs: accept
// the QUIC connection, read the request stream, decode the HEADERS frame with
// our own QPACK, remember the fields in wire order, answer 200. The decoding is
// the same code path hcapture uses, so what is checked here is what a capture
// would show.

const (
	h3FrameData     = 0x0
	h3FrameHeaders  = 0x1
	h3FrameSettings = 0x4
	h3StreamControl = 0x0
	h3StreamQPACKEn = 0x2
	h3StreamQPACKDe = 0x3
)

// h3Stand is a minimal HTTP/3 server that records what it was sent.
type h3Stand struct {
	// Optional per-connection hooks for the Python integration stand.
	control func(uint64, []byte)
	answer  func(uint64, h3Request) []byte
	addr    string

	mu      sync.Mutex
	seen    []h3Request
	closers []io.Closer
	// priorities are the PRIORITY_UPDATE frames the client sent on its
	// control stream, by the stream they name.
	priorities map[uint64]string
	// settings are the identifiers of each connection's SETTINGS frame, in
	// the order sent, one entry per connection as they arrive.
	settings [][]uint64
	// ech is whether each connection's ECH was accepted, in order.
	ech []bool
}

// settingsSince waits for a SETTINGS frame after the first n and returns its
// identifiers: the control stream runs beside the request and may come later.
func (s *h3Stand) settingsSince(t *testing.T, n int) []uint64 {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		if len(s.settings) > n {
			got := s.settings[n]
			s.mu.Unlock()
			return got
		}
		s.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no SETTINGS frame arrived")
	return nil
}

// settingsCount is how many SETTINGS frames have arrived so far.
func (s *h3Stand) settingsCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.settings)
}

// h3Request is one request as it arrived, with the field order preserved.
type h3Request struct {
	Method  string
	Path    string
	Names   []string // header names in wire order, pseudo-headers included
	Headers map[string]string
}

// names returns the ordinary header names, dropping the pseudo-headers: the
// pseudo-header order is a separate matter, checked by the oracles.
func (r h3Request) names() []string {
	var out []string
	for _, n := range r.Names {
		if len(n) > 0 && n[0] != ':' {
			out = append(out, n)
		}
	}
	return out
}

// startH3Stand raises the stand on the loopback and returns it.
func startH3Stand(t *testing.T) *h3Stand {
	t.Helper()
	return startH3StandWith(t, nil)
}

// startH3StandWith raises the stand with its TLS configuration changed by
// tweak first: ECH keys, a hook that sees the hello.
func startH3StandWith(t *testing.T, tweak func(*utls.Config)) *h3Stand {
	t.Helper()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("udp: %v", err)
	}
	return startH3StandOn(t, udp, tweak)
}

func startH3StandOn(t *testing.T, udp net.PacketConn, tweak func(*utls.Config)) *h3Stand {
	t.Helper()
	t.Cleanup(func() { udp.Close() })
	cert, err := utls.LoadX509KeyPair("../../capture/certs/tls.crt", "../../capture/certs/tls.key")
	if err != nil {
		t.Skipf("no stand certificate (run scripts/gen-certs.sh): %v", err)
	}

	tlsCfg := &utls.Config{
		Certificates: []utls.Certificate{cert},
		NextProtos:   []string{"h3"},
	}
	if tweak != nil {
		tweak(tlsCfg)
	}
	ln, err := quic.Listen(udp, tlsCfg, &quic.Config{MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("quic listen: %v", err)
	}

	_, port, _ := net.SplitHostPort(udp.LocalAddr().String())
	s := &h3Stand{addr: "localhost:" + port}
	s.track(ln)
	t.Cleanup(s.close)

	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go s.serveConn(conn)
		}
	}()
	return s
}

func (s *h3Stand) url(path string) string { return "https://" + s.addr + path }

func (s *h3Stand) track(c io.Closer) {
	s.mu.Lock()
	s.closers = append(s.closers, c)
	s.mu.Unlock()
}

func (s *h3Stand) close() {
	s.mu.Lock()
	closers := s.closers
	s.closers = nil
	s.mu.Unlock()
	for _, c := range closers {
		c.Close()
	}
}

// last returns the most recent request, waiting for it to arrive: the stream is
// served in a goroutine of its own and can finish after the response.
func (s *h3Stand) last(t *testing.T) h3Request {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		n := len(s.seen)
		var r h3Request
		if n > 0 {
			r = s.seen[n-1]
		}
		s.mu.Unlock()
		if n > 0 {
			return r
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the stand saw no request")
	return h3Request{}
}

func (s *h3Stand) serveConn(conn *quic.Conn) {
	s.mu.Lock()
	s.ech = append(s.ech, conn.ConnectionState().TLS.ECHAccepted)
	s.mu.Unlock()
	// The decoder is per connection: the dynamic table belongs to the
	// connection, and the encoder stream fills it.
	dec := cqpack.NewDecoder(0)

	// The control stream: HTTP/3 requires one, and a client that gets no
	// SETTINGS may wait for it before sending anything.
	if ctrl, err := conn.OpenUniStream(); err == nil {
		var b []byte
		b = quicvarint.Append(b, h3StreamControl)
		b = quicvarint.Append(b, h3FrameSettings)
		b = quicvarint.Append(b, 0) // an empty SETTINGS frame is legal
		_, _ = ctrl.Write(b)
	}

	go func() {
		for {
			str, err := conn.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			go s.serveUni(str, dec)
		}
	}()

	for {
		str, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go s.serveStream(str, dec)
	}
}

// serveUni feeds the QPACK encoder stream into the decoder. Without it a
// reference to the dynamic table in a request cannot be resolved.
func (s *h3Stand) serveUni(str *quic.ReceiveStream, dec *cqpack.Decoder) {
	r := quicvarint.NewReader(str)
	t, err := quicvarint.Read(r)
	if err != nil {
		return
	}
	switch t {
	case h3StreamQPACKEn:
		_ = dec.ReadEncoderStream(str)
	case h3StreamControl:
		s.readControl(r)
	case h3StreamQPACKDe:
		_, _ = io.Copy(io.Discard, str)
	default:
		_, _ = io.Copy(io.Discard, str)
	}
}

// readControl records the PRIORITY_UPDATE frames of the client's control
// stream (RFC 9218, section 7.1: the prioritized stream's ID, then the
// priority field value) and skips every other frame.
func (s *h3Stand) readControl(r quicvarint.Reader) {
	const priorityUpdateRequest = 0xF0700
	for {
		frameType, err := quicvarint.Read(r)
		if err != nil {
			return
		}
		n, err := quicvarint.Read(r)
		if err != nil {
			return
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return
		}
		if s.control != nil {
			s.control(frameType, payload)
			continue
		}
		if frameType == h3FrameSettings {
			var ids []uint64
			for b := payload; len(b) > 0; {
				id, used, err := quicvarint.Parse(b)
				if err != nil {
					break
				}
				b = b[used:]
				_, used, err = quicvarint.Parse(b)
				if err != nil {
					break
				}
				b = b[used:]
				ids = append(ids, id)
			}
			s.mu.Lock()
			s.settings = append(s.settings, ids)
			s.mu.Unlock()
			continue
		}
		if frameType != priorityUpdateRequest {
			continue
		}
		id, used, err := quicvarint.Parse(payload)
		if err != nil {
			continue
		}
		s.mu.Lock()
		if s.priorities == nil {
			s.priorities = map[uint64]string{}
		}
		s.priorities[id] = string(payload[used:])
		s.mu.Unlock()
	}
}

// priorityOf is what the client declared for a stream, and whether it did.
func (s *h3Stand) priorityOf(stream uint64) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.priorities[stream]
	return v, ok
}

func (s *h3Stand) serveStream(str *quic.Stream, dec *cqpack.Decoder) {
	defer str.Close()
	r := quicvarint.NewReader(str)
	for {
		frameType, err := quicvarint.Read(r)
		if err != nil {
			return
		}
		n, err := quicvarint.Read(r)
		if err != nil {
			return
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(str, payload); err != nil {
			return
		}
		if frameType != h3FrameHeaders {
			continue // DATA and the rest say nothing about the order
		}

		req := h3Request{Headers: map[string]string{}}
		next := dec.Decode(uint64(str.StreamID()), payload)
		for {
			hf, err := next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return
			}
			switch hf.Name {
			case ":method":
				req.Method = hf.Value
			case ":path":
				req.Path = hf.Value
			}
			req.Names = append(req.Names, hf.Name)
			req.Headers[hf.Name] = hf.Value
		}

		s.mu.Lock()
		s.seen = append(s.seen, req)
		s.mu.Unlock()

		s.respond(str, req)
		return
	}
}

func (s *h3Stand) respond(str *quic.Stream, req h3Request) {
	body := []byte("ok " + req.Path)
	var block []byte
	buf := &appendWriter{&block}
	enc := qpack.NewEncoder(buf)
	_ = enc.WriteField(qpack.HeaderField{Name: ":status", Value: "200"})
	if s.answer != nil {
		body = s.answer(uint64(str.StreamID()), req)
		_ = enc.WriteField(qpack.HeaderField{Name: "content-type", Value: "application/json"})
		_ = enc.WriteField(qpack.HeaderField{Name: "content-encoding", Value: "br"})
	} else {
		_ = enc.WriteField(qpack.HeaderField{Name: "content-type", Value: "text/plain"})
	}
	_ = enc.WriteField(qpack.HeaderField{Name: "content-length", Value: fmt.Sprint(len(body))})
	_ = enc.Close()

	var out []byte
	out = quicvarint.Append(out, h3FrameHeaders)
	out = quicvarint.Append(out, uint64(len(block)))
	out = append(out, block...)
	out = quicvarint.Append(out, h3FrameData)
	out = quicvarint.Append(out, uint64(len(body)))
	out = append(out, body...)
	_, _ = str.Write(out)
}

// appendWriter lets the QPACK encoder write into a slice without a bytes.Buffer.
type appendWriter struct{ b *[]byte }

func (w *appendWriter) Write(p []byte) (int, error) {
	*w.b = append(*w.b, p...)
	return len(p), nil
}

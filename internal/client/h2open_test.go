package client

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	xhttp2 "golang.org/x/net/http2"
	xhpack "golang.org/x/net/http2/hpack"

	"github.com/curlpro/curlpro/internal/profile"
)

// openingStand is an HTTP/2 server that records how each connection opened:
// every frame the client sent up to and with its first HEADERS, in the shape
// cmd/hcapture records a browser's (h2_opening), and the stream of every
// request after it. It answers 204.
type openingStand struct {
	addr string

	mu    sync.Mutex
	conns []*openedConn
}

type openedConn struct {
	frames  []H2Frame
	streams []uint32
}

var h2TestFlags = map[xhttp2.FrameType][]struct {
	bit  xhttp2.Flags
	name string
}{
	xhttp2.FrameSettings: {{0x1, "ACK"}},
	xhttp2.FramePing:     {{0x1, "ACK"}},
	xhttp2.FrameHeaders:  {{0x1, "END_STREAM"}, {0x4, "END_HEADERS"}, {0x8, "PADDED"}, {0x20, "PRIORITY"}},
	xhttp2.FrameData:     {{0x1, "END_STREAM"}, {0x8, "PADDED"}},
}

// wireFrame reads a received frame into the record, as cmd/hcapture does.
func wireFrame(f xhttp2.Frame) H2Frame {
	h := f.Header()
	out := H2Frame{Type: h.Type.String(), Stream: h.StreamID}
	for _, fl := range h2TestFlags[h.Type] {
		if h.Flags&fl.bit != 0 {
			out.Flags = append(out.Flags, fl.name)
		}
	}
	switch f := f.(type) {
	case *xhttp2.SettingsFrame:
		_ = f.ForeachSetting(func(s xhttp2.Setting) error {
			out.Settings = append(out.Settings, fmt.Sprintf("%d:%d", uint16(s.ID), s.Val))
			return nil
		})
	case *xhttp2.WindowUpdateFrame:
		out.Increment = f.Increment
	case *xhttp2.PriorityFrame:
		out.Priority = &H2FramePriority{Weight: int(f.Weight) + 1, DependsOn: f.StreamDep, Exclusive: f.Exclusive}
	case *xhttp2.MetaHeadersFrame:
		if f.HasPriority() {
			out.Priority = &H2FramePriority{Weight: int(f.Priority.Weight) + 1, DependsOn: f.Priority.StreamDep,
				Exclusive: f.Priority.Exclusive}
		}
	}
	return out
}

func startOpeningStand(t *testing.T) *openingStand {
	t.Helper()
	cert, err := tls.LoadX509KeyPair("../../capture/certs/tls.crt", "../../capture/certs/tls.key")
	if err != nil {
		t.Skipf("no stand certificate: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	st := &openingStand{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go st.serve(c)
		}
	}()
	return st
}

func (st *openingStand) serve(c net.Conn) {
	defer c.Close()
	preface := make([]byte, len(xhttp2.ClientPreface))
	if _, err := io.ReadFull(c, preface); err != nil {
		return
	}
	fr := xhttp2.NewFramer(c, c)
	fr.ReadMetaHeaders = xhpack.NewDecoder(1<<16, nil)
	_ = fr.WriteSettings()
	oc := &openedConn{}
	var frames []H2Frame
	listed := false
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		if !listed {
			frames = append(frames, wireFrame(f))
		}
		switch f := f.(type) {
		case *xhttp2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *xhttp2.PingFrame:
			if !f.IsAck() {
				_ = fr.WritePing(true, f.Data)
			}
		case *xhttp2.MetaHeadersFrame:
			st.mu.Lock()
			if !listed {
				listed, oc.frames = true, frames
				st.conns = append(st.conns, oc)
			}
			oc.streams = append(oc.streams, f.StreamID)
			st.mu.Unlock()
			if f.StreamEnded() {
				st.answer(fr, f.StreamID)
			}
		case *xhttp2.DataFrame:
			if f.StreamEnded() {
				st.answer(fr, f.StreamID)
			}
		}
	}
}

func (st *openingStand) answer(fr *xhttp2.Framer, stream uint32) {
	var hb bytes.Buffer
	_ = xhpack.NewEncoder(&hb).WriteField(xhpack.HeaderField{Name: ":status", Value: "204"})
	_ = fr.WriteHeaders(xhttp2.HeadersFrameParam{StreamID: stream, BlockFragment: hb.Bytes(), EndStream: true, EndHeaders: true})
}

func (st *openingStand) url(path string) string { return "https://" + st.addr + path }

func (st *openingStand) count() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.conns)
}

// conn is the n-th connection that made a request, as it stands now.
func (st *openingStand) conn(t *testing.T, n int) openedConn {
	t.Helper()
	st.mu.Lock()
	defer st.mu.Unlock()
	if n >= len(st.conns) {
		t.Fatalf("the stand saw %d connections with a request, want one more than %d", len(st.conns), n)
	}
	return openedConn{frames: slices.Clone(st.conns[n].frames), streams: slices.Clone(st.conns[n].streams)}
}

// withoutAcks drops the SETTINGS ACK: where it falls among the opening
// frames is who read whose SETTINGS first, not what the client is.
func withoutAcks(frames []H2Frame) []H2Frame {
	var out []H2Frame
	for _, f := range frames {
		if f.Type == "SETTINGS" && slices.Contains(f.Flags, "ACK") {
			continue
		}
		out = append(out, f)
	}
	return out
}

func framesText(frames []H2Frame) string {
	b, _ := json.Marshal(frames)
	return string(b)
}

func loadedProfiles(t *testing.T) *profile.Registry {
	t.Helper()
	reg := profile.NewRegistry()
	if err := reg.LoadFS(os.DirFS("../../profiles"), "."); err != nil {
		t.Fatal(err)
	}
	return reg
}

// The stream a browser's first request goes on is a fact of its HTTP/2
// stack, and every profile of the stack says it: Gecko's Http2Session counts
// from 3 (stream 1 is kept for an Upgrade it never makes) and so does
// okhttp's Http2Connection; Chromium's SpdySession and Safari count from 1.
// The Firefox profiles opened on 1 until 0.41 — nothing the project compared
// carried the number — and ServicePipe turned all 56 away (issues-6).
func TestTheFirstStreamIsTheStacks(t *testing.T) {
	reg := loadedProfiles(t)
	seen := map[uint32]int{}
	for _, name := range reg.Names() {
		p, err := reg.Resolve(name)
		if err != nil {
			t.Fatal(err)
		}
		want := uint32(1)
		switch {
		case p.Family() == "firefox", p.Family() == "tor", p.Family() == "okhttp":
			want = 3
		case strings.Contains(name, "-app-android"):
			want = 3 // an Android application's stack is okhttp
		}
		if len(p.HTTP2.PriorityFrames) > 0 {
			want = p.HTTP2.PriorityFrames[len(p.HTTP2.PriorityFrames)-1].StreamID + 2
		}
		if got := p.HTTP2.FirstStream(); got != want {
			t.Errorf("%s (%s): the first request goes on stream %d, its stack's goes on %d", name, p.Family(), got, want)
		}
		// Every Firefox in the catalog offers certificate compression, and
		// its retry's hello does not (retryhello_test.go).
		if retry := p.TLS.RetryOmitsCertCompression; p.Family() == "firefox" && (retry == nil || !*retry) {
			t.Errorf("%s: a Firefox profile without tls.retry_omits_cert_compression", name)
		}
		seen[want]++
	}
	if seen[3] < 70 || seen[1] < 250 {
		t.Errorf("profiles by first stream: %v", seen)
	}
}

// Fingerprint.HTTP2Frames is a preview, and a preview is worth what it has
// in common with the wire: every profile opens a connection to a stand, and
// the frames the stand received — types, streams, flags, SETTINGS, the
// increment, the HEADERS priority — are the ones the fingerprint listed
// before anything was sent. The first request's stream is the profile's.
func TestTheOpeningPreviewIsTheWire(t *testing.T) {
	reg := loadedProfiles(t)
	stand := startOpeningStand(t)
	checked := 0
	for _, name := range reg.Names() {
		p, err := reg.Resolve(name)
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(p, Options{InsecureSkipVerify: true, DefaultHeaders: true, Timeout: 15 * time.Second})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		url := stand.url("/" + name)
		fp, err := s.Fingerprint(url)
		if err != nil {
			s.Close()
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.Contains(fp.ALPN, "h2") {
			s.Close()
			continue
		}
		n := stand.count()
		if _, err := s.Do(&Request{Method: "GET", URL: url}); err != nil {
			s.Close()
			t.Fatalf("%s: %v", name, err)
		}
		s.Close()
		got := withoutAcks(stand.conn(t, n).frames)
		if !reflect.DeepEqual(got, fp.HTTP2Frames) {
			t.Errorf("%s: the connection opened with\n  %s\nand the fingerprint said\n  %s", name, framesText(got),
				framesText(fp.HTTP2Frames))
			continue
		}
		last := got[len(got)-1]
		if last.Type != "HEADERS" || last.Stream != p.HTTP2.FirstStream() {
			t.Errorf("%s: the first request went as %s on stream %d, the profile says stream %d", name, last.Type,
				last.Stream, p.HTTP2.FirstStream())
		}
		checked++
	}
	if checked < 350 {
		t.Errorf("only %d profiles were checked", checked)
	}
}

// The requests after the first count up by two from it, on one connection.
func TestRequestsCountUpFromTheFirstStream(t *testing.T) {
	stand := startOpeningStand(t)
	for _, tc := range []struct {
		profile string
		want    []uint32
	}{
		{"firefox-159-windows", []uint32{3, 5, 7}},
		{"chrome-158-windows", []uint32{1, 3, 5}},
		{"okhttp-5.5-conscrypt", []uint32{3, 5, 7}},
		{"safari-26.0.1-macos", []uint32{1, 3, 5}},
	} {
		s := auditSessionProfile(t, tc.profile, Options{DefaultHeaders: true})
		n := stand.count()
		for range tc.want {
			if _, err := s.Do(&Request{Method: "GET", URL: stand.url("/")}); err != nil {
				t.Fatalf("%s: %v", tc.profile, err)
			}
		}
		if got := stand.conn(t, n).streams; !slices.Equal(got, tc.want) {
			t.Errorf("%s: requests went on streams %v, want %v", tc.profile, got, tc.want)
		}
		if stand.count() != n+1 {
			t.Errorf("%s: %d connections for three requests", tc.profile, stand.count()-n)
		}
	}
}

// openingRecord is a captured request with what hcapture records of its
// HTTP/2 connection since 2026-12-08.
type openingRecord struct {
	standRecord
	Conn      int       `json:"conn"`
	H2Stream  uint32    `json:"h2_stream"`
	H2Opening []H2Frame `json:"h2_opening"`
}

// Every connection Firefox 159.0.1, Firefox 161.0.1 and Chrome 158 opened on the
// hcapture -subres page (capture/h2open, 2026-12-08) is opened again by a
// session of the browser's profile, for the same kind of request, and the
// frames a stand receives are the browser's whole: SETTINGS, WINDOW_UPDATE,
// and the HEADERS frame on the browser's stream with its flags and its
// priority. Each browser's later requests on a connection took the streams
// that count up from its first — checked on the capture itself.
func TestTheConnectionOpensAsTheBrowsers(t *testing.T) {
	const index = "https://www.a.localhost:8443/sub/index.html"
	stand := startOpeningStand(t)
	for _, tc := range []struct {
		profile, capture string
		first            uint32
	}{
		{"firefox-159-windows", "firefox-159-h2.json", 3},
		{"firefox-161-windows", "firefox-161-h2.json", 3},
		{"chrome-158-windows", "chrome-158-h2.json", 1},
	} {
		t.Run(tc.capture, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "capture", "h2open", tc.capture))
			if err != nil {
				t.Fatal(err)
			}
			var recs []openingRecord
			if err := json.Unmarshal(raw, &recs); err != nil {
				t.Fatal(err)
			}
			// The browser's own count, off the capture: a connection's
			// streams are its first, then every second one, none skipped.
			streams := map[int][]uint32{}
			for _, rec := range recs {
				streams[rec.Conn] = append(streams[rec.Conn], rec.H2Stream)
			}
			for conn, ids := range streams {
				slices.Sort(ids)
				for i, id := range ids {
					if want := tc.first + 2*uint32(i); id != want {
						t.Fatalf("connection %d of the capture: streams %v, want them to count up from %d", conn, ids, tc.first)
					}
				}
			}

			sort.SliceStable(recs, func(i, j int) bool { return recs[i].At < recs[j].At })
			s := auditSessionProfile(t, tc.profile, Options{DefaultHeaders: true})
			opened := 0
			for _, rec := range recs {
				if len(rec.H2Opening) == 0 || rec.Method != "GET" {
					continue
				}
				path := rec.Path
				if i := strings.IndexByte(path, '?'); i >= 0 {
					path = path[:i]
				}
				r := &Request{Method: "GET", URL: stand.url(rec.Path), NewConnection: true}
				if k, ok := standKinds[path]; ok {
					r.Resource, r.CrossOrigin = k[0], k[1]
					r.Page = strPtr(index)
				} else if creds, ok := standFetch(path); ok {
					r.Mode, r.Credentials = ModeFetch, creds
					r.Page = strPtr(index)
				} else if path == "/sub/index.html" {
					r.Mode = ModeNavigate
				} else {
					continue
				}
				n := stand.count()
				if _, err := s.Do(r); err != nil {
					t.Fatalf("%s: %v", rec.Path, err)
				}
				got, want := withoutAcks(stand.conn(t, n).frames), withoutAcks(rec.H2Opening)
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%s (%s%s): the connection opened with\n  %s\nthe browser's with\n  %s", rec.Path, r.Resource,
						r.Mode, framesText(got), framesText(want))
				}
				opened++
			}
			if opened < 6 {
				t.Fatalf("only %d connections were opened again", opened)
			}
		})
	}
}

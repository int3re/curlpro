package client

import (
	"os"
	"slices"
	"testing"
	"time"

	"github.com/curlpro/curlpro/internal/profile"
)

// TestEveryHTTP3ProfileCompletesARequest: each profile with an http3 section
// makes a request over QUIC to the stand, gets its answer, and its SETTINGS
// frame carries the settings the profile lists, in its order, and nothing else
// but the GREASE setting when the profile sends GREASE.
//
// The stand is uquic's own server, which issues the client as many
// connection IDs as the client's active_connection_id_limit allows, up to
// six. Safari advertises 64 (curl-impersonate's safari270 signature); uquic,
// since its move to quic-go 0.59.1, held four whatever was advertised and
// closed the connection with CONNECTION_ID_LIMIT_ERROR on the fifth — every
// Safari HTTP/3 request against a server that honours the limit failed. The
// vendored conn_id_manager.go holds what was advertised again ([CURLPRO]);
// this test fails if a re-vendoring drops that. The SETTINGS check caught a
// 6:10485760 the transport added behind Safari's 1:16383 and 7:100.
func TestEveryHTTP3ProfileCompletesARequest(t *testing.T) {
	reg := profile.NewRegistry()
	if err := reg.LoadFS(os.DirFS("../../profiles"), "."); err != nil {
		t.Fatal(err)
	}
	stand := startH3Stand(t)
	n := 0
	for _, name := range reg.Names() {
		p, err := reg.Resolve(name)
		if err != nil {
			t.Fatal(err)
		}
		if !p.HTTP3.Enabled() {
			continue
		}
		n++
		t.Run(name, func(t *testing.T) {
			s, err := New(p, Options{InsecureSkipVerify: true, HTTP3: true, DefaultHeaders: true,
				Timeout: 20 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			before := stand.settingsCount()
			h3Get(t, s, stand, &Request{Method: "GET", URL: stand.url("/" + name)})

			got := stand.settingsSince(t, before)
			want := slices.Clone(p.HTTP3.SettingsOrder)
			if p.HTTP3.SendsGreaseFrame() {
				if len(got) == 0 || got[len(got)-1]%0x1f != 0x21%0x1f || got[len(got)-1] < 0x21 {
					t.Fatalf("SETTINGS %v: the last is not a GREASE identifier", got)
				}
				got = got[:len(got)-1]
			}
			if !slices.Equal(got, want) {
				t.Fatalf("SETTINGS sent %v, the profile lists %v", got, want)
			}
		})
	}
	if n == 0 {
		t.Fatal("no profile has an http3 section")
	}
}

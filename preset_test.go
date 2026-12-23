package curlpro_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	cp "github.com/curlpro/curlpro"
)

func TestImportPresetCatalog(t *testing.T) {
	loaded(t)
	before := cp.Profiles()
	for _, name := range before {
		data, err := os.ReadFile(filepath.Join("profiles", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		p, err := cp.ImportPreset(data)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if p.Name() != name {
			t.Errorf("%s resolved as %q", name, p.Name())
		}
	}
	if !slices.Equal(before, cp.Profiles()) {
		t.Fatal("registry changed")
	}
}

func TestImportPresetIndependent(t *testing.T) {
	loaded(t)
	before := cp.Profiles()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.UserAgent()) }))
	t.Cleanup(server.Close)
	opts := cp.DefaultOptions()
	opts.TrustEnv = false
	const parent = "chrome-158-windows"
	const sameName = "firefox-133-windows"
	for i := range 2 {
		ua := fmt.Sprintf("Local-Test/%d", i)
		data := fmt.Sprintf("{\"name\":%q,\"based_on\":%q,\"headers\":{\"user_agent\":%q}}", sameName, parent, ua)
		if i == 1 {
			data = "\ufeff{\"profile\":" + data + ",\"notes\":[\"test\"]}"
		}
		raw := []byte(data)
		p, err := cp.ImportPreset(raw)
		if err != nil {
			t.Fatal(err)
		}
		clear(raw)
		if p.Name() != sameName {
			t.Fatal("wrong name")
		}
		if names := p.DeviceNames(); len(names) > 0 {
			names[0] = "changed"
			if p.DeviceNames()[0] == "changed" {
				t.Fatal("devices are not isolated")
			}
		}
		for j := range 2 {
			t.Run(fmt.Sprintf("%d-%d", i, j), func(t *testing.T) {
				t.Parallel()
				s, err := p.NewSession(opts)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				response, err := s.Do(&cp.Request{Method: "GET", URL: server.URL})
				if err != nil {
					t.Fatal(err)
				}
				if string(response.Body) != ua {
					t.Fatalf("got %q, want %q", response.Body, ua)
				}
			})
		}
	}
	if !slices.Equal(before, cp.Profiles()) {
		t.Fatal("registry changed")
	}
	original, err := cp.GetProfile(sameName)
	if err != nil || strings.HasPrefix(original.Headers.UserAgent, "Local-Test/") {
		t.Fatal("overwrote built-in profile")
	}
}

func TestImportPresetValidation(t *testing.T) {
	loaded(t)
	base := "{\"based_on\":\"chrome-158-windows\""
	for _, input := range []string{"", "null", "[]", "{}", base + ",\"name\":\"chrome-157-windows\"}", base + "}{}", "{\"based_on\":\"absent\"}", base + ",\"Name\":\"a\",\"name\":\"b\"}", base + ",\"unknown\":\"private-text\"}",
		"{\"profile\":" + base + "},\"notes\":3}", "{\"profile\":" + base + "},\"extra\":true}",
		base + ",\"headers\":{\"order\":[{\"key\":\"Cookie\",\"value\":\"private-text\"}]}}",
		base + ",\"fetch\":{\"order\":[{\"key\":\"Authorization\",\"value_by_method\":{\"GET\":\"private-text\"}}]}}",
		base + ",\"headers\":{\"user_agent\":\"a\\r\\nprivate-text\"}}", base + ",\"name\":\"\\u0000\"}",
		base + ",\"tls\":{\"raw_client_hello\":\"private-text\"}}", base + ",\"name\":\"\xff\"}", base + "}" + strings.Repeat(" ", cp.MaxPresetBytes)} {
		if p, err := cp.ImportPreset([]byte(input)); p != nil || err == nil || cp.Code(err) != cp.CodeConfiguration || strings.Contains(err.Error(), "private-text") {
			t.Errorf("unexpected result, length %d, %v", len(input), err)
		}
	}
	data := []byte(base + ",\"headers\":{\"order\":[{\"key\":\"Cookie\",\"value\":\"\"}]}}")
	if p, err := cp.ImportPreset(bytes.Clone(data)); err != nil || p.Name() != "inline" {
		t.Fatal(err)
	}
	var p cp.Preset
	if _, err := p.NewSession(cp.DefaultOptions()); cp.Code(err) != cp.CodeConfiguration {
		t.Fatal(err)
	}
}

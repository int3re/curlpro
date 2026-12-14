package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestListRejectsUnresolvedOrUnbuildableProfiles(t *testing.T) {
	dir := t.TempDir()
	for _, data := range []string{
		`{"name":"broken","based_on":"missing"}`,
		`{"name":"broken","tls":{"raw_client_hello":"!","permute_extensions":false}}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := runList([]string{"-profiles", dir}); err == nil {
			t.Fatal("list accepted", data)
		}
	}
}

func TestValidateOnlyWritesOnUpdate(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, `{"ja4":"fixture"}`)
	}))
	defer srv.Close()
	dir := t.TempDir()
	args := []string{"-profiles", "../../profiles", "-only", "chrome-151-windows",
		"-baselines", dir, "-oracle", srv.URL, "-pause", "0s"}
	if err := runValidate(args); err == nil || !strings.Contains(err.Error(), "coverage") {
		t.Fatalf("missing reference: %v", err)
	}
	path := filepath.Join(dir, "chrome-151-windows.json")
	if _, err := os.Stat(path); !os.IsNotExist(err) || calls.Load() != 0 {
		t.Fatal("validation wrote a file or queried the server without a reference")
	}
	if err := runValidate(append(args, "-update")); err != nil {
		t.Fatal(err)
	}
	if err := runValidate(args); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("want two requests, got %d", calls.Load())
	}
}

func TestBaselineCoverage(t *testing.T) {
	dir := t.TempDir()
	const name = "chrome-151-windows"
	if err := writeBaseline(filepath.Join(dir, name+".json"), baseline{Profile: name, JA4: []string{"fixture"}}); err != nil {
		t.Fatal(err)
	}
	args := []string{"-profiles", "../../profiles", "-baselines", dir, "-coverage-only"}
	if err := runValidate(append(args, "-min-coverage", "0.1")); err != nil {
		t.Fatal(err)
	}
	for _, pct := range []string{"100", "NaN", "-1", "101"} {
		if err := runValidate(append(args, "-min-coverage", pct)); err == nil {
			t.Errorf("accepted coverage threshold %q", pct)
		}
	}
}

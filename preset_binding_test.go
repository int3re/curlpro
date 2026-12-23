package curlpro

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestPresetForClient(t *testing.T) {
	raw, err := os.ReadFile("internal/profile/testdata/fundata.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := ImportPreset(raw)
	if err != nil {
		t.Fatal(err)
	}
	bound := p.ForClient()
	if bound == p || bound.spec == p.spec || p.spec.ClientHints.Values["dpr"] != "#random-dpr#" {
		t.Fatal("binding mutated the template")
	}
	if got := bound.spec.ClientHints.Values["dpr"]; got == "" || strings.Contains(got, "#") {
		t.Fatal("unresolved hint", got)
	}
	for range 10 {
		if !reflect.DeepEqual(bound.ForClient().spec.ClientHints.Values, bound.spec.ClientHints.Values) {
			t.Fatal("binding changed on reuse")
		}
	}
	var empty *Preset
	if empty.ForClient() != nil || (&Preset{}).ForClient().Name() != "" {
		t.Fatal("empty binding")
	}
}

package profile

import (
	"maps"
	"math/rand/v2"
	"strconv"
	"strings"
)

var hintTokens = map[string][]string{
	"#random-memory#":          {"device-memory", "sec-ch-device-memory"},
	"#random-dpr#":             {"dpr", "sec-ch-dpr"},
	"#random-viewport-width#":  {"viewport-width", "sec-ch-viewport-width"},
	"#random-viewport-height#": {"viewport-height", "sec-ch-viewport-height"},
	"#random-downlink#":        {"downlink"},
	"#random-rtt#":             {"rtt"},
	"#random-ect#":             {"ect"},
}

func hintTokenOK(key, token string) bool {
	for _, name := range hintTokens[token] {
		if name == key {
			return true
		}
	}
	return false
}

func validateHintTokens(p *Profile) error {
	for key, value := range p.ClientHints.Values {
		if strings.Contains(value, "#random-") && !hintTokenOK(key, value) {
			return fundataError("client_hints random token")
		}
	}
	for _, list := range [][]HeaderPair{p.Headers.Order, p.Fetch.Order, p.ClientHints.Order, p.ClientHints.FetchOrder, p.WebSocket.Order} {
		for _, h := range list {
			if strings.Contains(h.Value, "#random-") {
				return fundataError("random tokens belong in client_hints values")
			}
		}
	}
	return nil
}

// Dynamic values are sampled once per HTTP client. Paired hints share the
// same value, and reconnecting a session keeps its selected values.
func (p *Profile) withDynamicHints() *Profile {
	has := false
	for _, v := range p.ClientHints.Values {
		if _, ok := hintTokens[v]; ok {
			has = true
		}
	}
	if !has {
		return p
	}
	memory := []string{"2", "4", "8"}[rand.IntN(3)]
	dpr := []string{"1", "1.25", "1.5", "2"}[rand.IntN(4)]
	sizes := [][2]int{{1280, 720}, {1366, 768}, {1440, 900}, {1536, 864}, {1920, 1080}}
	size := sizes[rand.IntN(len(sizes))]
	networks := [][3]string{{"4g", "10", "50"}, {"4g", "5", "75"}, {"4g", "2", "100"}, {"3g", "0.75", "300"}}
	net := networks[rand.IntN(len(networks))]
	values := map[string]string{
		"#random-memory#": memory, "#random-dpr#": dpr,
		"#random-viewport-width#": strconv.Itoa(size[0]), "#random-viewport-height#": strconv.Itoa(size[1]),
		"#random-ect#": net[0], "#random-downlink#": net[1], "#random-rtt#": net[2],
	}
	c := *p
	c.ClientHints.Values = maps.Clone(p.ClientHints.Values)
	for k, v := range c.ClientHints.Values {
		if drawn, ok := values[v]; ok {
			c.ClientHints.Values[k] = drawn
		}
	}
	return &c
}

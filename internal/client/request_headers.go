package client

import (
	"context"
	"net/http/httptrace"
	"sync"

	fhttptrace "github.com/curlpro/curlpro/third_party/fhttp/httptrace"
)

// Copies made for cache revalidation share this record. Each transport send
// has its own pending block, so a resend replaces it instead of appending.
type requestHeaderLog struct {
	mu   sync.Mutex
	list [][2]string
}

func (l *requestHeaderLog) fields() [][2]string {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([][2]string(nil), l.list...)
}

func withRequestHeaders(ctx context.Context, l *requestHeaderLog) context.Context {
	if l == nil {
		return ctx
	}
	// Both transports use the existing trace hooks at the header encoder.
	// Nothing is inferred from the cookie jar or the caller's header map.
	callbacks := func() (func(string, []string), func()) {
		var mu sync.Mutex
		var pending [][2]string
		field := func(name string, values []string) {
			mu.Lock()
			defer mu.Unlock()
			for _, value := range values {
				pending = append(pending, [2]string{name, value})
			}
		}
		done := func() {
			mu.Lock()
			defer mu.Unlock()
			l.mu.Lock()
			l.list = pending
			l.mu.Unlock()
			pending = nil
		}
		return field, done
	}
	field, done := callbacks()
	ctx = fhttptrace.WithClientTrace(ctx, &fhttptrace.ClientTrace{WroteHeaderField: field, WroteHeaders: done})
	field, done = callbacks()
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteHeaderField: field, WroteHeaders: done})
}

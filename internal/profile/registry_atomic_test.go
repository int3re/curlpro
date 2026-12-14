package profile

import (
	"fmt"
	"sync"
	"testing"
)

func TestRejectedBatchIsNeverVisible(t *testing.T) {
	r := NewRegistry()
	mustRegister(t, r, `{"name":"base","tls":{"raw_client_hello":"AAAA","permute_extensions":false}}`)
	batch := make([]*Profile, 512)
	for i := range batch {
		batch[i] = &Profile{Name: fmt.Sprintf("child-%d", i), BasedOn: "base"}
	}
	batch = append(batch, &Profile{Name: "invalid"})
	started, stop, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		close(started)
		for {
			select {
			case <-stop:
				return
			default:
				if names := r.Names(); len(names) != 1 || names[0] != "base" {
					t.Errorf("reader saw %d profiles during a rejected load", len(names))
					return
				}
			}
		}
	}()
	<-started
	err := r.registerChecked(batch)
	close(stop)
	<-done
	if err == nil || len(r.Names()) != 1 {
		t.Fatal("invalid batch was committed")
	}
}

func TestConcurrentRegistrationsPreserveEachOther(t *testing.T) {
	r := NewRegistry()
	mustRegister(t, r, `{"name":"base","tls":{"raw_client_hello":"AAAA","permute_extensions":false}}`)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			if err := r.Register([]byte(fmt.Sprintf(`{"name":"child-%d","based_on":"base"}`, i))); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := len(r.Names()); got != 33 {
		t.Fatalf("got %d profiles, want 33", got)
	}
}

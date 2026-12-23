package events

import (
	"path/filepath"
	"sync"
	"testing"
)

// A listener on a nearly empty log, and one that leaves while others write.
func TestSubscribeShortLogAndLeave(t *testing.T) {
	l := Open(filepath.Join(t.TempDir(), "e.jsonl"))
	l.Record(Event{Summary: "eins"})
	ch, cancel := l.Subscribe(32)
	if e := <-ch; e.Summary != "eins" {
		t.Error(e)
	}
	cancel()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 50 {
				l.Record(Event{})
			}
		})
		wg.Go(func() {
			for range 50 {
				_, cancel := l.Subscribe(1)
				cancel()
			}
		})
	}
	wg.Wait()
}

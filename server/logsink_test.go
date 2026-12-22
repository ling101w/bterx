package server

import (
	"fmt"
	"io"
	"sync"
	"testing"
)

func TestLogSinkConcurrentAddAndUnsubscribe(t *testing.T) {
	sink := &logSinkT{
		cap:  256,
		subs: map[chan LogLine]struct{}{},
		out:  io.Discard,
	}

	const (
		writers     = 6
		subscribers = 8
		iterations  = 400
	)
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				_, _ = sink.Write([]byte(fmt.Sprintf("2026/12/18 17:00:00 [test] writer=%d line=%d\n", w, i)))
			}
		}()
	}
	for s := 0; s < subscribers; s++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				ch, unsub := sink.subscribe()
				select {
				case <-ch:
				default:
				}
				unsub()
				unsub() // idempotent
			}
		}()
	}
	wg.Wait()

	sink.mu.Lock()
	remaining := len(sink.subs)
	sink.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 remaining subscribers, got %d", remaining)
	}
}

func TestLogSinkDeliveryAndRecent(t *testing.T) {
	sink := &logSinkT{
		cap:  4,
		subs: map[chan LogLine]struct{}{},
		out:  io.Discard,
	}
	ch, unsub := sink.subscribe()

	for i := 1; i <= 6; i++ {
		_, _ = sink.Write([]byte(fmt.Sprintf("2026/12/18 17:00:00 [tag] msg-%d\n", i)))
	}

	lines, cursor := sink.recent(0, 10)
	if cursor != 6 {
		t.Fatalf("cursor = %d, want 6", cursor)
	}
	if len(lines) != 4 || lines[0].Seq != 3 || lines[3].Seq != 6 {
		t.Fatalf("unexpected ring window: %+v", lines)
	}

	for i := 1; i <= 6; i++ {
		got, ok := <-ch
		if !ok {
			t.Fatalf("channel closed prematurely at %d", i)
		}
		if got.Seq != int64(i) || got.Tag != "tag" {
			t.Fatalf("line %d = %+v, want seq=%d tag=tag", i, got, i)
		}
	}

	unsub()
	if _, ok := <-ch; ok {
		t.Fatal("expected channel to be closed after unsubscribe")
	}
}

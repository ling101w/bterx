package server

import (
	"context"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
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

type mockLogDB struct {
	mu       sync.Mutex
	inserted []string
	delay    time.Duration
}

func (m *mockLogDB) RecentLogs(limit int) ([]*db.DBLog, error) { return nil, nil }

func (m *mockLogDB) InsertLog(level, tag, text string) (int64, error) {
	if m.delay > 0 {
		time.Sleep(m.delay)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.inserted = append(m.inserted, text)
	return int64(len(m.inserted)), nil
}

func TestLogSinkGracefulDrainAndRebind(t *testing.T) {
	sink := &logSinkT{
		cap:  64,
		subs: map[chan LogLine]struct{}{},
		out:  io.Discard,
	}

	db1 := &mockLogDB{delay: 2 * time.Millisecond}
	sink.setDBSink(context.Background(), db1)
	for i := 1; i <= 15; i++ {
		_, _ = sink.Write([]byte(fmt.Sprintf("2026/12/22 12:00:00 [shutdown] line-%d\n", i)))
	}
	// StopDB must drain all 15 buffered entries before returning.
	sink.stopDBSink(db1)

	db1.mu.Lock()
	got1 := len(db1.inserted)
	db1.mu.Unlock()
	if got1 != 15 {
		t.Fatalf("db1 persisted %d lines on graceful drain, want 15", got1)
	}

	// Re-binding to a second DB sink must succeed cleanly and drain again.
	db2 := &mockLogDB{}
	sink.setDBSink(context.Background(), db2)
	for i := 1; i <= 5; i++ {
		_, _ = sink.Write([]byte(fmt.Sprintf("2026/12/22 12:01:00 [rebind] line-%d\n", i)))
	}
	// Stopping with an unrelated target must be a no-op.
	sink.stopDBSink(db1)
	sink.stopDBSink(db2)

	db2.mu.Lock()
	got2 := len(db2.inserted)
	db2.mu.Unlock()
	if got2 != 5 {
		t.Fatalf("db2 persisted %d lines after rebind, want 5", got2)
	}
}

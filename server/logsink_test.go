package server

import (
	"context"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"zhixu/db"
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

func TestParseLogLevelClassification(t *testing.T) {
	cases := []struct {
		name string
		line string
		want string
	}{
		{
			name: "task creation with dontpanic URL in guillemets stays info",
			line: "2026/12/25 20:21:28 [task] 新建任务 #169 «挖掘：\nhttps://dontpanic.api.openai.com\nhttps://example.com/login-error»",
			want: "info",
		},
		{
			name: "planner decision prose mentioning 不可达 stays info",
			line: "2026/12/25 17:07:30 [planner-decision] await_running: #21059 已收口：customer_status_page_content_auth 不可达，无新严重漏洞",
			want: "info",
		},
		{
			name: "healthy quiet gate skipping round stays info",
			line: "2026/12/26 01:00:00 [planner] task 169 quiet gate: active work healthy, skipping edge round",
			want: "info",
		},
		{
			name: "vault SQLSTATE error stays error",
			line: `2026/12/26 09:33:44 [vault] auto-bridge material#330 upsert failed: ERROR: invalid byte sequence for encoding "UTF8": 0xef (SQLSTATE 22021)`,
			want: "error",
		},
		{
			name: "proxy reconnect failure stays error",
			line: "2026/12/25 15:13:13 [proxy] reconnect attempt 1/5 failed: 全部探测地址均失败",
			want: "error",
		},
		{
			name: "worker stopped stays warn",
			line: "2026/12/25 18:34:00 [worker work#4] task 169 意图 #21219 被终止(stopped)",
			want: "warn",
		},
		{
			name: "429 retry stays warn",
			line: "2026/12/25 19:00:00 [pi-llm-proxy] task=167 收到 429，1.8s 后透明重试 (1/4)",
			want: "warn",
		},
		{
			name: "dreamer skipped/error stays error",
			line: "2026/12/25 19:01:00 [dreamer] task 167 background reflection skipped/error: invalid JSON",
			want: "error",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseLog(tc.line)
			if got.Level != tc.want {
				t.Fatalf("parseLog(%q).Level = %q, want %q (tag=%q)", tc.line, got.Level, tc.want, got.Tag)
			}
		})
	}
}

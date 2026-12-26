package server

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"zhixu/db"
)

// LogLine is one captured backend log entry exposed by the /api/logs endpoints.
type LogLine struct {
	Seq   int64  `json:"seq"`
	DBID  int64  `json:"db_id,omitempty"` // server_logs.id; 0 for pre-persistence entries
	TS    string `json:"ts"`
	Level string `json:"level"` // info | warn | error
	Tag   string `json:"tag"`   // the leading [tag] (pg / planner / activity / …), if any
	Text  string `json:"text"`
}

// dbWriteReq carries a log line to the async DB writer.
type dbWriteReq struct {
	seq int64
	ll  LogLine
}

// logDBSink captures the DB methods used by logSinkT so unit tests can verify
// async persistence, bounded shutdown draining, and re-binding cleanly.
type logDBSink interface {
	RecentLogs(limit int) ([]*db.DBLog, error)
	InsertLog(level, tag, text string) (int64, error)
}

const logSinkDrainTimeout = 2 * time.Second

// logSinkT tees the standard logger into an in-memory ring buffer and fans new
// lines out to SSE subscribers, so the UI can show a live backend log stream.
// It still passes everything through to stderr (the terminal keeps working).
type logSinkT struct {
	mu   sync.Mutex
	ring []LogLine
	cap  int
	seq  int64
	subs map[chan LogLine]struct{}
	out  io.Writer // passthrough (stderr)

	// dbLifecycleMu serializes SetDB/StopDB transitions outside mu so logging
	// (Write/add) never blocks on DB history reads or shutdown drains.
	dbLifecycleMu sync.Mutex
	dbTarget      logDBSink
	dbCh          chan dbWriteReq // buffered async channel; nil until SetDB is called
	dbCancel      context.CancelFunc
	dbDone        chan struct{}
}

var logSink = &logSinkT{cap: 3000, subs: map[chan LogLine]struct{}{}, out: os.Stderr}

// StartLogCapture redirects the standard log package through the in-memory sink
// (still writing to stderr). Call once at startup, as early as possible.
func StartLogCapture() { log.SetOutput(logSink) }

// SetDB wires a postgres DB into the sink (idempotent for the same DB instance;
// supports clean re-binding after StopDB). It:
//  1. Restores the last 100 log rows from DB into the ring so the /logs page
//     shows history immediately after restart.
//  2. Starts an async goroutine that persists every subsequent log line to DB
//     and drains queued lines within a bounded timeout on shutdown.
func (s *logSinkT) SetDB(ctx context.Context, pg *db.DB) {
	if pg == nil {
		return
	}
	s.setDBSink(ctx, pg)
}

// StopDB detaches and gracefully drains the async DB writer if it is currently
// bound to pg. Safe to call multiple times or when unbound.
func (s *logSinkT) StopDB(pg *db.DB) {
	if pg == nil {
		return
	}
	s.stopDBSink(pg)
}

func (s *logSinkT) setDBSink(ctx context.Context, target logDBSink) {
	if target == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	s.dbLifecycleMu.Lock()
	defer s.dbLifecycleMu.Unlock()

	s.mu.Lock()
	if s.dbTarget == target && s.dbDone != nil {
		select {
		case <-s.dbDone:
			// Previous writer exited (e.g. parent context cancelled); allow re-binding.
		default:
			s.mu.Unlock()
			return
		}
	}
	prevCancel := s.dbCancel
	prevDone := s.dbDone
	s.dbCh = nil
	s.dbCancel = nil
	s.dbDone = nil
	s.dbTarget = nil
	s.mu.Unlock()

	if prevCancel != nil {
		prevCancel()
	}
	if prevDone != nil {
		<-prevDone
	}

	// Restore last 100 rows from DB → prepend to ring as history context.
	if logs, err := target.RecentLogs(100); err == nil && len(logs) > 0 {
		s.mu.Lock()
		restored := make([]LogLine, 0, len(logs))
		for _, l := range logs {
			s.seq++
			restored = append(restored, LogLine{
				Seq:   s.seq,
				DBID:  l.ID,
				TS:    l.CreatedAt.Format(time.RFC3339),
				Level: l.Level,
				Tag:   l.Tag,
				Text:  l.Text,
			})
		}
		// Prepend history before any in-memory startup logs already in ring.
		s.ring = append(restored, s.ring...)
		if len(s.ring) > s.cap {
			s.ring = s.ring[len(s.ring)-s.cap:]
		}
		s.mu.Unlock()
	}

	childCtx, cancel := context.WithCancel(ctx)
	ch := make(chan dbWriteReq, 2000)
	done := make(chan struct{})

	s.mu.Lock()
	s.dbTarget = target
	s.dbCh = ch
	s.dbCancel = cancel
	s.dbDone = done
	s.mu.Unlock()

	persist := func(req dbWriteReq) {
		id, err := target.InsertLog(req.ll.Level, req.ll.Tag, req.ll.Text)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[logsink] db write: %v\n", err)
			return
		}
		// Stamp DBID back into the ring entry so history pagination works.
		s.mu.Lock()
		for i := range s.ring {
			if s.ring[i].Seq == req.seq {
				s.ring[i].DBID = id
				break
			}
		}
		s.mu.Unlock()
	}

	// Async writer: picks from channel and inserts into server_logs.
	// On context cancellation, drains already-buffered entries within
	// logSinkDrainTimeout so final shutdown logs are not silently dropped.
	go func() {
		defer close(done)
		defer cancel()
		for {
			select {
			case req := <-ch:
				persist(req)
			case <-childCtx.Done():
				deadline := time.Now().Add(logSinkDrainTimeout)
				for time.Now().Before(deadline) {
					select {
					case req := <-ch:
						persist(req)
					default:
						return
					}
				}
				return
			}
		}
	}()
}

func (s *logSinkT) stopDBSink(target logDBSink) {
	s.dbLifecycleMu.Lock()
	defer s.dbLifecycleMu.Unlock()

	s.mu.Lock()
	if target != nil && s.dbTarget != target {
		s.mu.Unlock()
		return
	}
	cancel := s.dbCancel
	done := s.dbDone
	s.dbCh = nil
	s.dbCancel = nil
	s.dbDone = nil
	s.dbTarget = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// Write implements io.Writer for the log package: one call per log.Printf line.
func (s *logSinkT) Write(p []byte) (int, error) {
	_, _ = s.out.Write(p) // keep the terminal output
	line := strings.TrimRight(string(p), "\n")
	if strings.TrimSpace(line) != "" {
		s.add(parseLog(line))
	}
	return len(p), nil
}

func (s *logSinkT) add(l LogLine) {
	s.mu.Lock()
	s.seq++
	l.Seq = s.seq
	s.ring = append(s.ring, l)
	if len(s.ring) > s.cap {
		s.ring = s.ring[len(s.ring)-s.cap:]
	}
	ch := s.dbCh
	for sub := range s.subs {
		select {
		case sub <- l:
		default:
		}
	}
	s.mu.Unlock()

	// Async DB write (non-blocking; drops if channel is full under extreme load).
	// s.dbCh is never closed (the writer exits via ctx.Done), so sending outside
	// s.mu cannot race with close.
	if ch != nil {
		select {
		case ch <- dbWriteReq{seq: l.Seq, ll: l}:
		default:
		}
	}
}

// recent returns ring lines with Seq > since (capped to limit), and the latest seq.
func (s *logSinkT) recent(since int64, limit int) (lines []LogLine, cursor int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cursor = s.seq
	if limit <= 0 || limit > s.cap {
		limit = s.cap
	}
	for _, l := range s.ring {
		if l.Seq > since {
			lines = append(lines, l)
		}
	}
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	return lines, cursor
}

func (s *logSinkT) subscribe() (<-chan LogLine, func()) {
	ch := make(chan LogLine, 256)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.subs, ch)
			close(ch)
			s.mu.Unlock()
		})
	}
}

// parseLog pulls a level + [tag] out of a standard-logger line; the timestamp is
// the capture time (RFC3339).
func parseLog(line string) LogLine {
	msg := line
	// strip the "2006/01/02 15:04:05" LstdFlags prefix if present
	if len(msg) >= 20 && msg[4] == '/' && msg[7] == '/' && msg[10] == ' ' {
		msg = strings.TrimSpace(msg[19:])
	}
	tag := ""
	if strings.HasPrefix(msg, "[") {
		if i := strings.IndexByte(msg, ']'); i > 1 {
			tag = msg[1:i]
		}
	}
	return LogLine{TS: time.Now().Format(time.RFC3339), Level: levelOf(tag, msg), Tag: tag, Text: msg}
}

func levelOf(tag, msg string) string {
	// Strategic planner decision memos and healthy quiet-gate throttle notices
	// embed target-domain prose (e.g. "不可达", "error", "skipping") that does
	// not represent a backend server error or warning.
	if strings.EqualFold(tag, "planner-decision") {
		return "info"
	}
	cleaned := stripLogUserContent(msg)
	low := strings.ToLower(cleaned)
	if strings.Contains(low, "quiet gate:") && strings.Contains(low, "active work healthy") {
		return "info"
	}
	for _, k := range []string{"err:", "err=", "失败", "丢弃", "拒绝", "✕", "不可达"} {
		if strings.Contains(low, k) {
			return "error"
		}
	}
	for _, w := range []string{"fatal", "panic", "error", "failed"} {
		if containsASCIIWord(low, w) {
			return "error"
		}
	}
	for _, k := range []string{"禁用", "⚠", "重试"} {
		if strings.Contains(low, k) {
			return "warn"
		}
	}
	for _, w := range []string{"warn", "warning", "disabled", "skip", "skipped", "stopped"} {
		if containsASCIIWord(low, w) {
			return "warn"
		}
	}
	return "info"
}

// stripLogUserContent removes guillemet-quoted user task text («...») and raw
// URLs before keyword classification so target hostnames like
// "dontpanic.api.example" or "/login-error" never hijack the backend log level.
func stripLogUserContent(msg string) string {
	s := msg
	if start := strings.Index(s, "«"); start >= 0 {
		if end := strings.LastIndex(s, "»"); end > start {
			s = s[:start] + " " + s[end+len("»"):]
		} else {
			s = s[:start]
		}
	}
	if !strings.Contains(s, "http://") && !strings.Contains(s, "https://") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if strings.HasPrefix(s[i:], "http://") || strings.HasPrefix(s[i:], "https://") {
			j := i
			for j < len(s) && s[j] != ' ' && s[j] != '\t' && s[j] != '\n' && s[j] != '\r' && s[j] != '"' && s[j] != '\'' && s[j] != ')' && s[j] != ']' {
				j++
			}
			b.WriteByte(' ')
			i = j
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func containsASCIIWord(s, word string) bool {
	isWordByte := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
	}
	offset := 0
	for {
		idx := strings.Index(s[offset:], word)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(word)
		leftOK := start == 0 || !isWordByte(s[start-1])
		rightOK := end == len(s) || !isWordByte(s[end])
		if leftOK && rightOK {
			return true
		}
		offset = start + 1
	}
}

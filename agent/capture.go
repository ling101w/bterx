package agent

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"zhixu/db"
	"zhixu/intercept"
	"zhixu/sidequestion"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// captureRun drives one agent turn-to-completion over Session.Prompt and emits a
// coalesced ActivityRecord per execution step (tool_use / tool_result / text /
// thinking / result). It is shared by every LLM agent in the system (worker,
// planner, …) so their execution is visible instead of a black box — the old
// agentcore.Run discarded every event. The emitted records carry only
// Kind/Tool/ToolUseID/IsError/Summary/Detail; the caller's emit fills in
// IntentID/Worker. Returns the final assistant text + terminal error.
//
// KindText/KindThinking arrive as streaming deltas (one event per fragment); a
// contiguous run is coalesced into a single record so the trace shows whole
// messages, not dozens of fragments.
func captureRun(ctx context.Context, opts agentcore.Options, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)
	return captureRunSession(ctx, s, input, emit)
}

// captureRunSession is captureRun over an existing session, so a caller can run
// multiple prompts on the SAME conversation (e.g. a settlement round that reuses
// the worker's accumulated context after the main run hit max_turns).
func captureRunSession(ctx context.Context, s *agentcore.Session, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	ctx, auditTrace := intercept.WithTrace(ctx, input, approvalHistory(s.Messages()))
	defer auditTrace.Finish()
	var reason harness.TerminalReason
	rec := func(r db.Activity) {
		if r.Kind == "text" || r.Kind == "tool_result" {
			auditTrace.Append(db.InterceptContextEntry{Kind: r.Kind, Tool: r.Tool, ToolUseID: r.ToolUseID, Text: r.Detail, IsError: r.IsError})
		}
		if emit != nil {
			emit(r)
		}
	}
	toolNames := map[string]string{} // tool_use id -> name, to label results

	var tbuf strings.Builder
	var tkind string
	flush := func() {
		if tbuf.Len() == 0 {
			return
		}
		s := strings.TrimSpace(tbuf.String())
		k := tkind
		tbuf.Reset()
		tkind = ""
		if s != "" {
			rec(db.Activity{Kind: k, Summary: firstLine(s, 200), Detail: s})
		}
	}
	addDelta := func(kind, text string) {
		if text == "" {
			return
		}
		if tkind != "" && tkind != kind {
			flush()
		}
		tkind = kind
		tbuf.WriteString(text)
	}
	lastTool := &runTrace{startedAt: time.Now()}
	var lastUsage *llm.Usage

	var finalText string
	var rerr error
	for ev, err := range s.Prompt(ctx, input) {
		if err != nil {
			flush()
			if ctx.Err() != nil { // engine/user cancellation, not a provider failure
				sum, detail := terminalText(ctx, &harness.Terminal{Reason: reason, Err: ctx.Err()}, lastTool)
				rec(activityWithUsage(db.Activity{Kind: "result", Summary: firstLine(sum, 400), Detail: detail}, lastUsage))
				return finalText, reason, ctx.Err()
			}
			rec(activityWithUsage(db.Activity{Kind: "result", IsError: true, Summary: "执行出错: " + err.Error(), Detail: err.Error()}, lastUsage))
			return finalText, reason, err
		}
		switch ev.Kind {
		case harness.KindToolUse:
			if ev.ToolUse == nil {
				continue
			}
			flush()
			toolNames[ev.ToolUse.ID] = ev.ToolUse.Name
			in := string(ev.ToolUse.Input)
			lastTool.start(ev.ToolUse.ID, ev.ToolUse.Name, in)
			auditTrace.Start(ev.ToolUse.ID, ev.ToolUse.Name, ev.ToolUse.Input)
			rec(db.Activity{Kind: "tool_use", Tool: ev.ToolUse.Name, ToolUseID: ev.ToolUse.ID,
				Summary: ev.ToolUse.Name + " " + firstLine(in, 200), Detail: in})
		case harness.KindToolResult:
			if ev.ToolResult == nil {
				continue
			}
			flush()
			out := blocksText(ev.ToolResult.Content)
			lastTool.done(ev.ToolResult.ToolUseID)
			auditTrace.Complete(ev.ToolResult.ToolUseID, out, ev.ToolResult.IsError)
			rec(db.Activity{Kind: "tool_result", Tool: toolNames[ev.ToolResult.ToolUseID], ToolUseID: ev.ToolResult.ToolUseID,
				IsError: ev.ToolResult.IsError, Summary: smartToolSummary(out, ev.ToolResult.IsError, 200), Detail: out})
		case harness.KindText:
			addDelta("text", ev.Text)
		case harness.KindThinking:
			addDelta("thinking", ev.Text)
		case harness.KindUsage:
			// live cumulative token usage (per model turn). Emitted as a non-rendered
			// "usage" activity carrying only the token fields; the UI uses the latest
			// one for a running session's live token count. Don't flush() here — the
			// buffered final-answer text must stay for the KindResult de-dup.
			if ev.Usage != nil {
				u := *ev.Usage
				lastUsage = &u
				rec(db.Activity{Kind: "usage",
					InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
					CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens})
			}
		case harness.KindResult:
			if ev.Terminal != nil {
				if ev.Terminal.Reason != harness.ReasonAbortedStreaming {
					sidequestion.Finish(ctx, ev.Terminal.Messages)
				}
				finalText = ev.Terminal.Text
				reason = ev.Terminal.Reason
				// the buffered tail text usually equals Terminal.Text (final answer);
				// drop it to avoid a duplicate record, the result row carries it.
				if tkind == "text" && strings.TrimSpace(tbuf.String()) == strings.TrimSpace(ev.Terminal.Text) {
					tbuf.Reset()
					tkind = ""
				}
				flush() // flush any trailing thinking / non-final text
				sum, detail := ev.Terminal.Text, ev.Terminal.Text
				if sum == "" || ev.Terminal.Reason == harness.ReasonAbortedTools || ev.Terminal.Reason == harness.ReasonAbortedStreaming {
					sum, detail = terminalText(ctx, ev.Terminal, lastTool)
				}
				u := ev.Terminal.Usage // cumulative token usage for this session
				rec(db.Activity{Kind: "result", IsError: ev.Terminal.Err != nil,
					Summary: firstLine(sum, 400), Detail: detail,
					InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
					CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens})
				if ev.Terminal.Err != nil {
					rerr = ev.Terminal.Err
				}
			}
		}
	}
	flush() // safety: any unflushed text if the stream ended without KindResult
	return finalText, reason, rerr
}

func activityWithUsage(activity db.Activity, usage *llm.Usage) db.Activity {
	if usage == nil {
		return activity
	}
	u := *usage
	activity.InputTokens = &u.InputTokens
	activity.OutputTokens = &u.OutputTokens
	activity.CacheReadTokens = &u.CacheReadTokens
	activity.CacheWriteTokens = &u.CacheWriteTokens
	return activity
}

// blocksText concatenates the text of a tool-result's content blocks.
func blocksText(blocks []llm.ContentBlock) string {
	var b strings.Builder
	for _, bl := range blocks {
		if bl.Type == llm.BlockText && bl.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(bl.Text)
		}
	}
	return b.String()
}

// firstLine returns a single-line, rune-capped preview for the summary column.
func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if before, _, found := strings.Cut(s, "\n"); found {
		s = before
	}
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max]) + "…"
	}
	return s
}

func truncateSummaryRunes(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 1 {
		return string(r[:max])
	}
	return string(r[:max-1]) + "…"
}

func isNoisyBannerOrWarningLine(line string) bool {
	if line == "" {
		return true
	}
	// Pure ASCII decorative separators (===, ---, ***, ###, ___).
	trimmed := strings.Trim(line, "=-*_#~+|/\\ \t")
	if trimmed == "" {
		return true
	}
	// Host-injected wall-clock footers appended by Pi PostToolUse must never
	// displace the real tool output or error line in activity.summary.
	if strings.HasPrefix(line, "⏱ ") || strings.Contains(line, "⏱ 现在(") {
		return true
	}
	low := strings.ToLower(line)
	for _, noise := range []string{
		"insecurerequestwarning",
		"notopensslwarning",
		"deprecationwarning",
		"urllib3/connectionpool.py",
		"urllib3/__init__.py",
		"warnings.warn(",
		"unverified https request is being made",
		"adding certificate verification is strongly advised",
	} {
		if strings.Contains(low, noise) {
			return true
		}
	}
	return false
}

func isErrorSignalLine(line string) bool {
	low := strings.ToLower(line)
	for _, kw := range []string{
		"error", "exception", "traceback", "panic:", "fatal", "failed",
		"denied", "forbidden", "unauthorized", "connection refused", "timed out",
		"timeout", "not found", "invalid", "exit status", "errno",
		"401 ", "403 ", "404 ", "500 ", "502 ", "503 ",
		"报错", "错误", "失败", "拒绝", "超时",
		"不属于", "禁止", "严禁", "必须是", "不能为空",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func isHighSignalOutputLine(line string) bool {
	low := strings.ToLower(line)
	for _, kw := range []string{
		"http/1.", "http/2", "[+]", "[!]", "vuln", "flag{",
		"bearer ", "jwt", "token", "cookie", "set-cookie", "session",
		"secret", "password", "passwd", "api_key", "apikey",
		"uid=", "root:", "admin", "bypass", "200 ok", " 200 ", " 302 ", " 401 ", " 403 ", " 500 ",
		"error", "exception", "traceback", "failed", "found",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// smartToolSummary builds a single-line, high-signal summary for activity.summary
// (used by both WebUI streams and Planner/Reporter get_worker_trace index).
// Unlike naive firstLine(), it skips noisy banners/urllib3 warnings, prioritizes
// actual exception/error lines when isError is true, and surfaces high-signal
// middle/tail lines (HTTP status, tokens, findings, errors) alongside line count.
func smartToolSummary(out string, isError bool, max int) string {
	if max <= 0 {
		max = 200
	}
	normalized := strings.ReplaceAll(out, "\r\n", "\n")
	rawLines := strings.Split(normalized, "\n")
	var nonEmpty []string
	var clean []string
	for _, l := range rawLines {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		nonEmpty = append(nonEmpty, t)
		if !isNoisyBannerOrWarningLine(t) {
			clean = append(clean, t)
		}
	}
	if len(nonEmpty) == 0 {
		return ""
	}
	if len(clean) == 0 {
		clean = nonEmpty
	}
	if len(nonEmpty) == 1 {
		return truncateSummaryRunes(clean[0], max)
	}
	prefix := ""
	if len(nonEmpty) >= 3 {
		prefix = fmt.Sprintf("[%d行] ", len(nonEmpty))
	}
	avail := max - utf8.RuneCountInString(prefix)
	if avail < 24 {
		return truncateSummaryRunes(clean[0], max)
	}

	if isError {
		// Scan bottom-up for the concrete exception / error message (e.g. final
		// line of a Python traceback) rather than printing "Traceback (most recent call last):".
		errIdx := -1
		for i := len(clean) - 1; i >= 0; i-- {
			if isErrorSignalLine(clean[i]) {
				errIdx = i
				break
			}
		}
		last := clean[len(clean)-1]
		if errIdx >= 0 {
			picked := clean[errIdx]
			if errIdx != len(clean)-1 && last != picked && avail > 80 {
				half := (avail - 3) / 2
				return prefix + truncateSummaryRunes(picked, half) + " | " + truncateSummaryRunes(last, avail-half-3)
			}
			return prefix + truncateSummaryRunes(picked, avail)
		}
		return prefix + truncateSummaryRunes(last, avail)
	}

	head := clean[0]
	if len(clean) == 1 {
		return prefix + truncateSummaryRunes(head, avail)
	}
	// Search remaining clean lines for a high-signal line (HTTP status, auth, finding, error).
	sig := ""
	for i := 1; i < len(clean); i++ {
		if isHighSignalOutputLine(clean[i]) && clean[i] != head {
			sig = clean[i]
			break
		}
	}
	tail := clean[len(clean)-1]
	if sig != "" && avail > 60 {
		headCap := avail / 3
		if headCap < 24 {
			headCap = 24
		}
		sep := " | 关键: "
		sigCap := avail - headCap - utf8.RuneCountInString(sep)
		if sigCap >= 24 {
			return prefix + truncateSummaryRunes(head, headCap) + sep + truncateSummaryRunes(sig, sigCap)
		}
	}
	if tail != head && avail > 60 {
		headCap := avail / 2
		sep := " | 尾: "
		tailCap := avail - headCap - utf8.RuneCountInString(sep)
		if tailCap >= 20 {
			return prefix + truncateSummaryRunes(head, headCap) + sep + truncateSummaryRunes(tail, tailCap)
		}
	}
	return prefix + truncateSummaryRunes(head, avail)
}

// Preserve the recorded session's visible messages, excluding thinking blocks.
// This is audit context; the judge receives only bounded, paired execution
// evidence selected from it, never assistant prose or thinking blocks.
func approvalHistory(messages []llm.Message) []db.InterceptContextEntry {
	var entries []db.InterceptContextEntry
	for _, message := range messages {
		for _, block := range message.Content {
			entry := db.InterceptContextEntry{Kind: string(message.Role)}
			switch block.Type {
			case llm.BlockText:
				entry.Text = block.Text
			case llm.BlockToolUse:
				entry.Kind, entry.Tool, entry.ToolUseID, entry.Text = "tool_use", block.Name, block.ID, string(block.Input)
			case llm.BlockToolResult:
				entry.Kind, entry.ToolUseID, entry.Text, entry.IsError = "tool_result", block.ToolUseID, blocksText(block.Content), block.IsError
			default:
				continue
			}
			entries = append(entries, entry)
		}
	}
	return entries
}

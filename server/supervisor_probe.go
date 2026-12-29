package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"zhixu/agent"
	"zhixu/db"
)

const (
	probeIdleStallThreshold     = 5 * time.Minute
	probeLongRunNoOutputWindow  = 10 * time.Minute
	probeSoftErrorStreakLimit   = 3                // passive indicator on overview only (does not wake Planner)
	probeHardConsecutiveErrCap  = 5                // active NotifyProbeAlert wakeup threshold
	probeRepeatedToolCallLimit  = 5                // exact full-payload SHA-256 repeat threshold
	probeRecentStepsCap         = 5                // rolling 5-step tool pulse for Planner overview
	probeRecentStepMaxRunes     = 60               // per-step pulse rune cap (zero DB cost)
	probeMinWakeAgeForErrors    = 90 * time.Second // ignore early startup command-typo bursts
	probeAlertWakeCooldown      = 3 * time.Minute
	defaultUnpinnedCheckIn      = 15 * time.Minute // default zero-policy check-in alarm for fast-tier workers
	defaultPinnedCheckIn        = 25 * time.Minute // default zero-policy check-in alarm for pinned strong-tier workers
	wafSignalHitThreshold       = 3                // consecutive WAF/429 signals on a host before cooldown
	wafDefaultCooldown          = 5 * time.Minute
	plannerSteerCooldown        = 2 * time.Minute // prevent rapid-fire nagging on the same running intent
	plannerMaxSteersPerIntent   = 3               // after 3 steers on one run, redirect Planner to escalate_work / kill_work / NO_CHANGE
	escalationStage1Window      = 10 * time.Minute // legacy stage helper kept for compatibility
	escalationStage2Window      = 15 * time.Minute
	escalationStage3Window      = 20 * time.Minute
)

const (
	EscalationStage1Nudge      = "stage1_nudge_or_pivot"
	EscalationStage2Orthogonal = "stage2_add_orthogonal_or_escalate"
	EscalationStage3Flagship   = "stage3_escalate_flagship"
)

// escalationStageFor computes the deterministic Sapper-style escalation ladder
// stage for a running intent from its wall-clock age, graph progress, and
// whether it is already pinned to an explicit strong profile.
func escalationStageFor(runDur time.Duration, facts, findings int, pinnedProfileID int64) string {
	if findings > 0 {
		return ""
	}
	if runDur >= escalationStage3Window && pinnedProfileID == 0 {
		return EscalationStage3Flagship
	}
	if runDur >= escalationStage2Window {
		return EscalationStage2Orthogonal
	}
	if runDur >= escalationStage1Window && facts == 0 {
		return EscalationStage1Nudge
	}
	return ""
}

// intentTelemetry tracks zero-cost in-memory runtime health metrics for one
// running worker intent so the Task Commander (Planner) and Supervisor board
// can flag stalls, error loops, and zero-output runs without scanning raw logs.
type intentTelemetry struct {
	mu                     sync.Mutex
	taskID                 string
	intentID               int64
	worker                 string
	targetHost             string
	pinnedProfileID        int64
	startedAt              time.Time
	lastActAt              time.Time
	lastProgressAt         time.Time
	lastAlertAt            time.Time
	lastCheckInAt          time.Time
	checkInInterval        time.Duration
	checkInCount           int
	toolCalls              int
	toolBudget             int
	toolCallsSinceProgress int
	toolErrors             int
	consecutiveErrors      int
	lastTool               string
	lastProgressNote       string
	recentSteps            []string
	lastToolHash           string
	repeatedToolCalls      int
	factsWritten           int
	findingsWritten        int
	wafSignalStreak        int
	lastWAFCooldownAt      time.Time
	steerCount             int
	lastSteerAt            time.Time
	watchdogWarnedAt       time.Time
	escalatedStage         string
}

// IntentTelemetrySnapshot is a lock-free point-in-time view exposed on the
// Supervisor board and Planner overview.
type IntentTelemetrySnapshot struct {
	TaskID                   string   `json:"task_id"`
	IntentID                 int64    `json:"intent_id"`
	Worker                   string   `json:"worker"`
	Lane                     string   `json:"lane,omitempty"`
	TargetHost               string   `json:"target_host,omitempty"`
	PinnedProfileID          int64    `json:"pinned_profile_id,omitempty"`
	RunningSeconds           int64    `json:"running_seconds"`
	IdleSeconds              int64    `json:"idle_seconds"`
	SinceLastProgressSeconds int64    `json:"since_last_progress_seconds"`
	ToolCalls                int      `json:"tool_calls"`
	ToolBudget               int      `json:"tool_budget,omitempty"`
	ToolCallsSinceProgress   int      `json:"tool_calls_since_progress"`
	ToolErrors               int      `json:"tool_errors"`
	ConsecutiveErrors        int      `json:"consecutive_errors"`
	RepeatedToolCalls        int      `json:"repeated_tool_calls"`
	LastTool                 string   `json:"last_tool,omitempty"`
	LastProgressNote         string   `json:"last_progress_note,omitempty"`
	RecentSteps              []string `json:"recent_steps,omitempty"`
	FactsWritten             int      `json:"facts_written"`
	FindingsWritten          int      `json:"findings_written"`
	CheckInMinutes           int      `json:"check_in_minutes,omitempty"`
	CheckInCount             int      `json:"check_in_count,omitempty"`
	Alerts                   []string `json:"alerts,omitempty"`
	EscalationStage          string   `json:"escalation_stage,omitempty"`
}

// intentSchedulingMeta extracts target_host and optional Planner-defined
// check_in_minutes from an intent's JSON payload.
func intentSchedulingMeta(intent *db.Node) (targetHost string, checkInMin int) {
	if intent == nil || len(intent.Payload) == 0 {
		return "", 0
	}
	var p struct {
		TargetHost     string          `json:"target_host"`
		CheckInMinutes json.RawMessage `json:"check_in_minutes"`
	}
	if json.Unmarshal(intent.Payload, &p) != nil {
		return "", 0
	}
	targetHost = normalizeHostString(p.TargetHost)
	if mins := int(parseProfileID(p.CheckInMinutes)); mins >= agent.MinCheckInMinutes && mins <= agent.MaxCheckInMinutes {
		checkInMin = mins
	}
	return targetHost, checkInMin
}

func normalizeHostString(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.ToLower(strings.TrimSpace(u.Hostname()))
		}
	}
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		return strings.ToLower(strings.TrimSpace(h))
	}
	if idx := strings.IndexByte(s, '/'); idx > 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func normalizeHostFromAsset(a *db.Asset) string {
	if a == nil {
		return ""
	}
	if h := normalizeHostString(a.URL); h != "" {
		return h
	}
	if h := normalizeHostString(a.Domain); h != "" {
		return h
	}
	return normalizeHostString(a.IP)
}

func effectiveCheckInInterval(checkInMin int, pinnedProfileID int64) time.Duration {
	if checkInMin >= agent.MinCheckInMinutes && checkInMin <= agent.MaxCheckInMinutes {
		return time.Duration(checkInMin) * time.Minute
	}
	if pinnedProfileID > 0 {
		return defaultPinnedCheckIn
	}
	return defaultUnpinnedCheckIn
}

// intentPinnedProfileID extracts an optional Commander/Supervisor-assigned model
// profile id from an intent node's JSON payload. Returns 0 when absent or invalid.
func intentPinnedProfileID(intent *db.Node) int64 {
	if intent == nil || len(intent.Payload) == 0 {
		return 0
	}
	var p struct {
		PinnedProfileID json.RawMessage `json:"pinned_profile_id"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return 0
	}
	id := parseProfileID(p.PinnedProfileID)
	if id < 0 {
		return 0
	}
	return id
}

func (e *Engine) beginIntentTelemetry(taskID string, intentID int64, worker string, pinnedProfileID int64) *intentTelemetry {
	return e.beginIntentTelemetryWithMeta(taskID, intentID, worker, pinnedProfileID, "", 0, 0)
}

func (e *Engine) beginIntentTelemetryWithMeta(taskID string, intentID int64, worker string, pinnedProfileID int64, targetHost string, checkInMin, priorCheckIns int) *intentTelemetry {
	now := time.Now()
	tm := &intentTelemetry{
		taskID:          taskID,
		intentID:        intentID,
		worker:          worker,
		targetHost:      normalizeHostString(targetHost),
		pinnedProfileID: pinnedProfileID,
		startedAt:       now,
		lastActAt:       now,
		lastProgressAt:  now,
		checkInInterval: effectiveCheckInInterval(checkInMin, pinnedProfileID),
		checkInCount:    priorCheckIns,
	}
	e.telemetry.Store(intentID, tm)
	return tm
}

func (tm *intentTelemetry) setToolBudget(calls int) {
	if tm == nil || calls <= 0 {
		return
	}
	tm.mu.Lock()
	tm.toolBudget = calls
	tm.mu.Unlock()
}

func (e *Engine) endIntentTelemetry(intentID int64) {
	e.telemetry.Delete(intentID)
}

// toolCallFingerprint hashes the full tool name, summary, and detail so long
// commands sharing a common header/JWT prefix never collide as false repeats.
func toolCallFingerprint(tool, summary, detail string) string {
	tool = strings.TrimSpace(tool)
	summary = strings.TrimSpace(summary)
	detail = strings.TrimSpace(detail)
	if tool == "" && summary == "" && detail == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(tool + "\x00" + summary + "\x00" + detail))
	return hex.EncodeToString(sum[:12])
}

// isTransientOrBenignToolError filters out temporary network/rate-limit jitter
// and benign grep exit-1 no-match errors so they don't trip error-streak alarms.
func isTransientOrBenignToolError(tool, summary, detail string) bool {
	text := strings.ToLower(summary + " " + detail)
	transientMarkers := []string{
		"502 bad gateway", "503 service unavailable", "504 gateway timeout",
		"429 too many requests", "rate limit", "connection reset by peer",
		"tls handshake timeout", "i/o timeout", "temporary failure in name resolution",
		"eof", "context deadline exceeded",
	}
	for _, m := range transientMarkers {
		if strings.Contains(text, m) {
			return true
		}
	}
	if strings.EqualFold(strings.TrimSpace(tool), "Bash") &&
		strings.Contains(text, "exit status 1") &&
		(strings.Contains(text, "grep ") || strings.Contains(text, "rg ")) {
		return true
	}
	return false
}

// isWAFOrRateLimitSignal identifies repeated WAF block / 429 rate-limit / IP
// ban signatures on target traffic so the engine can automatically apply a
// per-host claimNext cooldown and inform Planner.
func isWAFOrRateLimitSignal(tool, summary, detail string) bool {
	low := strings.ToLower(summary + " " + detail)
	markers := []string{
		"429 too many requests",
		"http/1.1 429", "http/2 429", "status 429", "status=429",
		"rate limit exceeded", "too many requests",
		"cf-ray", "attention required! | cloudflare", "just a moment...",
		"access denied by waf", "blocked by waf", "aliyun waf", "yundun", "safeline",
		"ip has been blocked", "your ip is banned", "ip banned",
	}
	for _, m := range markers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func clipStepRunes(s string, maxRunes int) string {
	r := []rune(s)
	if maxRunes <= 0 || len(r) <= maxRunes {
		return s
	}
	if maxRunes == 1 {
		return "…"
	}
	return string(r[:maxRunes-1]) + "…"
}

// formatRecentStep builds a single-line <=60-rune tool pulse entry for
// running_intents.recent_steps so Planner sees live worker actions without
// querying get_worker_trace.
func formatRecentStep(tool, summary string) string {
	tool = strings.TrimSpace(tool)
	sum := strings.Join(strings.Fields(strings.TrimSpace(summary)), " ")
	var entry string
	switch {
	case tool != "" && sum != "":
		entry = tool + ": " + sum
	case tool != "":
		entry = tool
	default:
		entry = sum
	}
	if entry == "" {
		return ""
	}
	return clipStepRunes(entry, probeRecentStepMaxRunes)
}

func appendRecentStep(steps []string, entry string) []string {
	if entry == "" {
		return steps
	}
	if len(steps) >= probeRecentStepsCap {
		steps = append([]string(nil), steps[len(steps)-probeRecentStepsCap+1:]...)
	}
	return append(steps, entry)
}

func markRecentStepError(steps []string, tool string) {
	if len(steps) == 0 {
		return
	}
	const errTag = " [ERR]"
	idx := -1
	tool = strings.TrimSpace(tool)
	if tool != "" {
		prefix := tool + ":"
		for i := len(steps) - 1; i >= 0; i-- {
			if strings.HasSuffix(steps[i], errTag) {
				continue
			}
			if steps[i] == tool || strings.HasPrefix(steps[i], prefix) {
				idx = i
				break
			}
		}
	}
	if idx < 0 {
		idx = len(steps) - 1
	}
	if strings.HasSuffix(steps[idx], errTag) {
		return
	}
	steps[idx] = clipStepRunes(steps[idx], probeRecentStepMaxRunes-len([]rune(errTag))) + errTag
}

// observe updates in-memory telemetry for one emitted activity and returns
// immediate high-confidence anomaly alerts (rate-limited by probeAlertWakeCooldown)
// when the Task Commander should be woken proactively.
func (tm *intentTelemetry) observe(r db.Activity) (alerts []string, detail string) {
	alerts, detail, _ = tm.observeWithSignals(r)
	return alerts, detail
}

func (tm *intentTelemetry) observeWithSignals(r db.Activity) (alerts []string, detail string, wafTripped bool) {
	if tm == nil {
		return nil, "", false
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	now := time.Now()
	tm.lastActAt = now
	if tm.lastProgressAt.IsZero() {
		tm.lastProgressAt = tm.startedAt
	}
	switch r.Kind {
	case "text":
		s := strings.TrimSpace(r.Summary)
		if s != "" && !strings.HasPrefix(s, "[Escalation]") && !strings.HasPrefix(s, "[Watchdog]") {
			tm.lastProgressNote = preview(s, 140)
		}
	case "tool_use":
		tm.toolCalls++
		tm.toolCallsSinceProgress++
		if r.Tool != "" {
			tm.lastTool = r.Tool
		}
		if step := formatRecentStep(r.Tool, r.Summary); step != "" {
			tm.recentSteps = appendRecentStep(tm.recentSteps, step)
		}
		hash := toolCallFingerprint(r.Tool, r.Summary, r.Detail)
		if hash != "" && hash == tm.lastToolHash {
			tm.repeatedToolCalls++
		} else {
			tm.lastToolHash = hash
			tm.repeatedToolCalls = 1
		}
	case "tool_result":
		if isWAFOrRateLimitSignal(r.Tool, r.Summary, r.Detail) {
			tm.wafSignalStreak++
			if tm.wafSignalStreak >= wafSignalHitThreshold && tm.targetHost != "" &&
				(tm.lastWAFCooldownAt.IsZero() || now.Sub(tm.lastWAFCooldownAt) >= wafDefaultCooldown) {
				tm.lastWAFCooldownAt = now
				tm.wafSignalStreak = 0
				wafTripped = true
				detail = preview(strings.TrimSpace(r.Tool+" "+r.Summary), 120)
			}
		} else if !r.IsError {
			tm.wafSignalStreak = 0
		}
		if r.IsError {
			tm.toolErrors++
			markRecentStepError(tm.recentSteps, r.Tool)
			if !isTransientOrBenignToolError(r.Tool, r.Summary, r.Detail) {
				tm.consecutiveErrors++
			}
		} else {
			tm.consecutiveErrors = 0
			switch r.Tool {
			case "record_fact":
				tm.factsWritten++
				tm.lastProgressAt = now
				tm.toolCallsSinceProgress = 0
			case "report_finding":
				tm.findingsWritten++
				tm.lastProgressAt = now
				tm.toolCallsSinceProgress = 0
			}
		}
	}
	// Tiered active wakeup:
	// 1) Exact identical tool call repeated >= 5 times (guaranteed real loop).
	// 2) >= 5 consecutive non-transient errors after the initial warmup window.
	if tm.repeatedToolCalls >= probeRepeatedToolCallLimit {
		alerts = append(alerts, "repeated_tool_loop")
	}
	if tm.consecutiveErrors >= probeHardConsecutiveErrCap && now.Sub(tm.startedAt) >= probeMinWakeAgeForErrors {
		alerts = append(alerts, "consecutive_errors")
	}
	if len(alerts) == 0 {
		return nil, detail, wafTripped
	}
	if !tm.lastAlertAt.IsZero() && now.Sub(tm.lastAlertAt) < probeAlertWakeCooldown {
		return nil, detail, wafTripped
	}
	tm.lastAlertAt = now
	detail = preview(strings.TrimSpace(r.Tool+" "+r.Summary), 120)
	return alerts, detail, wafTripped
}

func (tm *intentTelemetry) snapshot(now time.Time) IntentTelemetrySnapshot {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	runDur := now.Sub(tm.startedAt)
	idleDur := now.Sub(tm.lastActAt)
	progressBase := tm.lastProgressAt
	if progressBase.IsZero() {
		progressBase = tm.startedAt
	}
	sinceProg := now.Sub(progressBase)
	if runDur < 0 {
		runDur = 0
	}
	if idleDur < 0 {
		idleDur = 0
	}
	if sinceProg < 0 {
		sinceProg = 0
	}
	var alerts []string
	if idleDur >= probeIdleStallThreshold {
		alerts = append(alerts, "idle_stall")
	}
	if tm.consecutiveErrors >= probeHardConsecutiveErrCap {
		alerts = append(alerts, "consecutive_errors")
	} else if tm.consecutiveErrors >= probeSoftErrorStreakLimit {
		alerts = append(alerts, "error_streak")
	}
	if tm.repeatedToolCalls >= probeRepeatedToolCallLimit {
		alerts = append(alerts, "repeated_tool_loop")
	}
	if runDur >= probeLongRunNoOutputWindow && tm.factsWritten == 0 && tm.findingsWritten == 0 {
		alerts = append(alerts, "long_run_no_output")
	}
	checkInMin := int(tm.checkInInterval / time.Minute)
	return IntentTelemetrySnapshot{
		TaskID:                   tm.taskID,
		IntentID:                 tm.intentID,
		Worker:                   tm.worker,
		TargetHost:               tm.targetHost,
		PinnedProfileID:          tm.pinnedProfileID,
		RunningSeconds:           int64(runDur.Seconds()),
		IdleSeconds:              int64(idleDur.Seconds()),
		SinceLastProgressSeconds: int64(sinceProg.Seconds()),
		ToolCalls:                tm.toolCalls,
		ToolBudget:               tm.toolBudget,
		ToolCallsSinceProgress:   tm.toolCallsSinceProgress,
		ToolErrors:               tm.toolErrors,
		ConsecutiveErrors:        tm.consecutiveErrors,
		RepeatedToolCalls:        tm.repeatedToolCalls,
		LastTool:                 tm.lastTool,
		LastProgressNote:         tm.lastProgressNote,
		RecentSteps:              append([]string(nil), tm.recentSteps...),
		FactsWritten:             tm.factsWritten,
		FindingsWritten:          tm.findingsWritten,
		CheckInMinutes:           checkInMin,
		CheckInCount:             tm.checkInCount,
		Alerts:                   alerts,
		EscalationStage:          escalationStageFor(runDur, tm.factsWritten, tm.findingsWritten, tm.pinnedProfileID),
	}
}

// RunningIntentTelemetry returns live health snapshots for all currently running
// intents belonging to taskID (or across all tasks when taskID == "").
func (e *Engine) RunningIntentTelemetry(taskID string) []IntentTelemetrySnapshot {
	now := time.Now()
	var out []IntentTelemetrySnapshot
	e.telemetry.Range(func(_, v any) bool {
		tm, ok := v.(*intentTelemetry)
		if !ok || tm == nil {
			return true
		}
		if taskID != "" && tm.taskID != taskID {
			return true
		}
		out = append(out, tm.snapshot(now))
		return true
	})
	sort.Slice(out, func(i, j int) bool { return out[i].IntentID < out[j].IntentID })
	return out
}

// RunningIntentTelemetryForPlanner converts live engine snapshots into the
// agent-layer representation consumed by the unified Task Commander.
func (e *Engine) RunningIntentTelemetryForPlanner(taskID string) []agent.IntentTelemetryInfo {
	snaps := e.RunningIntentTelemetry(taskID)
	out := make([]agent.IntentTelemetryInfo, len(snaps))
	for i, s := range snaps {
		out[i] = agent.IntentTelemetryInfo{
			IntentID:                 s.IntentID,
			Worker:                   s.Worker,
			Lane:                     s.Lane,
			TargetHost:               s.TargetHost,
			PinnedProfileID:          s.PinnedProfileID,
			RunningSeconds:           s.RunningSeconds,
			IdleSeconds:              s.IdleSeconds,
			SinceLastProgressSeconds: s.SinceLastProgressSeconds,
			ToolCalls:                s.ToolCalls,
			ToolBudget:               s.ToolBudget,
			ToolCallsSinceProgress:   s.ToolCallsSinceProgress,
			ToolErrors:               s.ToolErrors,
			ConsecutiveErrors:        s.ConsecutiveErrors,
			RepeatedToolCalls:        s.RepeatedToolCalls,
			LastTool:                 s.LastTool,
			LastProgressNote:         s.LastProgressNote,
			RecentSteps:              append([]string(nil), s.RecentSteps...),
			FactsWritten:             s.FactsWritten,
			FindingsWritten:          s.FindingsWritten,
			CheckInMinutes:           s.CheckInMinutes,
			CheckInCount:             s.CheckInCount,
			Alerts:                   s.Alerts,
			EscalationStage:          s.EscalationStage,
		}
	}
	return out
}

// resolveWorkerForIntent returns the pinned worker when an intent explicitly
// carries a Supervisor/Commander-assigned pinned_profile_id; otherwise fallback.
// When the pinned profile is currently circuit-broken, Watchdog transparently
// rotates to a healthy same-model / same-family profile. If no healthy
// same-family replacement exists, it returns a non-empty blockedReason so the
// intent fails fast as blocked and hands control back to Planner instead of
// hammering the tripped profile or silently downgrading models.
func (e *Engine) resolveWorkerForIntent(t *Task, slotName string, intent *db.Node, fallback *agent.Worker) (*agent.Worker, int64, string) {
	pinnedID := intentPinnedProfileID(intent)
	if pinnedID <= 0 || e.workerResolve == nil {
		return fallback, pinnedID, ""
	}
	effectiveID := pinnedID
	if e.sameFamilyRotate != nil {
		if altID, altLabel := e.sameFamilyRotate(pinnedID); altID > 0 && altID != pinnedID {
			effectiveID = altID
			iid := intent.ID
			msg := fmt.Sprintf("[Watchdog] 意图 #%d 指定的配置 #%d 正在熔断冷却，已自动同家族轮换至 #%d (%s)", iid, pinnedID, altID, altLabel)
			log.Printf("[watchdog] task %s %s", t.ID, msg)
			e.emitActivity(t, db.Activity{
				NodeID:  &iid,
				Worker:  "watchdog",
				Kind:    "text",
				Summary: msg,
				Detail:  msg,
			})
		}
	}
	if effectiveID == pinnedID && e.profileHealth != nil {
		if open, until, lastErr := e.profileHealth(pinnedID); open {
			reason := fmt.Sprintf("指定模型配置 #%d 正在熔断冷却（预计恢复：%s），且无同家族可用替代，已直接标记 blocked 交还 Planner 决策",
				pinnedID, until.Local().Format("2006-01-02 15:04"))
			if strings.TrimSpace(lastErr) != "" {
				reason += "；最后错误：" + truncateErrRunes(strings.TrimSpace(lastErr), 160)
			}
			return nil, pinnedID, reason
		}
	}
	pinnedWorker, err := e.workerResolve(t, WorkerSlot{Name: slotName, ProfileID: effectiveID})
	if err != nil || pinnedWorker == nil {
		iid := intent.ID
		msg := "指定模型配置不可用，已回退默认 Worker 模型"
		if err != nil {
			msg = msg + ": " + err.Error()
		}
		e.emitActivity(t, db.Activity{
			NodeID:  &iid,
			Worker:  slotName,
			Kind:    "text",
			IsError: true,
			Summary: msg,
			Detail:  msg,
		})
		return fallback, 0, ""
	}
	return pinnedWorker, effectiveID, ""
}

func truncateErrRunes(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/connectors"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/oast"
)

func loadOASTConfigFromEnv() oast.Config {
	httpAddr := strings.TrimSpace(os.Getenv("ARTEX_OAST_HTTP_ADDR"))
	if httpAddr == "" {
		httpAddr = "127.0.0.1:0"
	}
	return oast.Config{
		HTTPListenAddr:  httpAddr,
		PublicHTTPBase:  strings.TrimSpace(os.Getenv("ARTEX_OAST_PUBLIC_HTTP_BASE")),
		DNSListenAddr:   strings.TrimSpace(os.Getenv("ARTEX_OAST_DNS_ADDR")),
		DNSBaseDomain:   strings.TrimSpace(os.Getenv("ARTEX_OAST_DNS_DOMAIN")),
		DNSAnswerIP:     strings.TrimSpace(os.Getenv("ARTEX_OAST_DNS_ANSWER_IP")),
		ExternalBaseURL: strings.TrimSpace(os.Getenv("ARTEX_OAST_EXTERNAL_BASE_URL")),
		HMACKey:         []byte(strings.TrimSpace(os.Getenv("ARTEX_OAST_HMAC_KEY"))),
	}
}

func (s *Server) startOASTListeners() {
	if s == nil || s.oastMgr == nil {
		return
	}
	cfg := loadOASTConfigFromEnv()
	if addr := strings.TrimSpace(cfg.HTTPListenAddr); addr != "" && !strings.EqualFold(addr, "off") && !strings.EqualFold(addr, "disabled") {
		if bound, err := s.oastMgr.StartHTTP(addr); err != nil {
			log.Printf("[oast] HTTP listener start failed (%s): %v", addr, err)
		} else {
			log.Printf("[oast] HTTP callback listener active on %s", bound)
		}
	}
	if addr := strings.TrimSpace(cfg.DNSListenAddr); addr != "" && !strings.EqualFold(addr, "off") && !strings.EqualFold(addr, "disabled") {
		if bound, err := s.oastMgr.StartDNS(addr); err != nil {
			log.Printf("[oast] DNS listener start failed (%s): %v", addr, err)
		} else {
			log.Printf("[oast] DNS callback listener active on %s (domain=%s)", bound, cfg.DNSBaseDomain)
		}
	}
}

const assetMonitorPollInterval = 60 * time.Second

// startAssetMonitorLoop runs the lightweight background ASM monitor scheduler
// that polls due active rows in asset_monitors (indexed by next_run_at).
// When no monitors are configured, each tick completes in <1ms with zero network I/O.
func (s *Server) startAssetMonitorLoop() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.monitorWG.Add(1)
	go func(ctx context.Context) {
		defer s.monitorWG.Done()
		ticker := time.NewTicker(assetMonitorPollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.runDueAssetMonitors(ctx)
			}
		}
	}(s.ctx)
}

func (s *Server) runDueAssetMonitors(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	rows, err := s.m.pg.QueryContext(ctx, `
SELECT id, task_id, interval_minutes
FROM asset_monitors
WHERE state='active' AND next_run_at <= now()
ORDER BY next_run_at ASC
LIMIT 8`)
	if err != nil {
		return
	}
	type dueRow struct {
		id, taskID  int64
		intervalMin int
	}
	var due []dueRow
	for rows.Next() {
		var r dueRow
		if rows.Scan(&r.id, &r.taskID, &r.intervalMin) == nil {
			due = append(due, r)
		}
	}
	_ = rows.Close()
	for _, r := range due {
		if ctx.Err() != nil {
			return
		}
		rctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		_, rerr := s.RunAssetMonitorOnce(rctx, r.taskID, r.id, connectors.OnlineQueryConfig{})
		cancel()
		if rerr != nil {
			// Advance next_run_at even on transient error so a misconfigured key
			// does not hot-loop every 60s.
			mins := r.intervalMin
			if mins < 5 {
				mins = 60
			}
			_, _ = s.m.pg.ExecContext(ctx, `
UPDATE asset_monitors
SET next_run_at = now() + make_interval(mins => $2), updated_at = now()
WHERE id = $1 AND state = 'active'`, r.id, mins)
			log.Printf("[monitor] due run monitor=%d task=%d error: %v", r.id, r.taskID, rerr)
		}
	}
}

// MonitorDenoiseRules filters noisy fields or regex matches before computing
// continuous ASM change alerts.
type MonitorDenoiseRules struct {
	IgnoreKeys     []string `json:"ignore_keys,omitempty"`
	IgnorePatterns []string `json:"ignore_patterns,omitempty"`
}

// MonitorDiffOutcome reports added/removed/changed items while guarding against
// incomparable definition/coverage signature changes (preventing alert storms).
type MonitorDiffOutcome struct {
	Comparable         bool     `json:"comparable"`
	IncomparableReason string   `json:"incomparable_reason,omitempty"`
	Added              []string `json:"added,omitempty"`
	Removed            []string `json:"removed,omitempty"`
	IgnoredCount       int      `json:"ignored_count,omitempty"`
	ChangeCount        int      `json:"change_count"`
}

// ComputeMonitorDefinitionSig hashes connector_id + query/config + denoise rules
// so modifying a monitor's query marks the next cycle incomparable instead of
// generating false added/removed diff alerts.
func ComputeMonitorDefinitionSig(connectorID string, configJSON, denoiseJSON json.RawMessage) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%s", strings.ToLower(strings.TrimSpace(connectorID)), strings.TrimSpace(string(configJSON)), strings.TrimSpace(string(denoiseJSON)))
	return hex.EncodeToString(h.Sum(nil))[:24]
}

// ComputeDenoisedMonitorDiff compares two baseline item lists with denoise
// filtering and definition/coverage incomparability protection.
func ComputeDenoisedMonitorDiff(prevItems, currItems []string, prevDefSig, currDefSig, prevCovSig, currCovSig string, rules MonitorDenoiseRules) MonitorDiffOutcome {
	if prevDefSig != "" && currDefSig != "" && prevDefSig != currDefSig {
		return MonitorDiffOutcome{Comparable: false, IncomparableReason: "definition_changed"}
	}
	if prevCovSig != "" && currCovSig != "" && prevCovSig != currCovSig {
		return MonitorDiffOutcome{Comparable: false, IncomparableReason: "coverage_changed"}
	}

	var res []*regexp.Regexp
	for _, pat := range rules.IgnorePatterns {
		if re, err := regexp.Compile(pat); err == nil {
			res = append(res, re)
		}
	}
	ignored := 0
	filter := func(items []string) map[string]bool {
		set := make(map[string]bool, len(items))
		for _, it := range items {
			t := strings.TrimSpace(it)
			if t == "" {
				continue
			}
			skip := false
			for _, re := range res {
				if re.MatchString(t) {
					skip = true
					break
				}
			}
			if skip {
				ignored++
				continue
			}
			set[t] = true
		}
		return set
	}

	prevSet := filter(prevItems)
	currSet := filter(currItems)

	out := MonitorDiffOutcome{Comparable: true, IgnoredCount: ignored}
	for k := range currSet {
		if !prevSet[k] {
			out.Added = append(out.Added, k)
		}
	}
	for k := range prevSet {
		if !currSet[k] {
			out.Removed = append(out.Removed, k)
		}
	}
	sort.Strings(out.Added)
	sort.Strings(out.Removed)
	out.ChangeCount = len(out.Added) + len(out.Removed)
	return out
}

// RunAssetMonitorOnce executes one monitor cycle against the configured online
// connector, computes a denoised diff against last_baseline, persists the run
// ledger, and routes real changes directly into bterx's unified notify/ outbox
// (fixing Muteki's split-brain monitor notification pipeline!).
func (s *Server) RunAssetMonitorOnce(ctx context.Context, taskID, monitorID int64, creds connectors.OnlineQueryConfig) (*MonitorDiffOutcome, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("database unavailable")
	}
	var (
		name, connID, prevDefSig, prevCovSig, state string
		cfgStr, denoiseStr, baseStr                 string
	)
	err := s.m.pg.QueryRowContext(ctx, `
SELECT name, connector_id, definition_sig, coverage_sig, config::text, denoise_rules::text, last_baseline::text, state
FROM asset_monitors WHERE id=$1 AND task_id=$2`, monitorID, taskID).
		Scan(&name, &connID, &prevDefSig, &prevCovSig, &cfgStr, &denoiseStr, &baseStr, &state)
	if err != nil {
		return nil, err
	}
	if state == "blocked_unknown" {
		return nil, fmt.Errorf("monitor %d is blocked_unknown awaiting external outcome reconciliation", monitorID)
	}

	var cfgMap map[string]any
	_ = json.Unmarshal([]byte(cfgStr), &cfgMap)
	var rules MonitorDenoiseRules
	_ = json.Unmarshal([]byte(denoiseStr), &rules)
	var prevBase struct {
		Items  []string `json:"items"`
		DefSig string   `json:"def_sig"`
		CovSig string   `json:"cov_sig"`
	}
	_ = json.Unmarshal([]byte(baseStr), &prevBase)

	qCfg := creds
	qCfg.ConnectorID = connID
	if qCfg.Query == "" {
		qCfg.Query, _ = cfgMap["query"].(string)
	}
	if qCfg.BaseURL == "" {
		qCfg.BaseURL, _ = cfgMap["base_url"].(string)
	}
	if qCfg.Owner == "" {
		qCfg.Owner, _ = cfgMap["owner"].(string)
	}
	if qCfg.Repo == "" {
		qCfg.Repo, _ = cfgMap["repo"].(string)
	}

	var runID int64
	if err := s.m.pg.QueryRowContext(ctx, `INSERT INTO asset_monitor_runs(monitor_id, dispatch_state) VALUES($1,'dispatched') RETURNING id`, monitorID).Scan(&runID); err != nil {
		return nil, err
	}

	res, qerr := connectors.QueryOnline(ctx, nil, s.connectorGuard, fmt.Sprintf("mon-%d-%d", monitorID, runID), qCfg)
	if qerr != nil {
		nextState := "failed"
		if strings.Contains(qerr.Error(), "external_outcome_unknown") {
			nextState = "outcome_unknown"
			if _, err := s.m.pg.ExecContext(ctx, `UPDATE asset_monitors SET state='blocked_unknown', updated_at=now() WHERE id=$1`, monitorID); err != nil {
				log.Printf("[monitor] mark blocked_unknown monitor=%d failed: %v", monitorID, err)
			}
		}
		if _, err := s.m.pg.ExecContext(ctx, `UPDATE asset_monitor_runs SET dispatch_state=$2, error=$3, finished_at=now() WHERE id=$1`, runID, nextState, qerr.Error()); err != nil {
			log.Printf("[monitor] record failed run=%d failed: %v", runID, err)
		}
		return nil, qerr
	}

	currItems := make([]string, 0, len(res.Assets))
	for _, a := range res.Assets {
		val := a.Value
		if sha, ok := a.Attributes["head_sha"]; ok && sha != "" {
			val = val + "@" + sha
		}
		currItems = append(currItems, val)
	}
	currDefSig := ComputeMonitorDefinitionSig(connID, json.RawMessage(cfgStr), json.RawMessage(denoiseStr))
	diff := ComputeDenoisedMonitorDiff(prevBase.Items, currItems, prevBase.DefSig, currDefSig, prevBase.CovSig, prevCovSig, rules)

	diffJSON, _ := json.Marshal(diff)
	newBaseJSON, _ := json.Marshal(map[string]any{
		"items":   currItems,
		"def_sig": currDefSig,
		"cov_sig": prevCovSig,
	})
	if _, err := s.m.pg.ExecContext(ctx, `
UPDATE asset_monitor_runs
SET dispatch_state='completed', comparable=$2, denoised_diff=$3, change_count=$4, finished_at=now()
WHERE id=$1`, runID, diff.Comparable, string(diffJSON), diff.ChangeCount); err != nil {
		log.Printf("[monitor] update run=%d failed: %v", runID, err)
	}
	if _, err := s.m.pg.ExecContext(ctx, `
UPDATE asset_monitors
SET definition_sig=$2, last_baseline=$3, last_run_at=now(), next_run_at=now() + make_interval(mins => GREATEST(interval_minutes, 5)), updated_at=now()
WHERE id=$1`, monitorID, currDefSig, string(newBaseJSON)); err != nil {
		log.Printf("[monitor] update baseline monitor=%d failed: %v", monitorID, err)
	}

	// Only notify via unified bterx notify/ outbox when comparable AND genuine changes occurred!
	if diff.Comparable && diff.ChangeCount > 0 {
		summary := fmt.Sprintf("监控 [%s] (%s) 检测到 %d 处变更：新增 %d 项，移除 %d 项",
			name, connID, diff.ChangeCount, len(diff.Added), len(diff.Removed))
		s.EnqueueOperationalNotify(ctx, notify.EventMonitorChange, taskID, "medium", "持续监控变更: "+name, summary)
	}
	return &diff, nil
}

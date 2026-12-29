package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"zhixu/agent"
	"zhixu/db"
	"zhixu/llmpool"
	"zhixu/notify"
	"github.com/Autumn-27/norma/llm"
)

// LLM 轮询(故障转移)的服务端接线。设计见 docs/LLM轮询设计.md：
//   - 全局激活配置这条路径(agent 未绑定、任务未 pin)才轮询;
//   - 绑定/pin 的路径默认独占该配置,失败即失败(可由 llm_pool_bind_fallback 打开兜底);
//   - 链序 = 激活配置 → 其余按 priority DESC,排除 pool_exclude 的;
//   - 熔断状态进程级共享(s.llmHealth),重建 pool 不清空。

// newLLMHealthRegistry builds the process-wide circuit-breaker registry, mirroring
// state into PG so a cooling-off window survives a restart. Writes are async and
// best-effort — the in-memory copy is authoritative.
func newLLMHealthRegistry(pg *db.DB, onPersist ...func(id int64, st llmpool.State)) *llmpool.Registry {
	if pg == nil {
		return llmpool.NewRegistry(nil, nil)
	}
	var notifyFn func(id int64, st llmpool.State)
	if len(onPersist) > 0 {
		notifyFn = onPersist[0]
	}
	persist := func(id int64, st llmpool.State) {
		h := db.LLMHealth{ProfileID: id, Fails: st.Fails, Trips: st.Trips, LastError: st.LastError}
		if !st.OpenUntil.IsZero() {
			t := st.OpenUntil
			h.OpenUntil = &t
		}
		go func() {
			if err := pg.SaveLLMHealth(h); err != nil {
				log.Printf("[llmpool] 熔断状态落库失败: %v", err)
			}
			if notifyFn != nil {
				notifyFn(id, st)
			}
		}()
	}
	forget := func(id int64) {
		go func() { _ = pg.ClearLLMHealth(id) }()
	}
	reg := llmpool.NewRegistry(persist, forget)
	// Restore only windows that haven't expired (LoadLLMHealth filters), so a
	// profile that finished cooling while we were down comes back healthy.
	if rows, err := pg.LoadLLMHealth(); err == nil {
		for _, h := range rows {
			st := llmpool.State{Fails: h.Fails, Trips: h.Trips, LastError: h.LastError, LastAt: h.LastAt}
			if h.OpenUntil != nil {
				st.OpenUntil = *h.OpenUntil
			}
			reg.Restore(h.ProfileID, st)
			log.Printf("[llmpool] 恢复熔断状态: 配置 #%d 冷却至 %s", h.ProfileID, st.OpenUntil.Format(time.RFC3339))
		}
	}
	return reg
}

// poolMember builds one chain member from a profile, reusing the per-profile
// provider cache so every agent pointing at the same profile shares one provider
// (hence one rate limiter). Returns nil when the profile can't be built.
func (s *Server) poolMember(p *db.LLMProfile, rank int) *llmpool.Member {
	prov, cfg, ok := s.providerForProfile(p.ID)
	if !ok {
		return nil
	}
	return &llmpool.Member{
		ID: p.ID, Name: p.Name, Model: p.Model, Format: p.Format,
		Priority: p.Priority, Active: p.IsDefault, Rank: rank,
		WindowTokens: cfg.CompactionWindow(), Prov: prov,
	}
}

// poolChain reads the failover chain from the DB. headID/headProv/headCfg describe
// the member that must lead the chain — the globally active profile on the normal
// path, or an explicitly bound one when bound-profile fallback is on. The head is
// passed in (rather than resolved through the cache) so applyLLM's already-built
// provider is reused instead of duplicated.
//
// Returns nil when failover is off or the chain has fewer than two usable members
// — callers then use the bare provider, which is byte-for-byte the old behavior.
func (s *Server) poolChain(headID int64, headProv llm.Provider, headCfg agent.Config) *llmpool.Pool {
	if s.m == nil || s.m.pg == nil || !s.m.LLMPoolEnabled() {
		return nil
	}
	profs, err := s.m.pg.PoolProfiles()
	if err != nil {
		log.Printf("[llmpool] 读取轮询链失败: %v", err)
		return nil
	}
	var head *db.LLMProfile
	for _, p := range profs {
		if p.ID == headID {
			head = p
			break
		}
	}
	if head == nil { // head excluded from the chain (bound + pool_exclude) — still leads
		if p, err := s.m.pg.ProfileByID(headID); err == nil && p != nil {
			head = p
		} else {
			return nil
		}
	}
	members := []*llmpool.Member{{
		ID: head.ID, Name: head.Name, Model: head.Model, Format: head.Format,
		Priority: head.Priority, Active: head.IsDefault, Rank: llmpool.RankActive,
		WindowTokens: headCfg.CompactionWindow(), Prov: headProv,
	}}
	for _, p := range profs {
		if p.ID == headID {
			continue
		}
		// The globally active profile outranks the others when it isn't the head
		// (bound-fallback chains), so it stays the first fallback tried.
		rank := p.Priority
		if p.IsDefault {
			rank = llmpool.RankActive - 1
		}
		if m := s.poolMember(p, rank); m != nil {
			members = append(members, m)
		}
	}
	if len(members) < 2 {
		return nil // nothing to fail over to
	}
	return llmpool.New(members, s.llmHealth)
}

// poolForActive wraps the globally-active provider in the failover chain. Returns
// prov unchanged when failover is off or there's nothing to fall back to.
func (s *Server) poolForActive(activeID int64, prov llm.Provider, cfg agent.Config) llm.Provider {
	pool := s.poolChain(activeID, prov, cfg)
	if pool == nil {
		return prov
	}
	names := make([]string, 0, len(pool.Members()))
	for _, m := range pool.Members() {
		names = append(names, m.Name+"/"+m.Model)
	}
	log.Printf("[llmpool] LLM 轮询已启用，链路(%d): %v", len(names), names)
	return pool
}

// poolForBinding wraps a BOUND profile's provider so it falls back to the chain.
// Only active when both the failover master switch and the bound-fallback switch
// are on; otherwise a bound profile stays exclusive (fails hard), which is the
// default and the documented precedence.
func (s *Server) poolForBinding(id int64, prov llm.Provider, cfg agent.Config) llm.Provider {
	if s.m == nil || !s.m.LLMPoolEnabled() || !s.m.LLMPoolBindFallback() {
		return prov
	}
	if pool := s.poolChain(id, prov, cfg); pool != nil {
		return pool
	}
	return prov
}

// LLMPoolMemberStatus is one chain entry as shown in the UI.
type LLMPoolMemberStatus struct {
	ProfileID string `json:"profile_id"`
	Name      string `json:"name"`
	Model     string `json:"model"`
	Format    string `json:"format"`
	Priority  int    `json:"priority"`
	Active    bool   `json:"active"`   // is the globally-activated profile
	Excluded  bool   `json:"excluded"` // pool_exclude — not a failover target
	// Health: state is "ok" | "degraded" (failing but not tripped) | "tripped".
	State        string `json:"state"`
	Fails        int    `json:"fails"`
	Trips        int    `json:"trips"`
	CooldownSecs int    `json:"cooldown_secs"` // remaining cooling-off seconds; 0 = none
	LastError    string `json:"last_error,omitempty"`
	LastAt       string `json:"last_at,omitempty"`
}

// llmPoolStatus reports the whole picture for the LLM page: whether failover is
// on, the resolved chain order, and each profile's breaker state. Excluded
// profiles are listed too (flagged), so the user can see why one isn't in line.
func (s *Server) llmPoolStatus() map[string]any {
	out := map[string]any{
		"enabled":       false,
		"bind_fallback": false,
		"chain":         []LLMPoolMemberStatus{},
	}
	if s.m == nil || s.m.pg == nil {
		return out
	}
	out["enabled"] = s.m.LLMPoolEnabled()
	out["bind_fallback"] = s.m.LLMPoolBindFallback()

	all, err := s.m.pg.ListProfiles()
	if err != nil {
		return out
	}
	health := s.llmHealth.Snapshot()
	now := time.Now()
	// Chain order: active first, then priority DESC / id ASC — the same ordering
	// PoolProfiles applies, recomputed here so excluded ones can be shown in place.
	chain := make([]LLMPoolMemberStatus, 0, len(all))
	for _, p := range all {
		st := health[p.ID]
		m := LLMPoolMemberStatus{
			ProfileID: i64s(p.ID), Name: p.Name, Model: p.Model, Format: p.Format,
			Priority: p.Priority, Active: p.IsDefault, Excluded: p.PoolExclude,
			State: "ok", Fails: st.Fails, Trips: st.Trips,
			LastError: st.LastError,
		}
		if st.Open() {
			m.State = "tripped"
			m.CooldownSecs = int(st.OpenUntil.Sub(now).Seconds()) + 1
		} else if st.Fails > 0 {
			m.State = "degraded"
		}
		if !st.LastAt.IsZero() {
			m.LastAt = st.LastAt.Format(time.RFC3339)
		}
		chain = append(chain, m)
	}
	sortPoolStatus(chain)
	out["chain"] = chain
	return out
}

// sortPoolStatus orders the status rows exactly like the live chain: active first,
// then priority DESC, then id ASC (the incoming slice is already id-ordered, so a
// stable insertion sort on the first two keys is enough).
func sortPoolStatus(in []LLMPoolMemberStatus) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && poolLess(in[j], in[j-1]); j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}

func poolLess(a, b LLMPoolMemberStatus) bool {
	if a.Active != b.Active {
		return a.Active
	}
	return a.Priority > b.Priority
}

// isRateLimitHint supplements isLLMRateLimitError with common Chinese/gateway
// rate-limit phrases surfaced by LLM upstreams.
func isRateLimitHint(errMsg string) bool {
	lower := strings.ToLower(errMsg)
	for _, needle := range []string{
		"http 429",
		"rpm",
		"tpm",
		"concurrency limit",
		"限流",
		"请求过于频繁",
		"并发超限",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func truncateNotifySummary(s string, maxRunes int) string {
	s = strings.TrimSpace(sanitizePGUTF8(maskSecrets(s)))
	if maxRunes <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

// hasHealthyLLMFallback reports whether the failover pool is enabled and still
// has at least one healthy (non-open) profile other than excludeProfileID.
func (s *Server) hasHealthyLLMFallback(excludeProfileID int64) bool {
	if s == nil || s.m == nil || s.m.pg == nil || !s.m.LLMPoolEnabled() {
		return false
	}
	profs, err := s.m.pg.PoolProfiles()
	if err != nil {
		return false
	}
	for _, p := range profs {
		if p.ID == excludeProfileID {
			continue
		}
		if s.llmHealth == nil || !s.llmHealth.IsOpen(p.ID) {
			return true
		}
	}
	return false
}

// notifyLLMHealthState turns only severe, actionable LLM outages into
// rate-limited operational alerts:
//   - Hard quota/billing exhaustion (e.g. 1310 / 402) or auth revocation (401/403)
//     that tripped the circuit breaker;
//   - Sustained circuit-breaker trips (Trips >= 2 or cooldown >= 5m) when NO
//     healthy fallback profile remains to keep tasks running.
//
// Pre-trip warnings, short 1-minute transient hiccups, and transient 429/5xx
// trips that transparently fail over to another healthy pool profile stay silent.
func (s *Server) notifyLLMHealthState(ctx context.Context, profileID int64, st llmpool.State) bool {
	if s == nil || s.m == nil || s.m.pg == nil || profileID <= 0 {
		return false
	}
	if ctx == nil {
		ctx = s.ctx
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	errText := strings.TrimSpace(st.LastError)
	if errText == "" {
		return false
	}
	// Only alert when the circuit breaker has actually opened.
	isTripped := st.Open() && st.Fails == 0 && st.Trips > 0
	if !isTripped {
		return false
	}
	errObj := errors.New(errText)
	isQuota := agent.IsQuotaExhaustedMessage(errText)
	isAuth := isUpstreamAuthOrRestrictedError(errObj)
	isRateLimit := isLLMRateLimitError(errObj) || isRateLimitHint(errText)

	if !isQuota && !isAuth {
		// Transient 429/5xx: if a healthy backup model can seamlessly take over,
		// or if this is only the first short (<5m) self-healing cool-off, stay quiet.
		if s.hasHealthyLLMFallback(profileID) {
			return false
		}
		if st.Trips < 2 && time.Until(st.OpenUntil) < 5*time.Minute {
			return false
		}
	}

	profileLabel := fmt.Sprintf("配置 #%d", profileID)
	if p, err := s.m.pg.ProfileByID(profileID); err == nil && p != nil {
		switch {
		case p.Name != "" && p.Model != "":
			profileLabel = fmt.Sprintf("%s (%s)", p.Name, p.Model)
		case p.Name != "":
			profileLabel = p.Name
		case p.Model != "":
			profileLabel = p.Model
		}
	}
	maskedErr := truncateNotifySummary(errText, 240)
	var (
		title   string
		summary string
	)
	switch {
	case isQuota:
		title = fmt.Sprintf("模型额度耗尽已熔断：%s", profileLabel)
		summary = fmt.Sprintf("配置 %s 触发额度/余额上限并熔断（累计第 %d 次，冷却至 %s）：%s",
			profileLabel, st.Trips, st.OpenUntil.Local().Format("2006-01-02 15:04:05"), maskedErr)
	case isAuth:
		title = fmt.Sprintf("模型鉴权失效已熔断：%s", profileLabel)
		summary = fmt.Sprintf("配置 %s 鉴权被拒或账号受限已熔断（累计第 %d 次，冷却至 %s）：%s",
			profileLabel, st.Trips, st.OpenUntil.Local().Format("2006-01-02 15:04:05"), maskedErr)
	case isRateLimit:
		title = fmt.Sprintf("模型持续限流已熔断（无健康备用）：%s", profileLabel)
		summary = fmt.Sprintf("配置 %s 连续限流熔断且当前无健康备用模型可接管（累计第 %d 次，冷却至 %s）：%s",
			profileLabel, st.Trips, st.OpenUntil.Local().Format("2006-01-02 15:04:05"), maskedErr)
	default:
		title = fmt.Sprintf("模型持续异常已熔断（无健康备用）：%s", profileLabel)
		summary = fmt.Sprintf("配置 %s 连续调用失败熔断且当前无健康备用模型可接管（累计第 %d 次，冷却至 %s）：%s",
			profileLabel, st.Trips, st.OpenUntil.Local().Format("2006-01-02 15:04:05"), maskedErr)
	}
	return s.EnqueueOperationalNotifyWithCooldown(
		ctx,
		notify.EventLLMRateLimited,
		0,
		fmt.Sprintf("llm_trip:%d", profileID),
		defaultOperationalNotifyCooldown,
		"high",
		title,
		summary,
	)
}

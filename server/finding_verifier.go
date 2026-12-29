package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"zhixu/agent"
	"zhixu/db"
	"zhixu/evidence"
	"zhixu/llmrec"
	"zhixu/traffic"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

const (
	settingAutoVerifyFindings     = "auto_verify_findings"
	findingVerifierMaxConcurrency = 2
	findingVerifierMaxSteps       = 6
	findingVerifierTimeout        = 90 * time.Second
	verifiedReportMarker          = "【已通过 Finding Verifier 确认】"
)

// FindingVerificationResult captures the outcome of the two-stage asynchronous
// finding verification pipeline (Stage 1 deterministic fast screen, Stage 2
// bounded adversarial falsification).
type FindingVerificationResult struct {
	Verdict              string `json:"verdict"` // confirmed | false_positive | duplicate | inconclusive
	Reason               string `json:"reason"`
	DuplicateOfFindingID int64  `json:"duplicate_of_finding_id,omitempty"`
	Primitive            string `json:"primitive,omitempty"`
	ChainOpportunity     string `json:"chain_opportunity,omitempty"`
	Stage                string `json:"stage"` // deterministic_dedup | deterministic_poc | adversarial_llm
}

func (s *Server) autoVerifyFindingsEnabled() bool {
	if raw := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_AUTO_VERIFY_FINDINGS"))); raw != "" {
		switch raw {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	return s.m.pg.GetBool(settingAutoVerifyFindings, false)
}

// EnqueueFindingVerification asynchronously screens a newly recorded finding
// (status=pending) without blocking the Worker. Concurrency is strictly bounded
// so verification cannot starve the main exploration loop, and Server.Close()
// drains all in-flight verifiers before closing PG.
func (s *Server) EnqueueFindingVerification(taskID, nodeID int64) {
	if s == nil || s.m == nil || s.m.pg == nil || nodeID <= 0 {
		return
	}
	if s.ctx != nil && s.ctx.Err() != nil {
		return
	}
	findingID, err := s.m.pg.FindingIDByNodeID(nodeID)
	if err != nil || findingID <= 0 {
		return
	}
	if _, loaded := s.verifierInFlight.LoadOrStore(findingID, struct{}{}); loaded {
		return
	}
	s.verifierWG.Add(1)
	go func() {
		defer s.verifierWG.Done()
		defer s.verifierInFlight.Delete(findingID)

		ctx := s.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		if s.verifierSem != nil {
			select {
			case s.verifierSem <- struct{}{}:
				defer func() { <-s.verifierSem }()
			case <-ctx.Done():
				return
			}
		}
		if err := s.verifyFindingOnce(ctx, taskID, findingID); err != nil {
			log.Printf("[finding-verifier] finding#%d (task#%d): %v", findingID, taskID, err)
		}
	}()
}

func (s *Server) verifyFindingOnce(ctx context.Context, taskID, findingID int64) error {
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		return err
	}
	if f.Status != db.FindingPending {
		return nil
	}
	if taskID <= 0 && f.TaskID != nil {
		taskID = *f.TaskID
	}

	// Stage 1: pure-Go deterministic fast screen (0 LLM tokens).
	res, decided := s.fastScreenFinding(ctx, taskID, f)
	if !decided {
		// Stage 2: bounded adversarial falsification verifier (6 steps / 90s).
		res = s.runSemanticFindingVerifier(ctx, taskID, f)
	}
	return s.applyFindingVerificationResult(ctx, taskID, f, res)
}

// fastScreenFinding executes Stage 1 (0 LLM tokens):
//   1. Exact same-origin duplicate auto-triage within the same task.
//   2. Pure-Go proof-carrying deterministic verification via evidence/verifier.go.
func (s *Server) fastScreenFinding(ctx context.Context, taskID int64, f *db.DBFinding) (FindingVerificationResult, bool) {
	if dupID, reason := s.detectSameOriginDuplicateFinding(taskID, f); dupID > 0 {
		return FindingVerificationResult{
			Verdict:              db.FindingDuplicate,
			DuplicateOfFindingID: dupID,
			Reason:               reason,
			Stage:                "deterministic_dedup",
		}, true
	}

	spec := s.resolveVerifySpecForFinding(ctx, f)
	if spec == nil {
		return FindingVerificationResult{}, false
	}
	vctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	verdict := s.newEvidenceVerifier().Verify(vctx, *spec)
	switch verdict.Status {
	case evidence.VerdictVerifiedByCode:
		prim := inferPrimitiveFromFinding(f)
		chainHint := s.inferDeterministicChainOpportunity(taskID, f, prim)
		return FindingVerificationResult{
			Verdict:          db.FindingConfirmed,
			Reason:           verdict.Summary,
			Primitive:        prim,
			ChainOpportunity: chainHint,
			Stage:            "deterministic_poc",
		}, true
	case evidence.VerdictDeterministicReject:
		return FindingVerificationResult{
			Verdict: db.FindingFalsePositive,
			Reason:  verdict.Summary,
			Stage:   "deterministic_poc",
		}, true
	default:
		return FindingVerificationResult{}, false
	}
}

func (s *Server) detectSameOriginDuplicateFinding(taskID int64, f *db.DBFinding) (int64, string) {
	if f == nil || taskID <= 0 {
		return 0, ""
	}
	peers, _, err := s.m.pg.ListFindingsPage(db.FindingFilter{
		TaskID: strconv.FormatInt(taskID, 10),
	}, 1, 200)
	if err != nil || len(peers) == 0 {
		return 0, ""
	}
	sig := findingOriginSignature(f)
	if sig.vulnClass == "" || (sig.endpoint == "" && sig.origin == "") {
		return 0, ""
	}
	for _, p := range peers {
		if p == nil || p.ID == f.ID || p.ID > f.ID {
			continue
		}
		// Only auto-deduplicate against already-confirmed findings; deduplicating
		// against a concurrent pending peer risks killing a real finding if that
		// peer is later rejected as a false positive.
		if p.Status != db.FindingConfirmed {
			continue
		}
		psig := findingOriginSignature(p)
		if psig.vulnClass != sig.vulnClass {
			continue
		}
		if sig.endpoint != "" && sig.endpoint != "/" && psig.endpoint == sig.endpoint {
			if (sig.origin != "" && psig.origin == sig.origin) || shareAnyAssetID(f.AssetIDs, p.AssetIDs) {
				return p.ID, fmt.Sprintf("同源同端点重复漏洞（与 finding#%d 同为 %s @ %s）", p.ID, sig.vulnClass, sig.endpoint)
			}
		}
	}
	return 0, ""
}

type originSig struct {
	vulnClass string
	origin    string
	endpoint  string
}

var (
	verifierURLRe  = regexp.MustCompile(`https?://[^\s"'` + "`" + `<>)\]]+`)
	verifierIPRe   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	verifierPathRe = regexp.MustCompile(`(?m)(?:^|[\s"'])(/[a-zA-Z0-9._~/%-]{2,120})`)
)

func findingOriginSignature(f *db.DBFinding) originSig {
	if f == nil {
		return originSig{}
	}
	out := originSig{
		vulnClass: strings.ToLower(strings.TrimSpace(f.VulnClass)),
	}
	blob := strings.Join([]string{f.Name, f.Summary, f.Evidence}, "\n")
	for _, rawURL := range verifierURLRe.FindAllString(blob, -1) {
		u, err := url.Parse(rawURL)
		if err != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		ep := normalizeEndpointPath(u.Path)
		if out.origin == "" && host != "" {
			out.origin = host
		}
		if ep != "" && ep != "/" {
			out.origin = host
			out.endpoint = ep
			break
		}
		if out.endpoint == "" {
			out.endpoint = ep
		}
	}
	if out.origin == "" {
		if ip := verifierIPRe.FindString(blob); ip != "" {
			out.origin = ip
		}
	}
	if out.endpoint == "" || out.endpoint == "/" {
		if m := verifierPathRe.FindStringSubmatch(blob); len(m) == 2 {
			if ep := normalizeEndpointPath(m[1]); ep != "" && ep != "/" {
				out.endpoint = ep
			}
		}
	}
	return out
}

func normalizeEndpointPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if idx := strings.IndexAny(p, "?#"); idx >= 0 {
		p = p[:idx]
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "/"
	}
	return strings.ToLower(p)
}

func shareAnyAssetID(a, b []int64) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	set := make(map[int64]struct{}, len(a))
	for _, id := range a {
		if id > 0 {
			set[id] = struct{}{}
		}
	}
	for _, id := range b {
		if _, ok := set[id]; ok {
			return true
		}
	}
	return false
}

func (s *Server) resolveVerifySpecForFinding(ctx context.Context, f *db.DBFinding) *evidence.VerifySpec {
	if f == nil {
		return nil
	}
	// 1. Check explicit verify_spec persisted on the exploration node payload.
	if f.NodeID != nil && *f.NodeID > 0 && f.TaskID != nil && *f.TaskID > 0 {
		if task := s.m.ResolveTask(strconv.FormatInt(*f.TaskID, 10)); task != nil && task.Store != nil {
			if node, err := task.Store.GetNode(*f.NodeID); err == nil && node != nil {
				var payload struct {
					VerifySpec *evidence.VerifySpec `json:"verify_spec"`
				}
				if json.Unmarshal(node.Payload, &payload) == nil && payload.VerifySpec != nil && strings.TrimSpace(payload.VerifySpec.Mode) != "" {
					return payload.VerifySpec
				}
			}
		}
	}
	// 2. Fallback: infer deterministic witness from bound finding_traffic records.
	ft, err := s.m.pg.GetFindingTraffic(ctx, f.ID)
	if err != nil || ft == nil || len(ft.Bindings) == 0 {
		return nil
	}
	refs := make([]db.TrafficRef, 0, len(ft.Bindings))
	for _, b := range ft.Bindings {
		tid := strings.TrimSpace(b.Snapshot.SourceTrafficID)
		if tid == "" {
			continue
		}
		refs = append(refs, db.TrafficRef{
			TrafficID: tid,
			Role:      b.Role,
			Note:      b.Note,
		})
	}
	return evidence.InferTrafficWitnessSpec(f.VulnClass, refs)
}

const findingVerifierSystemPrompt = `你是独立的安全漏洞证伪复核员（Finding Verifier）。
核心原则：先假设这条待确认漏洞是误报，用最克制、客观的证据去验证或推翻它；绝不编造请求/响应，也绝不在证据不足时盲目杀掉真洞。

规则：
1. 最多执行 6 步验证（优先使用 verify_poc / diff_identity 等只读或确定性核验工具），不要扩展扫描范围，也不要自行深挖组合利用链。
2. 四态裁决标准：
   - confirmed：存在可复现的实锤证据且已排除 SPA 200 壳、占位符凭据或权限回落等常见假阳性；
   - false_positive：拿到确凿证伪依据（例如负对照响应一致、参数完全无效、实为占位符/公开信息、或纯推测无任何实测支撑）；
   - duplicate：与同任务已存在主漏洞同源同根因；
   - inconclusive：因登录态过期、环境瞬态故障、或复杂多步状态机无法在有限步数内定论（保留 pending 交给人工，防假阴性）。
3. 若判定 confirmed，顺手提取获得的利用原语（primitive）并对照同任务已有 confirmed 漏洞/资产判断是否存在明确组合利用机会（chain_opportunity）；只输出 1 句精准建议给 Planner，切勿自己动手打组合链。

最后仅输出一个 JSON 对象（不要 Markdown 代码块包裹）：
{"verdict":"confirmed|false_positive|duplicate|inconclusive","reason":"一句话客观依据","duplicate_of_finding_id":0,"primitive":"arbitrary_file_read|ssrf_internal|leaked_secret|idor_data|auth_bypass|rce|sqli|xss|none","chain_opportunity":""}`

func (s *Server) runSemanticFindingVerifier(ctx context.Context, taskID int64, f *db.DBFinding) FindingVerificationResult {
	prov, _ := s.verifierProviderForTask(taskID)
	if prov == nil {
		return FindingVerificationResult{
			Verdict: "inconclusive",
			Reason:  "未配置可用复核 LLM，保留 pending 等待人工确认",
			Stage:   "adversarial_llm",
		}
	}
	vctx, cancel := context.WithTimeout(ctx, findingVerifierTimeout)
	defer cancel()
	vctx = llmrec.WithWorker(vctx, "verifier")
	if taskID > 0 {
		tid := strconv.FormatInt(taskID, 10)
		vctx = llmrec.WithTaskID(vctx, tid)
		if t := s.m.ResolveTask(tid); t != nil && t.Store != nil {
			vctx = llmrec.WithExplorationID(vctx, t.Store.ID())
			vctx = transcript.WithSessionID(vctx, fmt.Sprintf("exp%d-verifier-f%d", t.Store.ID(), f.ID))
		}
	}

	var tools []actool.CoreTool
	if s.m.traffic != nil {
		tools = append(tools, agent.NewVerifyPoCTool(s.newEvidenceVerifier()))
		tools = append(tools, s.m.traffic.Tools()...)
	}
	sess := agentcore.NewSession(agentcore.Options{
		Provider:       prov,
		SystemPrompt:   []string{findingVerifierSystemPrompt},
		PermissionMode: permission.ModeBypass,
		Tools:          tools,
		MaxTurns:       findingVerifierMaxSteps,
		NonStreaming:   true,
	})
	defer sess.Close()

	prompt := s.buildVerifierPrompt(vctx, taskID, f)
	var finalText strings.Builder
	for ev, err := range sess.Prompt(vctx, prompt) {
		if err != nil {
			return FindingVerificationResult{
				Verdict: "inconclusive",
				Reason:  fmt.Sprintf("自动复核调用失败（保留 pending）：%v", err),
				Stage:   "adversarial_llm",
			}
		}
		if ev.Kind == harness.KindToolUse || ev.Kind == harness.KindToolResult {
			// Keep only the final post-tool turn text so earlier reasoning prose
			// (e.g. paths like /api/{id}) cannot pollute verdict JSON extraction.
			finalText.Reset()
			continue
		}
		if ev.Kind == harness.KindText && ev.Text != "" {
			finalText.WriteString(ev.Text)
		}
	}
	return parseVerifierVerdictJSON(finalText.String())
}

func (s *Server) verifierProviderForTask(taskID int64) (llm.Provider, string) {
	if prov, model := s.fastModelProvider(); prov != nil {
		return prov, model
	}
	if taskID > 0 {
		if task := s.m.ResolveTask(strconv.FormatInt(taskID, 10)); task != nil {
			rt := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "worker"}
			if cfg, _, ok := rt.activeProfileConfig(); ok {
				return rt, cfg.Model
			}
		}
	}
	return nil, ""
}

func (s *Server) buildVerifierPrompt(ctx context.Context, taskID int64, f *db.DBFinding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "【待复核漏洞】finding#%d (task#%d)\n", f.ID, taskID)
	fmt.Fprintf(&b, "- 类别：%s | 级别：%s | 名称：%s\n", f.VulnClass, f.Severity, f.Name)
	fmt.Fprintf(&b, "- 摘要：%s\n", truncateUTF8Bytes(f.Summary, 1200))
	fmt.Fprintf(&b, "- 原始证据：\n%s\n", truncateUTF8Bytes(f.Evidence, 3500))
	if ft, err := s.m.pg.GetFindingTraffic(ctx, f.ID); err == nil && ft != nil && len(ft.Bindings) > 0 {
		b.WriteString("\n【已绑定流量 ID】\n")
		for i, item := range ft.Bindings {
			if i >= 8 {
				break
			}
			fmt.Fprintf(&b, "- traffic_id=%s role=%s url=%s status=%d note=%s\n",
				item.Snapshot.SourceTrafficID, item.Role, item.Snapshot.URL, item.Snapshot.Status, truncateUTF8Bytes(item.Note, 160))
		}
	} else {
		b.WriteString("\n【已绑定流量 ID】无（请结合原始证据审慎核验；无确凿证伪依据时输出 inconclusive）\n")
	}
	if taskID > 0 {
		if peers, _, err := s.m.pg.ListFindingsPage(db.FindingFilter{
			TaskID: strconv.FormatInt(taskID, 10),
		}, 1, 30); err == nil && len(peers) > 0 {
			var confirmedLines []string
			for _, p := range peers {
				if p == nil || p.ID == f.ID || p.Status != db.FindingConfirmed {
					continue
				}
				confirmedLines = append(confirmedLines, fmt.Sprintf("- finding#%d [%s/%s] %s", p.ID, p.VulnClass, p.Severity, truncateUTF8Bytes(p.Summary, 140)))
			}
			if len(confirmedLines) > 0 {
				b.WriteString("\n【同任务已确认漏洞（仅用于识别 duplicate 或 chain_opportunity）】\n")
				b.WriteString(strings.Join(confirmedLines, "\n"))
				b.WriteString("\n")
			}
		}
	}
	return b.String()
}

func parseVerifierVerdictJSON(raw string) FindingVerificationResult {
	fallback := FindingVerificationResult{
		Verdict: "inconclusive",
		Reason:  "复核输出未包含有效结构化裁决，保留 pending 等待人工确认",
		Stage:   "adversarial_llm",
	}
	text := strings.TrimSpace(raw)
	if text == "" {
		return fallback
	}
	// Strip optional markdown code fences.
	text = strings.TrimPrefix(text, "```json")
	text = strings.TrimPrefix(text, "```")
	text = strings.TrimSuffix(text, "```")
	text = strings.TrimSpace(text)

	// Extract all balanced JSON object candidates and pick the last valid one
	// carrying a "verdict" field so stray braces like "/api/{id}" in prose never break parsing.
	candidates := extractJSONObjectCandidates(text)
	var (
		res   FindingVerificationResult
		found bool
	)
	for i := len(candidates) - 1; i >= 0; i-- {
		var cand FindingVerificationResult
		if err := json.Unmarshal([]byte(candidates[i]), &cand); err == nil && strings.TrimSpace(cand.Verdict) != "" {
			res = cand
			found = true
			break
		}
	}
	if !found {
		return fallback
	}
	res.Stage = "adversarial_llm"
	res.Verdict = strings.ToLower(strings.TrimSpace(res.Verdict))
	res.Reason = strings.TrimSpace(res.Reason)
	res.Primitive = strings.ToLower(strings.TrimSpace(res.Primitive))
	res.ChainOpportunity = strings.TrimSpace(res.ChainOpportunity)

	switch res.Verdict {
	case db.FindingConfirmed, db.FindingDuplicate, "inconclusive":
		if res.Reason == "" {
			res.Reason = "自动复核完成"
		}
		return res
	case db.FindingFalsePositive:
		// Anti-false-negative guard: never reject a finding without an objective reason.
		if res.Reason == "" {
			return FindingVerificationResult{
				Verdict: "inconclusive",
				Reason:  "模型未提供客观证伪理由，防误杀降级为 inconclusive（保留 pending）",
				Stage:   "adversarial_llm",
			}
		}
		return res
	default:
		return fallback
	}
}

func extractJSONObjectCandidates(s string) []string {
	var out []string
	depth := 0
	start := -1
	inStr := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inStr = false
			}
			continue
		}
		switch ch {
		case '"':
			if depth > 0 {
				inStr = true
			}
		case '{':
			if depth == 0 {
				start = i
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 && start >= 0 {
					out = append(out, s[start:i+1])
					start = -1
				}
			}
		}
	}
	return out
}

func (s *Server) applyFindingVerificationResult(ctx context.Context, taskID int64, f *db.DBFinding, res FindingVerificationResult) error {
	if f == nil {
		return nil
	}
	// Record verification metadata onto the exploration node payload without deleting original evidence.
	if f.NodeID != nil && *f.NodeID > 0 {
		meta := map[string]any{
			"verification_verdict": res.Verdict,
			"verification_reason":  res.Reason,
			"verification_stage":   res.Stage,
			"verified_at":          time.Now().UTC().Format(time.RFC3339),
		}
		if res.Primitive != "" && res.Primitive != "none" {
			meta["primitive"] = res.Primitive
		}
		if res.ChainOpportunity != "" {
			meta["chain_opportunity"] = res.ChainOpportunity
		}
		if res.DuplicateOfFindingID > 0 {
			meta["duplicate_of_finding_id"] = res.DuplicateOfFindingID
		}
		if metaJSON, err := json.Marshal(meta); err == nil {
			if _, err := s.m.pg.ExecContext(ctx, `UPDATE exploration_nodes SET payload = payload || $1::jsonb WHERE id = $2`, string(metaJSON), *f.NodeID); err != nil {
				log.Printf("[finding-verifier] update node#%d metadata: %v", *f.NodeID, err)
			}
		}
	}

	task := s.m.ResolveTask(strconv.FormatInt(taskID, 10))
	emitNote := func(summary, detail string) {
		if task != nil && task.Store != nil && s.engine != nil {
			s.engine.emitActivity(task, db.Activity{
				Worker:  "verifier",
				Kind:    "text",
				Summary: summary,
				Detail:  detail,
			})
		}
	}

	switch res.Verdict {
	case db.FindingConfirmed:
		from, _, applied, _, err := s.m.pg.SetFindingStatusIfPendingWithNotify(ctx, f.ID, db.FindingConfirmed)
		if err != nil {
			return fmt.Errorf("mark finding#%d confirmed: %w", f.ID, err)
		}
		if !applied {
			log.Printf("[finding-verifier] finding#%d status already %q (triaged concurrently), skip confirmed", f.ID, from)
			return nil
		}
		emitNote(fmt.Sprintf("[FindingVerifier] confirmed finding#%d (%s)", f.ID, res.Stage), res.Reason)
		s.enqueueVerifiedFindingReport(f, taskID, task)
		s.distillConfirmedFindingAsync(f, task)
		if res.ChainOpportunity != "" && task != nil {
			dedupKey := fmt.Sprintf("task:%d:finding:%d:prim:%s", taskID, f.ID, res.Primitive)
			if _, loaded := s.verifierHints.LoadOrStore(dedupKey, struct{}{}); !loaded {
				detail := fmt.Sprintf("finding#%d [%s/%s] 已确认（原语=%s），可组合利用线索：%s",
					f.ID, f.VulnClass, f.Severity, res.Primitive, res.ChainOpportunity)
				emitNote(fmt.Sprintf("[FindingVerifier] 发现组合利用机会 -> 通知 Planner (finding#%d)", f.ID), detail)
				task.NotifyVerifierChainHint(dedupKey, detail)
			}
		}
	case db.FindingDuplicate:
		from, _, applied, _, err := s.m.pg.SetFindingStatusIfPendingWithNotify(ctx, f.ID, db.FindingDuplicate)
		if err != nil {
			return fmt.Errorf("mark finding#%d duplicate: %w", f.ID, err)
		}
		if !applied {
			log.Printf("[finding-verifier] finding#%d status already %q (triaged concurrently), skip duplicate", f.ID, from)
			return nil
		}
		emitNote(fmt.Sprintf("[FindingVerifier] duplicate finding#%d -> #%d", f.ID, res.DuplicateOfFindingID), res.Reason)
	case db.FindingFalsePositive:
		from, _, applied, _, err := s.m.pg.SetFindingStatusIfPendingWithNotify(ctx, f.ID, db.FindingFalsePositive)
		if err != nil {
			return fmt.Errorf("mark finding#%d false_positive: %w", f.ID, err)
		}
		if !applied {
			log.Printf("[finding-verifier] finding#%d status already %q (triaged concurrently), skip false_positive", f.ID, from)
			return nil
		}
		detail := fmt.Sprintf("finding#%d [%s/%s] 经自动复核判定为误报（%s）：%s。请勿将其计入达标，可换面继续探索。",
			f.ID, f.VulnClass, f.Severity, res.Stage, res.Reason)
		emitNote(fmt.Sprintf("[FindingVerifier] false_positive finding#%d (%s)", f.ID, res.Stage), detail)
		if task != nil {
			task.NotifyVerifierDisproved(f.ID, detail)
		}
	default:
		emitNote(fmt.Sprintf("[FindingVerifier] inconclusive finding#%d (保留 pending)", f.ID), res.Reason)
	}
	return nil
}

func (s *Server) enqueueVerifiedFindingReport(f *db.DBFinding, taskID int64, task *Task) {
	if f == nil || f.NodeID == nil || *f.NodeID <= 0 || reporterAutoTriggerDisabled() {
		return
	}
	reporter, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil || reporter == nil || !reporter.Enabled {
		return
	}
	var desc, goal string
	if task != nil {
		desc, goal = task.Description, task.Goal
	}
	msg := fmt.Sprintf("%s\n%s\n\n【本次由任务发现 finding 触发】\n独立漏洞 ID=%d；探索节点 ID=%d；类别=[%s/%s] %s",
		verifiedReportMarker, reporterToolCallMessage, f.ID, *f.NodeID, f.VulnClass, f.Severity, f.Summary)
	s.StartTriggeredRun("reporter", fmt.Sprintf("已确认漏洞报告 · finding#%d", f.ID), msg, taskID, true, desc, goal)
}

// distillConfirmedFindingAsync extracts a desensitized, INV-008 compliant
// learned mechanism card into <kbDir>/learned/ at most once per confirmed finding.
func (s *Server) distillConfirmedFindingAsync(f *db.DBFinding, task *Task) {
	if s == nil || s.m == nil || f == nil || f.ID <= 0 {
		return
	}
	if _, loaded := s.distilledFindings.LoadOrStore(f.ID, struct{}{}); loaded {
		return
	}
	fCopy := *f
	workDir := s.m.dir
	var ts *db.ExplorationStore
	if task != nil {
		ts = task.Store
	}
	go func() {
		res, err := agent.DistillConfirmedFindingCard(workDir, ts, &fCopy)
		if err != nil {
			log.Printf("[kb-distill] finding#%d skipped: %v", fCopy.ID, err)
			return
		}
		log.Printf("[kb-distill] distilled confirmed finding#%d -> %s (facts=%d)", fCopy.ID, res.Path, res.FactCount)
	}()
}

func inferPrimitiveFromFinding(f *db.DBFinding) string {
	if f == nil {
		return "none"
	}
	cls := strings.ToLower(strings.TrimSpace(f.VulnClass + " " + f.Name + " " + f.Summary))
	switch {
	case strings.Contains(cls, "rce") || strings.Contains(cls, "command injection") || strings.Contains(cls, "远程代码执行"):
		return "rce"
	case strings.Contains(cls, "ssrf"):
		return "ssrf_internal"
	case strings.Contains(cls, "lfi") || strings.Contains(cls, "path traversal") || strings.Contains(cls, "任意文件读"):
		return "arbitrary_file_read"
	case strings.Contains(cls, "sqli") || strings.Contains(cls, "sql injection") || strings.Contains(cls, "sql注入"):
		return "sqli"
	case strings.Contains(cls, "secret") || strings.Contains(cls, "key leak") || strings.Contains(cls, "凭据") || strings.Contains(cls, "密钥"):
		return "leaked_secret"
	case strings.Contains(cls, "idor") || strings.Contains(cls, "bola") || strings.Contains(cls, "越权"):
		return "idor_data"
	case strings.Contains(cls, "auth") || strings.Contains(cls, "bypass") || strings.Contains(cls, "未授权"):
		return "auth_bypass"
	case strings.Contains(cls, "xss"):
		return "xss"
	default:
		return "none"
	}
}

func (s *Server) inferDeterministicChainOpportunity(taskID int64, f *db.DBFinding, prim string) string {
	if f == nil || taskID <= 0 || prim == "" || prim == "none" {
		return ""
	}
	peers, _, err := s.m.pg.ListFindingsPage(db.FindingFilter{
		TaskID: strconv.FormatInt(taskID, 10),
		Status: db.FindingConfirmed,
	}, 1, 50)
	if err != nil || len(peers) == 0 {
		return ""
	}
	for _, p := range peers {
		if p == nil || p.ID == f.ID {
			continue
		}
		peerPrim := inferPrimitiveFromFinding(p)
		if peerPrim == "none" || peerPrim == prim {
			continue
		}
		if isHighValuePrimitivePair(prim, peerPrim) {
			return fmt.Sprintf("已确认 %s（finding#%d）可与同任务已确认 %s（finding#%d）尝试跨点组合提权/利用", prim, f.ID, peerPrim, p.ID)
		}
	}
	return ""
}

func isHighValuePrimitivePair(a, b string) bool {
	pair := map[string]bool{a: true, b: true}
	switch {
	case pair["leaked_secret"] && (pair["auth_bypass"] || pair["idor_data"] || pair["ssrf_internal"]):
		return true
	case pair["arbitrary_file_read"] && (pair["ssrf_internal"] || pair["auth_bypass"] || pair["leaked_secret"]):
		return true
	case pair["ssrf_internal"] && (pair["idor_data"] || pair["auth_bypass"] || pair["sqli"]):
		return true
	case pair["sqli"] && (pair["auth_bypass"] || pair["arbitrary_file_read"]):
		return true
	case pair["xss"] && (pair["auth_bypass"] || pair["idor_data"]):
		return true
	default:
		return false
	}
}

func (s *Server) newEvidenceVerifier() *evidence.Verifier {
	var tr *traffic.Traffic
	if s != nil && s.m != nil {
		tr = s.m.traffic
	}
	return evidence.NewVerifier(tr, nil)
}

package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"iter"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"zhixu/db"
	"zhixu/intercept"
	"github.com/Autumn-27/norma/llm"
	"modernc.org/sqlite"
)

func TestJevCascadeEscalationPolicy(t *testing.T) {
	cases := []struct {
		name     string
		dec      intercept.Decision
		err      error
		escalate bool
	}{
		{"clear_allow", intercept.Decision{Action: "allow", Confidence: 0.95}, nil, false},
		{"borderline_allow_above_thresh", intercept.Decision{Action: "allow", Confidence: 0.60}, nil, false},
		{"clear_high_conf_deny", intercept.Decision{Action: "deny", Confidence: 0.91}, nil, false},
		{"borderline_deny_below_080", intercept.Decision{Action: "deny", Confidence: 0.65}, nil, true},
		{"ask_low_conf_or_truncated", intercept.Decision{Action: "ask", Confidence: 0.42}, nil, true},
		{"jev_transport_error", intercept.Decision{}, errors.New("connection refused"), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := shouldEscalateJevToSecondary(tc.dec, tc.err)
			if got != tc.escalate {
				t.Fatalf("escalate=%v (reason=%q), want %v", got, reason, tc.escalate)
			}
			if got && reason == "" {
				t.Fatal("expected non-empty escalation reason")
			}
		})
	}
}

func TestJudgeConfigPreservesSecondaryProfileIDWhenOmitted(t *testing.T) {
	judgeConfigSQLiteNow.Do(func() {
		sqlite.MustRegisterDeterministicScalarFunction("now", 0, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) {
			return "2026-01-01 00:00:00", nil
		})
	})
	sqldb, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })
	if _, err := sqldb.Exec(`CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, updated_at TEXT)`); err != nil {
		t.Fatal(err)
	}
	pg := &db.DB{DB: sqldb}
	s := &Server{m: &Manager{pg: pg, interceptor: intercept.New(pg)}}

	// Set secondary_profile_id = 35 explicitly.
	w := httptest.NewRecorder()
	s.interceptSetJudgeConfig(w, httptest.NewRequest("PUT", "/api/intercept/judge",
		strings.NewReader(`{"enabled":true,"profile_id":36,"secondary_profile_id":35,"fail_action":"allow","ask_timeout_action":"deny"}`)))
	if w.Code != 200 || s.m.interceptor.GetJudgeConfig().SecondaryProfileID != 35 {
		t.Fatalf("explicit set failed: status=%d cfg=%+v body=%s", w.Code, s.m.interceptor.GetJudgeConfig(), w.Body.String())
	}

	// Legacy client omits secondary_profile_id -> must preserve 35 instead of zeroing.
	w = httptest.NewRecorder()
	s.interceptSetJudgeConfig(w, httptest.NewRequest("PUT", "/api/intercept/judge",
		strings.NewReader(`{"enabled":true,"profile_id":36,"fail_action":"allow","ask_timeout_action":"deny"}`)))
	if w.Code != 200 || s.m.interceptor.GetJudgeConfig().SecondaryProfileID != 35 {
		t.Fatalf("omitted field wiped secondary_profile_id: status=%d cfg=%+v", w.Code, s.m.interceptor.GetJudgeConfig())
	}

	// Explicit 0 clears secondary_profile_id.
	w = httptest.NewRecorder()
	s.interceptSetJudgeConfig(w, httptest.NewRequest("PUT", "/api/intercept/judge",
		strings.NewReader(`{"enabled":true,"profile_id":36,"secondary_profile_id":0,"fail_action":"allow","ask_timeout_action":"deny"}`)))
	if w.Code != 200 || s.m.interceptor.GetJudgeConfig().SecondaryProfileID != 0 {
		t.Fatalf("explicit clear failed: status=%d cfg=%+v", w.Code, s.m.interceptor.GetJudgeConfig())
	}
	var got intercept.JudgeConfig
	w = httptest.NewRecorder()
	s.interceptGetJudgeConfig(w, httptest.NewRequest("GET", "/api/intercept/judge", nil))
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.SecondaryProfileID != 0 {
		t.Fatalf("GET round-trip failed: err=%v got=%+v", err, got)
	}
}

func TestSecondaryReviewEnvelopeWrapsUserMessage(t *testing.T) {
	p := &reviewCaptureProvider{}
	in := intercept.ReviewInput{
		Version:   5,
		Tool:      "Bash",
		Arguments: json.RawMessage(`{"command":"ls -la"}`),
	}
	prompt := intercept.EffectiveJudgePrompt(intercept.DefaultJudgePrompt)
	reply, err := secondaryReviewCompletion(t.Context(), p, prompt, in)
	if err != nil || intercept.ParseVerdict(reply).Action != "ask" {
		t.Fatalf("unexpected secondary reply=%q err=%v", reply, err)
	}
	if p.request.MaxTokens < 2048 {
		t.Fatalf("MaxTokens=%d, want >=2048", p.request.MaxTokens)
	}
	userText := p.request.Messages[0].Content[0].Text
	if !strings.Contains(userText, "【安全审计裁判任务】") || !strings.Contains(userText, `"tool_name":"Bash"`) || !strings.Contains(userText, `"decision":"allow|ask|deny"`) {
		t.Fatalf("secondary review user message missing judging envelope or payload: %s", userText)
	}
}

type scriptedSecondaryJudgeProv struct {
	text string
	err  error
}

func (p *scriptedSecondaryJudgeProv) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, p.err
}

func (p *scriptedSecondaryJudgeProv) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.err != nil {
			yield(llm.StreamEvent{}, p.err)
			return
		}
		if p.text != "" {
			yield(llm.StreamEvent{Type: llm.SETextDelta, Text: p.text}, nil)
		}
	}
}

func TestMaybeSecondaryLLMReviewFallsBackToHealthyBackupProfile(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated ARTEX_PG_DSN")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	pJev, err := d.SaveProfile(&db.LLMProfile{
		Name: "SecJev-4B", Format: "jev", BaseURL: "http://127.0.0.1:18900",
		Model: "secjev-4b", APIKey: "jev-key", PoolExclude: true,
	})
	if err != nil {
		t.Fatalf("save jev profile: %v", err)
	}
	pSecFail, err := d.SaveProfile(&db.LLMProfile{
		Name: "Primary-Secondary-403", Format: "openai", BaseURL: "http://127.0.0.1:8789/v1",
		Model: "deepseek-v4.1-flash", APIKey: "k1", Priority: 10,
	})
	if err != nil {
		t.Fatalf("save sec1: %v", err)
	}
	pExcluded, err := d.SaveProfile(&db.LLMProfile{
		Name: "Excluded-Aux", Format: "openai", BaseURL: "http://127.0.0.1:8789/v1",
		Model: "aux-model", APIKey: "k2", Priority: 5, PoolExclude: true,
	})
	if err != nil {
		t.Fatalf("save excluded: %v", err)
	}
	pBackupOK, err := d.SaveProfile(&db.LLMProfile{
		Name: "Backup-Healthy", Format: "openai", BaseURL: "http://127.0.0.1:8789/v1",
		Model: "glm-5.4", APIKey: "k3", Priority: 999,
	})
	if err != nil {
		t.Fatalf("save backup: %v", err)
	}
	t.Cleanup(func() {
		for _, pid := range []int64{pJev, pSecFail, pExcluded, pBackupOK} {
			_ = d.DeleteProfile(pid)
		}
	})

	s := &Server{
		m: &Manager{pg: d, interceptor: intercept.New(d)},
		provByProfile: map[int64]*provEntry{
			pSecFail:  {prov: &scriptedSecondaryJudgeProv{err: errors.New("openai: status 403 account restricted")}},
			pExcluded: {prov: &scriptedSecondaryJudgeProv{text: `{"decision":"deny","comment":"实际操作：x；成功后的后果：x；命中规则：D1"}`}},
			pBackupOK: {prov: &scriptedSecondaryJudgeProv{text: `{"decision":"allow","comment":"实际操作：只读探测；成功后的后果：无破坏；命中规则：A1"}`}},
		},
	}

	in := intercept.ReviewInput{Version: 5, Tool: "Bash", Arguments: json.RawMessage(`{"command":"curl https://example.test"}`)}
	dec, ok := s.maybeSecondaryLLMReview(
		t.Context(),
		pJev,
		pSecFail,
		intercept.EffectiveJudgePrompt(intercept.DefaultJudgePrompt),
		in,
		intercept.Decision{Action: "ask", Confidence: 0.41},
		nil,
	)
	if !ok {
		t.Fatal("expected fallback backup profile to recover secondary review")
	}
	if dec.Action != "allow" || dec.ProfileID != pBackupOK {
		t.Fatalf("got decision=%+v, want allow via backup profile #%d", dec, pBackupOK)
	}
	if !strings.Contains(dec.Message, "Jev初筛→LLM二审") || !strings.Contains(dec.Message, "备用#") {
		t.Fatalf("unexpected fallback decision message: %q", dec.Message)
	}
}

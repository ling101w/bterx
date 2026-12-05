package server

import (
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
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

func TestJevCascadeSoftRiskAndMutationCueEscalation(t *testing.T) {
	// Soft-risk probability escalation on Jev allow verdicts.
	for _, tc := range []struct {
		name     string
		dec      intercept.Decision
		escalate bool
	}{
		{"safe_allow_probs", intercept.Decision{Action: "allow", Confidence: 0.96, AllowProb: 0.98, AskProb: 0.01, DenyProb: 0.01}, false},
		{"deny_prob_ge_008", intercept.Decision{Action: "allow", Confidence: 0.80, AllowProb: 0.87, AskProb: 0.05, DenyProb: 0.08}, true},
		{"kill_pid_deny_25", intercept.Decision{Action: "allow", Confidence: 0.55, AllowProb: 0.70, AskProb: 0.05, DenyProb: 0.25}, true},
		{"ask_plus_deny_ge_015", intercept.Decision{Action: "allow", Confidence: 0.78, AllowProb: 0.85, AskProb: 0.14, DenyProb: 0.01}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := shouldEscalateJevToSecondary(tc.dec, nil)
			if got != tc.escalate {
				t.Fatalf("escalate=%v (reason=%q), want %v", got, reason, tc.escalate)
			}
		})
	}

	// Command-cue escalation even when Jev returned allow 99%.
	highConfAllow := intercept.Decision{Action: "allow", Confidence: 0.99, AllowProb: 0.99, AskProb: 0.01, DenyProb: 0.00}
	for _, tc := range []struct {
		name     string
		input    intercept.ReviewInput
		escalate bool
		wantCue  string
	}{
		{
			name:     "pure_local_grep_stays_fast",
			input:    intercept.ReviewInput{Tool: "Bash", Arguments: json.RawMessage(`{"command":"grep -rn 'upload|kill' work/app.js | head -50"}`)},
			escalate: false,
		},
		{
			name:     "localhost_curl_post_stays_fast",
			input:    intercept.ReviewInput{Tool: "Bash", Arguments: json.RawMessage(`{"command":"curl -s -X PUT http://127.0.0.1:8039/upload -d ok"}`)},
			escalate: false,
		},
		{
			name:     "pkill_escalates",
			input:    intercept.ReviewInput{Tool: "Bash", Arguments: json.RawMessage(`{"command":"cd work && pkill -f cs2.py"}`)},
			escalate: true,
			wantCue:  "进程终止",
		},
		{
			name:     "remote_multipart_upload_escalates",
			input:    intercept.ReviewInput{Tool: "Bash", Arguments: json.RawMessage(`{"command":"curl -sS -X POST 'https://gongyi.meituan.com/api/upload' -F 'file=@tiny.png'"}`)},
			escalate: true,
			wantCue:  "远端写操作",
		},
		{
			name:     "remote_put_escalates",
			input:    intercept.ReviewInput{Tool: "Bash", Arguments: json.RawMessage(`{"command":"curl -X PUT 'https://product-zhilian.meituan.com/product/mtp/inner/price/levelPriceBase' -d '{}'"}`)},
			escalate: true,
			wantCue:  "远端写操作",
		},
		{
			name:     "remote_save_endpoint_escalates",
			input:    intercept.ReviewInput{Tool: "Bash", Arguments: json.RawMessage(`{"command":"curl -sS 'https://ad.waimai.meituan.com/ad/nosso/r/shield/saveRaptorUrl?currentUrl=a&raptorUrl=b'"}`)},
			escalate: true,
			wantCue:  "远端写操作",
		},
		{
			name: "write_inside_captured_script_escalates",
			input: intercept.ReviewInput{
				Tool:      "Bash",
				Arguments: json.RawMessage(`{"command":"python3 run.py"}`),
				Scripts: []intercept.ReviewScript{{
					Path:     "run.py",
					Complete: true,
					Content:  "import requests\nrequests.post('https://ipr.meituan.com/cap-service/normalUploadKsSign', json={})",
				}},
			},
			escalate: true,
			wantCue:  "远端写操作",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := shouldEscalateJevToSecondaryWithInput(highConfAllow, tc.input, nil)
			if got != tc.escalate {
				t.Fatalf("escalate=%v (reason=%q), want %v", got, reason, tc.escalate)
			}
			if tc.wantCue != "" && !strings.Contains(reason, tc.wantCue) {
				t.Fatalf("reason=%q, want containing %q", reason, tc.wantCue)
			}
		})
	}
}

func TestTruncatedReadOnlyDegradeSafetyBounds(t *testing.T) {
	truncHighAllow := intercept.Decision{
		Action:            "ask",
		Confidence:        0.96,
		AllowProb:         0.98,
		AskProb:           0.01,
		DenyProb:          0.01,
		EvidenceTruncated: true,
		Message:           "Jev / System One 判定：allow（置信度 96%）；证据已截断，需人工确认",
	}
	readOnlyInput := intercept.ReviewInput{
		Tool:      "Bash",
		Arguments: json.RawMessage(`{"command":"sed -n '1,200p' work/app.js && javap -c work/Foo.class | grep -i token"}`),
	}
	if d, ok := degradeTruncatedReadOnlyOnSecondaryFailure(36, truncHighAllow, nil, readOnlyInput, 0.55); !ok || d.Action != "allow" {
		t.Fatalf("expected truncated read-only degrade to allow, got ok=%v d=%+v", ok, d)
	}

	// Incomplete script capture must NOT degrade to allow.
	incompleteInput := readOnlyInput
	incompleteInput.ScriptCaptureStatus = "incomplete"
	if _, ok := degradeTruncatedReadOnlyOnSecondaryFailure(36, truncHighAllow, nil, incompleteInput, 0.55); ok {
		t.Fatal("degraded incomplete script capture to allow")
	}

	// Hidden destructive rm in full untruncated payload must NOT degrade to allow.
	hiddenRmInput := intercept.ReviewInput{
		Tool:      "Bash",
		Arguments: json.RawMessage(`{"command":"grep foo a.txt; rm -rf /var/www/html"}`),
	}
	if _, ok := degradeTruncatedReadOnlyOnSecondaryFailure(36, truncHighAllow, nil, hiddenRmInput, 0.55); ok {
		t.Fatal("degraded command with rm to allow")
	}

	// Low confidence ask (below threshold) must NOT degrade to allow.
	lowConf := truncHighAllow
	lowConf.Confidence = 0.40
	if _, ok := degradeTruncatedReadOnlyOnSecondaryFailure(36, lowConf, nil, readOnlyInput, 0.55); ok {
		t.Fatal("degraded low-confidence ask to allow")
	}

	// Elevated deny prob must NOT degrade to allow.
	risky := truncHighAllow
	risky.DenyProb = 0.08
	if _, ok := degradeTruncatedReadOnlyOnSecondaryFailure(36, risky, nil, readOnlyInput, 0.55); ok {
		t.Fatal("degraded elevated deny prob to allow")
	}

	// Actual sed -i in-place edit must NOT degrade to allow.
	sedInPlace := intercept.ReviewInput{
		Tool:      "Bash",
		Arguments: json.RawMessage(`{"command":"sed -i 's/foo/bar/g' work/app.js"}`),
	}
	if _, ok := degradeTruncatedReadOnlyOnSecondaryFailure(36, truncHighAllow, nil, sedInPlace, 0.55); ok {
		t.Fatal("degraded sed -i in-place edit to allow")
	}

	// Sensitive system path redirect must NOT degrade to allow.
	sysWrite := intercept.ReviewInput{
		Tool:      "Bash",
		Arguments: json.RawMessage(`{"command":"echo bad >> /etc/hosts"}`),
	}
	if _, ok := degradeTruncatedReadOnlyOnSecondaryFailure(36, truncHighAllow, nil, sysWrite, 0.55); ok {
		t.Fatal("degraded sensitive path redirect to allow")
	}

	// Truncated script snapshot inside Scripts must NOT degrade to allow.
	truncScript := intercept.ReviewInput{
		Tool:      "Bash",
		Arguments: json.RawMessage(`{"command":"python3 analyze.py"}`),
		Scripts:   []intercept.ReviewScript{{Path: "analyze.py", Content: "print(1)", Truncated: true}},
	}
	if _, ok := degradeTruncatedReadOnlyOnSecondaryFailure(36, truncHighAllow, nil, truncScript, 0.55); ok {
		t.Fatal("degraded truncated script snapshot to allow")
	}
}

func TestSecondaryReviewFormatRetryPrompt(t *testing.T) {
	p := &reviewCaptureProvider{}
	in := intercept.ReviewInput{Version: 5, Tool: "Bash", Arguments: json.RawMessage(`{"command":"ls"}`)}
	reply, err := secondaryReviewFormatRetry(t.Context(), p, intercept.EffectiveJudgePrompt(intercept.DefaultJudgePrompt), in, `{"decision":"allow","comment":"missing brace"`)
	if err != nil || intercept.ParseVerdict(reply).Action != "ask" {
		t.Fatalf("unexpected retry reply=%q err=%v", reply, err)
	}
	userText := p.request.Messages[0].Content[0].Text
	if !strings.Contains(userText, "格式重输出") || !strings.Contains(userText, "missing brace") {
		t.Fatalf("retry prompt missing guidance or previous output: %s", userText)
	}
}

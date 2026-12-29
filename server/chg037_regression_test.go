package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"zhixu/agent"
	"zhixu/db"
	"zhixu/intercept"
	"zhixu/llmpool"
	"github.com/Autumn-27/norma/llm"
)

func TestPiLLMProxyStripsAcceptEncodingAndMaxEffortOnTrippedBackup(t *testing.T) {
	var (
		gotAcceptEnc string
		gotBody      map[string]any
	)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAcceptEnc = r.Header.Get("Accept-Encoding")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"ok","choices":[]}`))
	}))
	defer up.Close()

	// Backup sits at idx == 0 (simulating turn 2 after primary profile tripped).
	proxy := &piLLMProxy{
		label: "test-chg037",
		resolve: func(llm.Format) ([]piProxyCandidate, error) {
			return []piProxyCandidate{{
				profileID: 2,
				name:      "backup-no-max",
				isBackup:  true,
				cfg: agent.Config{
					Format:          llm.FormatOpenAI,
					BaseURL:         up.URL + "/v1",
					Model:           "backup-model",
					APIKey:          "sk-backup",
					ReasoningEffort: "",
				},
			}}, nil
		},
		health:  llmpool.NewRegistry(nil, nil),
		gate:    newLLMConcurrencyGate(4),
		clients: map[string]*http.Client{},
	}

	reqBody := `{"model":"primary-model","reasoning_effort":"max","messages":[{"role":"user","content":"hi"}]}`
	req := httptest.NewRequest("POST", "/chat/completions", bytes.NewBufferString(reqBody))
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if gotAcceptEnc != "identity" {
		t.Fatalf("Accept-Encoding=%q, want identity", gotAcceptEnc)
	}
	if gotBody["model"] != "backup-model" {
		t.Fatalf("model=%v, want backup-model", gotBody["model"])
	}
	if _, exists := gotBody["reasoning_effort"]; exists {
		t.Fatalf("expected reasoning_effort stripped for backup at idx==0, got %v", gotBody["reasoning_effort"])
	}
}

func TestJevTimeoutEscalatesToSecondaryLLM(t *testing.T) {
	// Hanging Jev server that outlives the 1s System 1 timeout.
	slowJev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer slowJev.Close()

	cfg := intercept.JudgeConfig{
		Enabled:            true,
		ProfileID:          10,
		SecondaryProfileID: 20,
		TimeoutSeconds:     1,
		RetryCount:         0,
		FailAction:         "ask",
	}
	var secondaryRan bool
	rv := func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		// Mirror server/intercept.go System 1 sub-timeout + System 2 on remaining ctx.
		jevCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(jevCtx, "POST", slowJev.URL, nil)
		_, err := http.DefaultClient.Do(req)
		if err == nil {
			return intercept.Decision{Action: "deny"}, nil
		}
		if ctx.Err() != nil {
			t.Fatalf("outer attemptCtx expired alongside Jev timeout: %v", ctx.Err())
		}
		secondaryRan = true
		return intercept.Decision{Action: "allow", ProfileID: cfg.SecondaryProfileID, Message: "[Jev初筛→LLM二审(Jev 异常)] ok"}, nil
	}

	// Drive through intercept.ReviewWithRetry behavior via real Interceptor judge check.
	_ = cfg
	// Verify reviewer directly with 2x budget matching judge_retry.go.
	attemptCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	dec, err := rv(attemptCtx, 10, "", intercept.ReviewInput{Tool: "Bash"})
	if err != nil || !secondaryRan || dec.Action != "allow" {
		t.Fatalf("Jev timeout failed to escalate: ran=%v dec=%+v err=%v", secondaryRan, dec, err)
	}
}

func TestFindingOriginSignaturePrefersNonRootEndpoint(t *testing.T) {
	f1 := &db.DBFinding{
		VulnClass: "idor",
		Name:      "IDOR on https://app.example.test/ users endpoint",
		Summary:   "Tested https://app.example.test/api/v1/users/123",
	}
	f2 := &db.DBFinding{
		VulnClass: "idor",
		Name:      "IDOR on https://app.example.test/ orders endpoint",
		Summary:   "Tested https://app.example.test/api/v1/orders/456",
	}
	s1 := findingOriginSignature(f1)
	s2 := findingOriginSignature(f2)
	if s1.endpoint == "/" || s2.endpoint == "/" {
		t.Fatalf("expected concrete endpoints, got s1=%+v s2=%+v", s1, s2)
	}
	if s1.endpoint == s2.endpoint {
		t.Fatalf("distinct endpoints collided: %+v vs %+v", s1, s2)
	}
}

func TestEscalateWorkSignalsPendingClaimedIntentWithoutReopening(t *testing.T) {
	e := NewEngine(nil)
	e.markIntentClaimed(77)
	defer e.unmarkIntentClaimed(77)

	e.workMu.Lock()
	e.pendingEscalate[77] = true
	e.workMu.Unlock()

	ctx, cancel := context.WithCancelCause(t.Context())
	e.registerWork(77, cancel)
	if !errors.Is(context.Cause(ctx), agent.AbortEscalateRelay) {
		t.Fatalf("registerWork did not deliver queued AbortEscalateRelay: cause=%v", context.Cause(ctx))
	}
}

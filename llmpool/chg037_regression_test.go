package llmpool

import (
	"context"
	"errors"
	"iter"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
)

type fixedCompleteErrProvider struct {
	err error
}

func (p *fixedCompleteErrProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, p.err
}

func (p *fixedCompleteErrProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, p.err)
	}
}

func TestPoolCompleteDoesNotClearCircuitBreakerOnNonFailoverError(t *testing.T) {
	reg := NewRegistry(nil, nil)
	longUntil := time.Now().Add(24 * time.Hour)
	reg.TripUntil(1, `status 429 {"error":{"code":"1310"}}`, true, longUntil)
	if !reg.IsOpen(1) {
		t.Fatal("expected profile 1 breaker open")
	}

	// Non-failover errors (context.DeadlineExceeded / HTTP 400) must NOT wipe the 24h breaker.
	for _, errCase := range []error{context.DeadlineExceeded, errors.New("status 400: invalid_request_error")} {
		p := New([]*Member{{ID: 1, Name: "glm", Model: "glm-5.4", Prov: &fixedCompleteErrProvider{err: errCase}}}, reg)
		_, _, _, err := p.Complete(t.Context(), llm.CompletionRequest{})
		if err == nil {
			t.Fatalf("expected error for %v", errCase)
		}
		st := reg.Get(1)
		if !st.Open() || time.Until(st.OpenUntil) < 23*time.Hour {
			t.Fatalf("Pool.Complete wiped active breaker on %v: state=%+v", errCase, st)
		}
	}
}

func TestTripUntilNeverShrinksLongerActiveCooldown(t *testing.T) {
	reg := NewRegistry(nil, nil)
	longUntil := time.Now().Add(24 * time.Hour)
	reg.TripUntil(1, "quota reset tomorrow", true, longUntil)

	// Subsequent failure without a reset timestamp (e.g. sibling 502) must preserve the 24h window.
	reg.TripUntil(1, "status 502 bad gateway", true, time.Time{})
	st := reg.Get(1)
	if time.Until(st.OpenUntil) < 23*time.Hour+50*time.Minute {
		t.Fatalf("TripUntil shrank existing 24h cooldown to %v", time.Until(st.OpenUntil))
	}
}

func TestTrimErrPreservesValidUTF8(t *testing.T) {
	err := errors.New(strings.Repeat("中文错误信息\x00", 80))
	got := trimErr(err)
	if !utf8.ValidString(got) {
		t.Fatalf("trimErr produced invalid UTF-8: %q", got)
	}
	if strings.ContainsRune(got, '\x00') {
		t.Fatalf("trimErr kept NUL byte")
	}
}

package evidence

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

type stubOOBLookup struct {
	nonces map[string]string
}

func (s *stubOOBLookup) HasNonce(_ context.Context, nonce string) (bool, string, error) {
	if d, ok := s.nonces[nonce]; ok {
		return true, d, nil
	}
	return false, "nonce not observed in callback log", nil
}

var fixtureExchangeSeq atomic.Int64

func recordFixtureFlow(t *testing.T, tr *traffic.Traffic, rawURL, method string, status int, reqHdrs, respHdrs map[string]string, respBody []byte) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprintf("ex-%d", fixtureExchangeSeq.Add(1))
	ct := "application/json"
	if v, ok := respHdrs["Content-Type"]; ok {
		ct = v
	}
	var reqHead strings.Builder
	reqHead.WriteString(fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\n", method, u.RequestURI(), u.Host))
	for k, v := range reqHdrs {
		reqHead.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
	}
	var respHead strings.Builder
	respHead.WriteString(fmt.Sprintf("HTTP/1.1 %d OK\r\nContent-Type: %s\r\n", status, ct))
	for k, v := range respHdrs {
		if strings.EqualFold(k, "Content-Type") {
			continue
		}
		respHead.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
	}
	if _, err := tr.DB().Exec(
		`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		id, time.Now().Unix(), u.Host, method, u.Path, rawURL, status, ct, 0, len(respBody), "",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(
		`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob) VALUES(?,?,?,NULL,?,?,NULL)`,
		id, reqHead.String(), []byte{}, respHead.String(), respBody,
	); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestVerifierIDORTripletTruePositiveAndFalsePositives(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	base := recordFixtureFlow(t, tr, "https://shop.corp.test/api/orders/1001", "GET", 200,
		map[string]string{"Authorization": "Bearer tokA"}, nil,
		[]byte(`{"order_id":1001,"owner_email":"victim@corp.test"}`))
	atk := recordFixtureFlow(t, tr, "https://shop.corp.test/api/orders/1001", "GET", 200,
		map[string]string{"Authorization": "Bearer tokB"}, nil,
		[]byte(`{"order_id":1001,"owner_email":"victim@corp.test"}`))
	neg := recordFixtureFlow(t, tr, "https://shop.corp.test/api/orders/99999999", "GET", 404,
		map[string]string{"Authorization": "Bearer tokB"}, nil,
		[]byte(`{"error":"not found"}`))

	v := NewVerifier(tr, nil, nil)
	okVerdict := v.Verify(context.Background(), VerifySpec{
		Mode:            VerifyModeIDORTriplet,
		BaselineID:      base,
		AttackID:        atk,
		NegCtrlID:       neg,
		ExpectedPattern: "victim@corp.test",
	})
	if okVerdict.Status != VerdictVerifiedByCode || !okVerdict.Passed {
		t.Fatalf("expected valid IDOR triplet verified_by_code, got %+v", okVerdict)
	}

	// False positive 1: same credentials for baseline and attack -> MUST reject.
	sameCredAtk := recordFixtureFlow(t, tr, "https://shop.corp.test/api/orders/1001", "GET", 200,
		map[string]string{"Authorization": "Bearer tokA"}, nil,
		[]byte(`{"order_id":1001,"owner_email":"victim@corp.test"}`))
	rejSame := v.Verify(context.Background(), VerifySpec{
		Mode: VerifyModeIDORTriplet, BaselineID: base, AttackID: sameCredAtk, NegCtrlID: neg,
	})
	if rejSame.Status != VerdictDeterministicReject {
		t.Fatalf("same-credential IDOR must be rejected, got %+v", rejSame)
	}

	// False positive 2: SPA 200 shell returned identically for attack & neg_ctrl -> MUST reject.
	spaAtk := recordFixtureFlow(t, tr, "https://shop.corp.test/api/orders/1001", "GET", 200,
		map[string]string{"Authorization": "Bearer tokB"},
		map[string]string{"Content-Type": "text/html"},
		[]byte(`<!DOCTYPE html><html><body><div id="root"></div></body></html>`))
	spaNeg := recordFixtureFlow(t, tr, "https://shop.corp.test/api/orders/99999999", "GET", 200,
		map[string]string{"Authorization": "Bearer tokB"},
		map[string]string{"Content-Type": "text/html"},
		[]byte(`<!DOCTYPE html><html><body><div id="root"></div></body></html>`))
	rejSPA := v.Verify(context.Background(), VerifySpec{
		Mode: VerifyModeIDORTriplet, BaselineID: base, AttackID: spaAtk, NegCtrlID: spaNeg,
	})
	if rejSPA.Status != VerdictDeterministicReject {
		t.Fatalf("SPA 200 shell must be rejected, got %+v", rejSPA)
	}
}

func TestVerifierCORSRedirectSecretAndOOB(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	oob := &stubOOBLookup{nonces: map[string]string{"bterx9988aabbcc": "DNS A query from 10.0.0.5"}}
	v := NewVerifier(tr, nil, oob)

	// CORS true positive vs wildcard+credentials false positive.
	corsOK := recordFixtureFlow(t, tr, "https://api.corp.test/me", "GET", 200,
		map[string]string{"Origin": "https://evil.example"},
		map[string]string{"Access-Control-Allow-Origin": "https://evil.example", "Access-Control-Allow-Credentials": "true"},
		[]byte(`{"user":"alice"}`))
	if got := v.Verify(context.Background(), VerifySpec{Mode: VerifyModeCORS, AttackID: corsOK}); got.Status != VerdictVerifiedByCode {
		t.Fatalf("expected CORS verified_by_code, got %+v", got)
	}
	corsWild := recordFixtureFlow(t, tr, "https://api.corp.test/me", "GET", 200,
		map[string]string{"Origin": "https://evil.example"},
		map[string]string{"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"},
		[]byte(`{"user":"alice"}`))
	if got := v.Verify(context.Background(), VerifySpec{Mode: VerifyModeCORS, AttackID: corsWild}); got.Status != VerdictDeterministicReject {
		t.Fatalf("wildcard CORS + credentials must be rejected, got %+v", got)
	}

	// Open Redirect true positive vs path-prefix illusion.
	redirOK := recordFixtureFlow(t, tr, "https://sso.corp.test/go?next=https://evil.example", "GET", 302,
		nil, map[string]string{"Location": "https://evil.example/phish"}, []byte("moved"))
	if got := v.Verify(context.Background(), VerifySpec{Mode: VerifyModeOpenRedirect, AttackID: redirOK, ExpectedHost: "evil.example"}); got.Status != VerdictVerifiedByCode {
		t.Fatalf("expected Open Redirect verified_by_code, got %+v", got)
	}
	redirFake := recordFixtureFlow(t, tr, "https://sso.corp.test/go", "GET", 302,
		nil, map[string]string{"Location": "/https://evil.example/phish"}, []byte("moved"))
	if got := v.Verify(context.Background(), VerifySpec{Mode: VerifyModeOpenRedirect, AttackID: redirFake, ExpectedHost: "evil.example"}); got.Status != VerdictDeterministicReject {
		t.Fatalf("path-prefix redirect illusion must be rejected, got %+v", got)
	}

	// Secret Leak true positive vs placeholder rejection.
	secOK := recordFixtureFlow(t, tr, "https://app.corp.test/bundle.js", "GET", 200,
		nil, map[string]string{"Content-Type": "application/javascript"}, []byte(`const key = "AKIA9876543210ABCDEF";`))
	if got := v.Verify(context.Background(), VerifySpec{Mode: VerifyModeSecretLeak, AttackID: secOK}); got.Status != VerdictVerifiedByCode {
		t.Fatalf("expected real AKIA secret verified_by_code, got %+v", got)
	}
	secFake := recordFixtureFlow(t, tr, "https://app.corp.test/docs.js", "GET", 200,
		nil, map[string]string{"Content-Type": "application/javascript"}, []byte(`const key = "AKIAIOSFODNN7EXAMPLE";`))
	if got := v.Verify(context.Background(), VerifySpec{Mode: VerifyModeSecretLeak, AttackID: secFake}); got.Status != VerdictDeterministicReject {
		t.Fatalf("placeholder EXAMPLE key must be rejected, got %+v", got)
	}

	// OOB Nonce hit vs miss.
	if got := v.Verify(context.Background(), VerifySpec{Mode: VerifyModeOOBNonce, OOBNonce: "bterx9988aabbcc"}); got.Status != VerdictVerifiedByCode {
		t.Fatalf("expected observed OOB nonce verified_by_code, got %+v", got)
	}
	if got := v.Verify(context.Background(), VerifySpec{Mode: VerifyModeOOBNonce, OOBNonce: "unseen99887766"}); got.Status != VerdictDeterministicReject {
		t.Fatalf("unseen OOB nonce must be rejected, got %+v", got)
	}

	// InferTrafficWitnessSpec infers IDOR triplet automatically.
	inferred := InferTrafficWitnessSpec("IDOR / BOLA", []db.TrafficRef{
		{TrafficID: "b1", Role: "baseline"},
		{TrafficID: "p1", Role: "proof"},
		{TrafficID: "v1", Role: "verification"},
	})
	if inferred == nil || inferred.Mode != VerifyModeIDORTriplet || inferred.NegCtrlID != "v1" {
		t.Fatalf("unexpected inferred spec: %+v", inferred)
	}
}

func TestVerifierReplayBooleanAndTimeBlind(t *testing.T) {
	var driftToggle atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		switch r.URL.Path {
		case "/replay":
			if q == "pos" {
				_, _ = w.Write([]byte("result: bterx_canary_94721"))
			} else {
				_, _ = w.Write([]byte("result: normal_page"))
			}
		case "/static":
			// Echoes canary even on negative control -> MUST reject.
			_, _ = w.Write([]byte("static bterx_canary_94721"))
		case "/bool":
			if q == "1=1" {
				_, _ = w.Write([]byte(`{"found":true,"rows":[1,2,3]}`))
			} else {
				_, _ = w.Write([]byte(`{"found":false,"rows":[]}`))
			}
		case "/bool-drift":
			// LB drift alternates response regardless of query -> MUST reject.
			if driftToggle.Add(1)%2 == 0 {
				_, _ = w.Write([]byte(`{"node":"A"}`))
			} else {
				_, _ = w.Write([]byte(`{"node":"B"}`))
			}
		case "/time":
			if q == "sleep" {
				time.Sleep(120 * time.Millisecond)
			}
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()

	v := NewVerifier(nil, srv.Client(), nil)

	// 1. Clean HTTP Replay + Negative Control.
	if got := v.Verify(context.Background(), VerifySpec{
		Mode:        VerifyModeHTTPReplay,
		Canary:      "bterx_canary_94721",
		PositiveReq: &ReplayHTTPRequest{URL: srv.URL + "/replay?q=pos"},
		NegativeReq: &ReplayHTTPRequest{URL: srv.URL + "/replay?q=neg"},
	}); got.Status != VerdictVerifiedByCode {
		t.Fatalf("expected http_replay verified_by_code, got %+v", got)
	}
	if got := v.Verify(context.Background(), VerifySpec{
		Mode:        VerifyModeHTTPReplay,
		Canary:      "bterx_canary_94721",
		PositiveReq: &ReplayHTTPRequest{URL: srv.URL + "/static?q=pos"},
		NegativeReq: &ReplayHTTPRequest{URL: srv.URL + "/static?q=neg"},
	}); got.Status != VerdictDeterministicReject {
		t.Fatalf("static page matching negative control must reject, got %+v", got)
	}

	// 2. Boolean Blind (3 alternating rounds) + LB drift negative test.
	if got := v.Verify(context.Background(), VerifySpec{
		Mode:          VerifyModeBooleanBlind,
		BooleanRounds: 3,
		PositiveReq:   &ReplayHTTPRequest{URL: srv.URL + "/bool?q=1=1"},
		NegativeReq:   &ReplayHTTPRequest{URL: srv.URL + "/bool?q=1=2"},
	}); got.Status != VerdictVerifiedByCode {
		t.Fatalf("expected boolean_blind verified_by_code, got %+v", got)
	}
	if got := v.Verify(context.Background(), VerifySpec{
		Mode:          VerifyModeBooleanBlind,
		BooleanRounds: 3,
		PositiveReq:   &ReplayHTTPRequest{URL: srv.URL + "/bool-drift?q=1=1"},
		NegativeReq:   &ReplayHTTPRequest{URL: srv.URL + "/bool-drift?q=1=2"},
	}); got.Status != VerdictDeterministicReject {
		t.Fatalf("LB drift boolean_blind must reject, got %+v", got)
	}

	// 3. Time Blind median separation (5 rounds, 80ms threshold in unit test).
	if got := v.Verify(context.Background(), VerifySpec{
		Mode:             VerifyModeTimeBlind,
		TimingRounds:     5,
		TimingMinDeltaMs: 80,
		PositiveReq:      &ReplayHTTPRequest{URL: srv.URL + "/time?q=sleep"},
		NegativeReq:      &ReplayHTTPRequest{URL: srv.URL + "/time?q=fast"},
	}); got.Status != VerdictVerifiedByCode {
		t.Fatalf("expected time_blind verified_by_code, got %+v", got)
	}
	if got := v.Verify(context.Background(), VerifySpec{
		Mode:             VerifyModeTimeBlind,
		TimingRounds:     3,
		TimingMinDeltaMs: 80,
		PositiveReq:      &ReplayHTTPRequest{URL: srv.URL + "/time?q=fast"},
		NegativeReq:      &ReplayHTTPRequest{URL: srv.URL + "/time?q=fast"},
	}); got.Status != VerdictDeterministicReject {
		t.Fatalf("non-delayed time_blind must reject, got %+v", got)
	}
	_ = fmt.Sprint("ok")
}

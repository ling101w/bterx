package traffic

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/vault"
)

func TestProxyControlHeadersInjectSignHarvestAndRedactBeforeFTS(t *testing.T) {
	var (
		gotMu      sync.Mutex
		gotAuth    string
		gotCookie  string
		gotSign    string
		gotCtrlID  string
		gotCtrlMut string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		gotSign = r.Header.Get("X-Test-Sign")
		gotCtrlID = r.Header.Get(vault.HeaderIdentity)
		gotCtrlMut = r.Header.Get(vault.HeaderMutator)
		gotMu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "rotated_cookie", Value: "rotated_secret_8888", Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"order":42}`))
	}))
	defer upstream.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("find free port: %v", err)
	}
	proxyAddr := ln.Addr().String()
	_ = ln.Close()

	tr, err := Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatalf("Open traffic: %v", err)
	}
	defer tr.Close()
	go func() { _ = tr.Start() }()

	// Wait until proxy TCP port accepts connections.
	deadline := time.Now().Add(3 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		if c, derr := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond); derr == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("proxy failed to listen on %s", proxyAddr)
	}

	u, _ := url.Parse(upstream.URL)
	jar := &vault.SessionJar{}
	jar.SetHeader("Authorization", "Bearer vaulted_live_secret_7777", u.Hostname())
	_ = jar.ImportCookieString("sid=cookie_secret_6666", upstream.URL)

	mut := &vault.RequestMutator{
		ID:            "sign1",
		Mode:          vault.MutatorModeDeclarative,
		Algorithm:     "hmac_sha256",
		OutputHeader:  "X-Test-Sign",
		PrimarySecret: "mutator_secret_5555",
	}

	var savedMu sync.Mutex
	savedJar := jar
	tr.SetProxyTransformHook(&ProxyTransformHook{
		ResolveIdentity: func(id string) (*vault.SessionJar, error) {
			if id == "user_a" {
				savedMu.Lock()
				defer savedMu.Unlock()
				return savedJar, nil
			}
			return nil, nil
		},
		ResolveMutator: func(id string) (*vault.RequestMutator, error) {
			if id == "sign1" {
				return mut, nil
			}
			return nil, nil
		},
		SaveIdentity: func(id string, updated *vault.SessionJar) {
			savedMu.Lock()
			savedJar = updated
			savedMu.Unlock()
		},
	})

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/api/order/42", nil)
	req.Header.Set(vault.HeaderIdentity, "user_a")
	req.Header.Set(vault.HeaderMutator, "sign1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxy request failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	gotMu.Lock()
	if gotAuth != "Bearer vaulted_live_secret_7777" {
		t.Fatalf("upstream Authorization = %q", gotAuth)
	}
	if !strings.Contains(gotCookie, "sid=cookie_secret_6666") {
		t.Fatalf("upstream Cookie = %q", gotCookie)
	}
	if len(gotSign) != 64 {
		t.Fatalf("upstream X-Test-Sign = %q", gotSign)
	}
	if gotCtrlID != "" || gotCtrlMut != "" {
		t.Fatalf("control headers leaked upstream: id=%q mut=%q", gotCtrlID, gotCtrlMut)
	}
	gotMu.Unlock()

	// Verify Set-Cookie rotated into savedJar.
	time.Sleep(50 * time.Millisecond)
	savedMu.Lock()
	foundRotated := false
	for _, c := range savedJar.Cookies {
		if c.Name == "rotated_cookie" && c.Value == "rotated_secret_8888" {
			foundRotated = true
		}
	}
	savedMu.Unlock()
	if !foundRotated {
		t.Fatalf("expected rotated_cookie to be auto-ingested into sealed jar")
	}

	// Verify vaulted secrets are REDACTED before archiving & FTS indexing.
	var storedHead string
	if err := tr.DB().QueryRow(`SELECT req_head FROM exchange_bodies LIMIT 1`).Scan(&storedHead); err != nil {
		t.Fatalf("query exchange_bodies: %v", err)
	}
	if strings.Contains(storedHead, "vaulted_live_secret_7777") || strings.Contains(storedHead, "cookie_secret_6666") {
		t.Fatalf("vault secret leaked into stored req_head: %s", storedHead)
	}
	if !strings.Contains(storedHead, "[REDACTED:sha256:") {
		t.Fatalf("expected redaction marker in stored req_head: %s", storedHead)
	}
}

func TestStructuralJSONDiffAndActiveIdentityDiff(t *testing.T) {
	left := []byte(`{"id":1,"owner":"alice","trace_id":"aaaa1111bbbb2222cccc3333","ts":1700000001,"secret":"x"}`)
	right := []byte(`{"id":1,"owner":"alice","trace_id":"zzzz9999yyyy8888xxxx7777","ts":1700000099,"secret":"x"}`)
	diff, ok := CompareJSONStructurally(left, right, nil)
	if !ok || !diff.StructurallyIdentical {
		t.Fatalf("expected volatile trace_id/ts differences to be denoised as structurally identical, got %+v", diff)
	}
	if len(diff.VolatileFields) != 2 {
		t.Fatalf("expected 2 volatile fields flagged, got %+v", diff.VolatileFields)
	}

	// Active multi-identity diff test.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Header.Get("Authorization") {
		case "Bearer token_a":
			_ = json.NewEncoder(w).Encode(map[string]any{"user": "alice", "balance": 100, "ts": time.Now().UnixNano()})
		case "Bearer token_b":
			_ = json.NewEncoder(w).Encode(map[string]any{"user": "alice", "balance": 100, "ts": time.Now().UnixNano() + 9})
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":401,"msg":"unauthorized"}`))
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	jarA := &vault.SessionJar{}
	jarA.SetHeader("Authorization", "Bearer token_a", u.Hostname())
	jarB := &vault.SessionJar{}
	jarB.SetHeader("Authorization", "Bearer token_b", u.Hostname())

	rep, err := RunActiveIdentityDiff(context.Background(), srv.Client(), ActiveIdentityProbeRequest{
		Method:     http.MethodGet,
		URL:        srv.URL + "/api/profile",
		Identities: []string{"user_a", "user_b", "anonymous"},
	}, func(ctxID string) (*vault.SessionJar, error) {
		if ctxID == "user_a" {
			return jarA, nil
		}
		return jarB, nil
	})
	if err != nil {
		t.Fatalf("RunActiveIdentityDiff: %v", err)
	}
	if len(rep.Results) != 3 {
		t.Fatalf("want 3 results, got %d", len(rep.Results))
	}
	if rep.Results[1].BodyChanged || rep.Results[1].LooksLikeShell {
		t.Fatalf("user_b received identical data (only ts differed) — should report BodyChanged=false, LooksLikeShell=false: %+v", rep.Results[1])
	}
	if !rep.Results[2].LooksLikeShell || rep.Results[2].StatusCode != 401 {
		t.Fatalf("anonymous should be detected as 401/shell: %+v", rep.Results[2])
	}
}

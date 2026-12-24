package traffic

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestValidateProxyURL(t *testing.T) {
	ok := []string{
		"http://127.0.0.1:8080",
		"https://proxy.example.com:3128",
		"socks5://10.0.0.1:1080",
		"socks5://user:pass@10.0.0.1:1080",
	}
	for _, raw := range ok {
		if _, err := ValidateProxyURL(raw); err != nil {
			t.Errorf("ValidateProxyURL(%q) unexpected error: %v", raw, err)
		}
	}
	bad := []string{
		"127.0.0.1:8080",         // no scheme
		"ftp://host:21",          // unsupported scheme
		"http://",                // no host
		"socks4://10.0.0.1:1080", // unsupported scheme
	}
	for _, raw := range bad {
		if _, err := ValidateProxyURL(raw); err == nil {
			t.Errorf("ValidateProxyURL(%q) expected error, got nil", raw)
		}
	}
}

func TestSetUpstreamProxyStoreClear(t *testing.T) {
	tr := &Traffic{}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("initial upstream = %v, want nil", got)
	}
	if err := tr.SetUpstreamProxy("socks5://user:pass@10.0.0.1:1080"); err != nil {
		t.Fatalf("SetUpstreamProxy: %v", err)
	}
	u := tr.upstream.Load()
	if u == nil || u.Scheme != "socks5" || u.Host != "10.0.0.1:1080" {
		t.Fatalf("stored upstream = %v, want socks5://10.0.0.1:1080", u)
	}
	if pw, _ := u.User.Password(); u.User.Username() != "user" || pw != "pass" {
		t.Fatalf("stored upstream lost credentials: %v", u)
	}
	// Empty clears back to direct.
	if err := tr.SetUpstreamProxy("  "); err != nil {
		t.Fatalf("SetUpstreamProxy(clear): %v", err)
	}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("after clear upstream = %v, want nil", got)
	}
	// Invalid value is rejected and does not mutate current state.
	if err := tr.SetUpstreamProxy("nope://x"); err == nil {
		t.Fatal("SetUpstreamProxy(invalid) expected error")
	}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("invalid set mutated upstream to %v, want nil", got)
	}
}

func TestProxyAddr(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		// Bare :port means "bind all interfaces" — the legacy default. The URL
		// agents consume must still point at loopback so they reach the local proxy.
		{":8788", "http://127.0.0.1:8788"},
		// Explicit loopback — the current default since #129 (open proxy exposure).
		{"127.0.0.1:8788", "http://127.0.0.1:8788"},
		// Explicit all-interface bind is still supported (remote capture via SSH).
		{"0.0.0.0:8788", "http://0.0.0.0:8788"},
	}
	for _, c := range cases {
		got := (&Traffic{addr: c.addr}).ProxyAddr()
		if got != c.want {
			t.Errorf("ProxyAddr(%q) = %q, want %q", c.addr, got, c.want)
		}
	}
}

func TestDirectProxyAddrAndBypassUpstreamWithRecording(t *testing.T) {
	if got := DirectProxyAddr("http://127.0.0.1:8788"); got != "http://direct:direct@127.0.0.1:8788" {
		t.Fatalf("DirectProxyAddr = %q, want http://direct:direct@127.0.0.1:8788", got)
	}

	var receivedProxyAuth string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedProxyAuth = r.Header.Get("Proxy-Authorization")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "direct-captured-body")
	}))
	defer target.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	defer tr.Close()

	// Point global upstream at an unreachable local port so any request NOT
	// using direct@ fails to reach target.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()
	if err := tr.SetUpstreamProxy("http://" + deadAddr); err != nil {
		t.Fatalf("SetUpstreamProxy: %v", err)
	}

	go func() { _ = tr.Start() }()
	// Wait briefly for listener to accept connections.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c, derr := net.DialTimeout("tcp", addr, 50*time.Millisecond); derr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 1. Default proxy URL goes through the dead upstream -> fails / 502.
	normalURL, _ := url.Parse(tr.ProxyAddr())
	normalClient := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(normalURL)},
	}
	if resp, err := normalClient.Get(target.URL + "/via-upstream"); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("expected normal request through dead upstream to fail, got 200")
		}
	}

	// 2. direct@ proxy URL dials target directly, strips Proxy-Authorization, AND records the flow!
	directURL, _ := url.Parse(DirectProxyAddr(tr.ProxyAddr()))
	directClient := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(directURL)},
	}
	resp, err := directClient.Get(target.URL + "/via-direct-capture")
	if err != nil {
		t.Fatalf("direct capture GET failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "direct-captured-body" {
		t.Fatalf("unexpected direct capture response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if receivedProxyAuth != "" {
		t.Fatalf("direct@ Proxy-Authorization leaked to target: %q", receivedProxyAuth)
	}

	// Wait briefly for async SQLite recording.
	targetURL, _ := url.Parse(target.URL)
	var found bool
	for i := 0; i < 20; i++ {
		rows, err := tr.Search(targetURL.Hostname(), 0, 10)
		if err == nil {
			for _, r := range rows {
				if r.URL == target.URL+"/via-direct-capture" && r.Status == http.StatusOK {
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !found {
		t.Fatalf("expected direct-captured request to be recorded in traffic index for host %s", targetURL.Hostname())
	}

	// 3. Also verify HTTPS CONNECT via direct@ bypasses the dead upstream AND records via MITM.
	var tlsProxyAuth string
	tlsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tlsProxyAuth = r.Header.Get("Proxy-Authorization")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "direct-tls-captured-body")
	}))
	defer tlsTarget.Close()

	directTLSClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(directURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	tlsResp, err := directTLSClient.Get(tlsTarget.URL + "/via-direct-tls")
	if err != nil {
		t.Fatalf("direct capture HTTPS GET failed: %v", err)
	}
	defer tlsResp.Body.Close()
	tlsBody, _ := io.ReadAll(tlsResp.Body)
	if tlsResp.StatusCode != http.StatusOK || string(tlsBody) != "direct-tls-captured-body" {
		t.Fatalf("unexpected direct HTTPS response: status=%d body=%q", tlsResp.StatusCode, string(tlsBody))
	}
	if tlsProxyAuth != "" {
		t.Fatalf("direct@ Proxy-Authorization leaked to HTTPS target: %q", tlsProxyAuth)
	}
	tlsURL, _ := url.Parse(tlsTarget.URL)
	var foundTLS bool
	for i := 0; i < 20; i++ {
		rows, err := tr.Search(tlsURL.Hostname(), 0, 20)
		if err == nil {
			for _, r := range rows {
				if r.URL == tlsTarget.URL+"/via-direct-tls" && r.Status == http.StatusOK {
					foundTLS = true
					break
				}
			}
			if foundTLS {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !foundTLS {
		t.Fatalf("expected direct-captured HTTPS request to be recorded in traffic index")
	}
}

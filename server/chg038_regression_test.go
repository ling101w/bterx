package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTestEgressProxyDoesNotStarveGlobalProxyWhenDirectHangs(t *testing.T) {
	s := &Server{
		m: &Manager{
			globalProxy: "http://proxy.test:8080",
		},
		proxyProbe: func(ctx context.Context, proxyAddr, _ string, _ []string, _ time.Duration) egressProbeResult {
			if proxyAddr == "" {
				// Simulate firewalled direct path hanging until its bounded sub-context expires.
				select {
				case <-ctx.Done():
					return egressProbeResult{OK: false, Error: ctx.Err().Error()}
				case <-time.After(30 * time.Second):
					return egressProbeResult{OK: false, Error: "timeout"}
				}
			}
			// Global proxy succeeds immediately.
			return egressProbeResult{OK: true, ExitIP: "1.2.3.4", Via: "http", LatencyMS: 25}
		},
	}

	req := httptest.NewRequest("POST", "/api/settings/proxy/test", strings.NewReader(`{"global_proxy":"http://proxy.test:8080"}`))
	// Bound outer request to 16s: direct sub-ctx (12s) expires cleanly while global finishes in 25ms.
	ctx, cancel := context.WithTimeout(t.Context(), 16*time.Second)
	defer cancel()
	w := httptest.NewRecorder()
	s.testEgressProxy(w, req.WithContext(ctx))

	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var rep egressReport
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatalf("decode egressReport: %v", err)
	}
	var gotGlobal *egressCheck
	for i := range rep.Checks {
		if rep.Checks[i].Key == "global" {
			gotGlobal = &rep.Checks[i]
		}
	}
	if gotGlobal == nil || !gotGlobal.Result.OK || gotGlobal.Result.ExitIP != "1.2.3.4" {
		t.Fatalf("expected global proxy check OK=true ExitIP=1.2.3.4, got %+v", rep.Checks)
	}
}

package connectors

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFileImportersHARBurpPostmanBBOT(t *testing.T) {
	// 1. HAR
	har := `{"log":{"entries":[{"request":{"method":"POST","url":"https://api.example.com/v1/orders","headers":[{"name":"Content-Type","value":"application/json"}],"postData":{"text":"{\"id\":1}"}},"response":{"status":200,"content":{"text":"{\"ok\":true}"}}}]}}`
	res, err := ParseFile("har", []byte(har), nil)
	if err != nil || len(res.Exchanges) != 1 || !res.Exchanges[0].ImportedOnly {
		t.Fatalf("HAR parse failed: err=%v res=%+v", err, res)
	}

	// 2. Burp XML
	reqB64 := base64.StdEncoding.EncodeToString([]byte("GET /admin HTTP/1.1\r\nHost: a.test\r\n\r\n"))
	burp := `<items><item><url>https://a.test/admin</url><host>a.test</host><port>443</port><method>GET</method><status>200</status><request base64="true">` + reqB64 + `</request><response base64="false">OK</response></item></items>`
	bres, err := ParseFile("burp_xml", []byte(burp), nil)
	if err != nil || len(bres.Exchanges) != 1 || !strings.Contains(bres.Exchanges[0].ReqBody, "GET /admin") {
		t.Fatalf("Burp XML parse failed: err=%v res=%+v", err, bres)
	}

	// 3. Postman v2.1
	pm := `{"item":[{"name":"Orders","item":[{"name":"List","request":{"method":"GET","url":{"raw":"https://api.example.com/v1/orders"}}}]}]}`
	pres, err := ParseFile("postman", []byte(pm), nil)
	if err != nil || len(pres.Assets) != 1 {
		t.Fatalf("Postman parse failed: err=%v res=%+v", err, pres)
	}

	// 4. BBOT JSONL (verifying external finding rows are skipped, not auto-promoted)
	bbot := "{\"type\":\"DNS_NAME\",\"data\":\"sub.example.com\"}\n{\"type\":\"FINDING\",\"data\":\"SQLi\"}\n"
	bbRes, err := ParseFile("bbot", []byte(bbot), nil)
	if err != nil || len(bbRes.Assets) != 1 || bbRes.SkippedExternalFinding != 1 {
		t.Fatalf("BBOT parse failed: err=%v res=%+v", err, bbRes)
	}
}

func TestOnlineConnectorFOFAAndDispatchGuardAntiReplay(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/info/my") {
			_ = json.NewEncoder(w).Encode(map[string]any{"fcoin": 42})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":   false,
			"results": [][]string{{"https://a.example.com", "1.2.3.4", "443", "https", "Portal", "example.com"}},
		})
	}))
	defer srv.Close()

	cfg := OnlineQueryConfig{ConnectorID: "fofa", BaseURL: srv.URL, Email: "a@b.c", Key: "k", Query: `domain="example.com"`}
	st := VerifyConnectivity(context.Background(), srv.Client(), cfg)
	if st.Status != "verified" || st.QuotaRemaining == nil || *st.QuotaRemaining != 42 {
		t.Fatalf("unexpected verify status: %+v", st)
	}

	guard := NewDispatchGuard()
	res, err := QueryOnline(context.Background(), srv.Client(), guard, "idem-1", cfg)
	if err != nil || len(res.Assets) != 1 || res.Assets[0].IP != "1.2.3.4" {
		t.Fatalf("QueryOnline failed: err=%v res=%+v", err, res)
	}

	// Simulate an interrupted dispatched external query -> must refuse blind replay.
	guard.MarkUnknown("idem-stuck")
	if _, err := QueryOnline(context.Background(), srv.Client(), guard, "idem-stuck", cfg); err == nil || !strings.Contains(err.Error(), "external_outcome_unknown") {
		t.Fatalf("expected external_outcome_unknown anti-replay error, got %v", err)
	}
}

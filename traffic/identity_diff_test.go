package traffic

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func recordTestFlow(t *testing.T, tr *Traffic, seen map[string]bool, host, method, path string, status int, reqHdrs, respHdrs map[string]string, reqBody, respBody []byte) string {
	t.Helper()
	f := newFlow(host, method, path, reqBody, respBody, func(fl *mproxy.Flow) {
		fl.Response.StatusCode = status
		for k, v := range reqHdrs {
			fl.Request.Header.Set(k, v)
		}
		for k, v := range respHdrs {
			fl.Response.Header.Set(k, v)
		}
	})
	tr.record(f)
	rows, err := tr.query(host, "", "", 0, 20)
	if err != nil || len(rows) == 0 {
		t.Fatalf("expected recorded flow for %s, err=%v rows=%d", host, err, len(rows))
	}
	for _, r := range rows {
		if !seen[r.ID] {
			seen[r.ID] = true
			return r.ID
		}
	}
	t.Fatalf("no newly recorded flow found for %s (total=%d)", host, len(rows))
	return ""
}

func TestDiffIdentityAndTriplet(t *testing.T) {
	tr, err := Open(t.TempDir(), ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	seen := map[string]bool{}
	baseID := recordTestFlow(t, tr, seen, "api.corp.test", "GET", "/v1/orders/1001", 200,
		map[string]string{"Authorization": "Bearer userA"},
		map[string]string{"Content-Type": "application/json"},
		nil, []byte(`{"order_id":1001,"owner":"alice@corp.test","amount":9900}`))
	atkID := recordTestFlow(t, tr, seen, "api.corp.test", "GET", "/v1/orders/1001", 200,
		map[string]string{"Authorization": "Bearer userB"},
		map[string]string{"Content-Type": "application/json"},
		nil, []byte(`{"amount":9900,"order_id":1001,"owner":"alice@corp.test"}`))
	negID := recordTestFlow(t, tr, seen, "api.corp.test", "GET", "/v1/orders/999999999", 404,
		map[string]string{"Authorization": "Bearer userB"},
		map[string]string{"Content-Type": "application/json"},
		nil, []byte(`{"error":"order not found"}`))

	diff, err := tr.DiffIdentity(context.Background(), baseID, atkID)
	if err != nil {
		t.Fatalf("DiffIdentity: %v", err)
	}
	if !diff.RequestMatches || diff.Credentials != "different" || diff.BodyEqual == nil || !*diff.BodyEqual {
		t.Fatalf("unexpected diff: %+v", diff)
	}

	tri, err := tr.DiffIdentityTriplet(context.Background(), baseID, atkID, negID)
	if err != nil {
		t.Fatalf("DiffIdentityTriplet: %v", err)
	}
	if tri.AttackLooksLikeShell {
		t.Fatalf("valid JSON order misclassified as shell: %+v", tri)
	}
	if tri.NegCtrlMatchesAttack == nil || *tri.NegCtrlMatchesAttack {
		t.Fatalf("expected neg_ctrl to differ from attack: %+v", tri)
	}

	// Tool call round-trip must expose diff_identity cleanly.
	var diffToolFound bool
	for _, tl := range tr.Tools() {
		if tl.Name() == "diff_identity" {
			diffToolFound = true
			res, err := tl.Call(context.Background(), json.RawMessage(`{"baseline_id":"`+baseID+`","comparison_id":"`+atkID+`"}`), nil)
			if err != nil || res.IsError {
				t.Fatalf("diff_identity tool failed: err=%v res=%+v", err, res)
			}
			var decoded IdentityDiff
			if err := json.Unmarshal([]byte(res.Flatten()), &decoded); err != nil || decoded.Credentials != "different" {
				t.Fatalf("unexpected diff_identity output: %s err=%v", res.Flatten(), err)
			}
		}
	}
	if !diffToolFound {
		t.Fatal("diff_identity missing from Traffic.Tools()")
	}
}

func TestLooksLikeLoginOrSPAShell(t *testing.T) {
	if !LooksLikeLoginOrSPAShell(200, "text/html", nil, []byte(`<!DOCTYPE html><html><body><div id="root"></div></body></html>`)) {
		t.Fatal("expected SPA root HTML shell detected")
	}
	if !LooksLikeLoginOrSPAShell(200, "application/json", nil, []byte(`{"code":401,"msg":"未登录，请先登录","data":null}`)) {
		t.Fatal("expected soft-200 JSON auth error detected")
	}
	if !LooksLikeLoginOrSPAShell(http.StatusFound, "text/html", []HeaderPair{{Name: "Location", Value: "/login?next=/admin"}}, []byte("redirecting")) {
		t.Fatal("expected 302 login redirect detected")
	}
	if LooksLikeLoginOrSPAShell(200, "application/json", nil, []byte(`{"code":0,"data":{"email":"alice@corp.test"}}`)) {
		t.Fatal("legitimate 200 JSON business payload wrongly flagged as shell")
	}
}

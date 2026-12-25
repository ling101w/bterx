package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestDetectSameOriginFindingHintCrossLanguageSameHostEndpoint(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("dedup test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	es := d.Exploration(task.ExplorationID)
	ts := NewToolSet(es, "work#1")
	ts.SetTaskID(task.ID)

	f1, err := es.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: task.ID, ExplorationID: es.ID(),
		VulnClass: "hardcoded-credentials-broken-access-control",
		Name:      "Hardcoded OAuth client_credential",
		Severity:  "high",
		Summary:   "api.target.example hardcoded client_credential leaks business data",
		Evidence:  "POST https://api.target.example:8080/v1/Token/GetToken returns access_token; POST /v1/User/GetDataPermission returns records",
		Worker:    "work#4",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Parallel worker reports same host + relative endpoint with Chinese vulnclass (no IPv4).
	// Run repeatedly to guarantee deterministic signal extraction (no /host bogus endpoint).
	for i := 0; i < 10; i++ {
		hint := ts.detectSameOriginFindingHint(
			f1.NodeID+100,
			"认证绕过/越权(IDOR)",
			"硬编码 appKey 换取 API Token 越权读取数据",
			"POST https://api.target.example:8080 v1/Token/GetToken 换取 token 后越权调用 v1/User/GetDataPermission",
		)
		if !strings.Contains(hint, "api.target.example") || !strings.Contains(hint, "/v1/token/gettoken") || strings.Contains(hint, "/api.target.example") {
			t.Fatalf("expected deterministic cross-language same-host+endpoint dedup hint (iter %d), got: %q", i, hint)
		}
	}

	// Unrelated host + unrelated endpoint must NOT trigger false dedup hint.
	clean := ts.detectSameOriginFindingHint(
		f1.NodeID+200,
		"sql_injection",
		"other.example.org search SQLi",
		"GET https://other.example.org/orders/search?q=1'",
	)
	if clean != "" {
		t.Fatalf("expected no dedup hint for unrelated host/endpoint, got: %q", clean)
	}
}

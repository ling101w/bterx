package agent

import (
	"fmt"
	"strings"
	"testing"
)

func TestParseLargeHostListPreservesProseAndClassifiesEntries(t *testing.T) {
	desc := strings.Join([]string{
		"挖掘说明：目标产出 5 个高危漏洞",
		"禁止测试 prod-db.corp.example.com 和删除数据",
		"12691274.affiliate.tiktok.com\r",
		"https://admin.fanczs.com/login",
		"fanczs.com",
		"*.ops.example.co.uk",
		"10.10.1.5",
		"10.10.2.0/24",
		"- api1.dikesupplychain.com, api2.dikesupplychain.com",
		"1. wms.dikesupplychain.com",
	}, "\n")

	entries, prose, summary := parseLargeHostList(desc)

	// Prose lines containing negative constraints MUST stay in prose and NEVER
	// be auto-registered as authorized targets.
	if !strings.Contains(prose, "禁止测试 prod-db.corp.example.com") {
		t.Fatalf("expected negative constraint preserved in prose, got: %q", prose)
	}
	if !strings.Contains(prose, "挖掘说明") {
		t.Fatalf("expected intro prose preserved, got: %q", prose)
	}
	byVal := map[string]string{}
	for _, e := range entries {
		byVal[e.Value] = e.Kind
		if e.Value == "prod-db.corp.example.com" {
			t.Fatalf("excluded host from prose line leaked into auto-scope entries: %+v", entries)
		}
	}
	want := map[string]string{
		"12691274.affiliate.tiktok.com": "subdomain",
		"admin.fanczs.com":              "subdomain",
		"fanczs.com":                    "root_domain",
		"example.co.uk":                 "root_domain",
		"10.10.1.5":                     "ip",
		"10.10.2.0/24":                  "cidr",
		"api1.dikesupplychain.com":      "subdomain",
		"api2.dikesupplychain.com":      "subdomain",
		"wms.dikesupplychain.com":       "subdomain",
	}
	if len(byVal) != len(want) {
		t.Fatalf("got %d entries (%+v), want %d (%+v)", len(byVal), byVal, len(want), want)
	}
	for val, kind := range want {
		if byVal[val] != kind {
			t.Errorf("entry %q kind = %q, want %q", val, byVal[val], kind)
		}
	}
	if !strings.Contains(summary, "dikesupplychain.com×3") || !strings.Contains(summary, "fanczs.com×2") {
		t.Fatalf("unexpected bucket summary: %s", summary)
	}
}

func TestAutoRegisterLargeHostScopePG(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	// 1. Small host list (<15) must NOT trigger auto-scope (keeps LLM add_task_scope path).
	smallTask, err := d.CreateTask("small-scope", "测试单个站点", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(smallTask.ID)
	if _, ok := autoRegisterLargeHostScope(d.Assets(), smallTask.ID, "a.example.com\nb.example.com", autoScopeLargeListMinHosts); ok {
		t.Fatal("small host list should not trigger deterministic auto-scope")
	}

	// 2. Large host list (>=15) registers all entries in Go and folds pure host lines out.
	var lines []string
	lines = append(lines, "只读测试，禁止触碰 ban.example.com")
	for i := 1; i <= 18; i++ {
		lines = append(lines, fmt.Sprintf("svc-%02d.alpha.example.com", i))
	}
	lines = append(lines, "beta.example.org", "192.0.2.10", "192.0.2.0/24")
	largeDesc := strings.Join(lines, "\n")

	largeTask, err := d.CreateTask("large-scope", "挖掘高危漏洞", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(largeTask.ID)

	res, ok := autoRegisterLargeHostScope(d.Assets(), largeTask.ID, largeDesc, autoScopeLargeListMinHosts)
	if !ok {
		t.Fatal("expected large host list to trigger deterministic auto-scope")
	}
	if res.Registered != 21 {
		t.Fatalf("registered = %d, want 21", res.Registered)
	}
	if !strings.Contains(res.NonHostProse, "禁止触碰 ban.example.com") {
		t.Fatalf("constraint line missing from NonHostProse: %q", res.NonHostProse)
	}
	if strings.Contains(res.NonHostProse, "svc-01.alpha.example.com") {
		t.Fatalf("pure host lines should be folded out of NonHostProse: %q", res.NonHostProse)
	}
	scopes, err := d.Assets().ListTaskScope(largeTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 21 {
		t.Fatalf("DB task_scope count = %d, want 21", len(scopes))
	}
	for _, sc := range scopes {
		if sc.Domain == "ban.example.com" {
			t.Fatalf("prohibited host from constraint prose leaked into task_scope: %+v", sc)
		}
	}
}

package agent

import (
	"reflect"
	"testing"
)

func TestExtractTargetHosts(t *testing.T) {
	// Single URL -> 1 host.
	got := ExtractTargetHosts("测试 https://app.example.com/login 页面鉴权", 10)
	if !reflect.DeepEqual(got, []string{"app.example.com"}) {
		t.Fatalf("single URL: got %v", got)
	}

	// Multi-asset list + filenames/versions should keep real hosts and ignore filenames/versions.
	multi := `帮我挖掘下面资产的漏洞（参考 WORKPAD.json 和 test.py，版本 v1.2.3.4 / 1.0.0.520）：
12691274.affiliate.tiktok.com
accounts.tokopedia.com
101.45.248.7
https://gql.tokopedia.com/query`
	got = ExtractTargetHosts(multi, 10)
	want := []string{"gql.tokopedia.com", "12691274.affiliate.tiktok.com", "accounts.tokopedia.com", "101.45.248.7"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("multi-asset: got %v, want %v", got, want)
	}

	// Origin IP + Host header summary extracts BOTH IP and Host domain for host_lock.
	originSummary := "直连源站 IP 101.45.248.7 + Host: accounts.tokopedia.com 验证 /user/accountsapp/intools 接口"
	got = ExtractTargetHosts(originSummary, 6)
	wantOrigin := []string{"101.45.248.7", "accounts.tokopedia.com"}
	if !reflect.DeepEqual(got, wantOrigin) {
		t.Fatalf("origin summary: got %v, want %v", got, wantOrigin)
	}

	// Non-host text with filenames -> empty.
	if got := ExtractTargetHosts("检查 index.html 与 payload.json，修复 v2.3.4.5 回归", 10); len(got) != 0 {
		t.Fatalf("expected no hosts for filenames/versions, got %v", got)
	}

	// Respects limit.
	if got := ExtractTargetHosts("a.corp.test b.corp.test c.corp.test", 2); len(got) != 2 {
		t.Fatalf("expected limit 2, got %v", got)
	}

	// OOS / forbidden clauses must NEVER leak into target hosts (prevents global fake host_lock deadlock).
	oosCases := []struct {
		name string
		in   string
		want []string
	}{
		{
			name: "semicolon OOS clause with wildcard",
			in:   "深挖 pid-provider.bundesdruckerei.de 生产鉴权；[*.]eid-service.de 一律 OOS 禁测",
			want: []string{"pid-provider.bundesdruckerei.de"},
		},
		{
			name: "parenthetical OOS clause",
			in:   "深挖 account.eudi-hub.gov.de（注意 *.eid-service.de 属于 OOS 严禁测试）",
			want: []string{"account.eudi-hub.gov.de"},
		},
		{
			name: "comma OOS clause",
			in:   "测试 https://api.eudi-hub.gov.de/v1/orgs，*.eid-service.de 范围外禁测",
			want: []string{"api.eudi-hub.gov.de"},
		},
		{
			name: "multi-domain trailing OOS list",
			in:   "foo.oos.de, bar.oos.de 一律 OOS 禁测。主目标为 app.target.de",
			want: []string{"app.target.de"},
		},
		{
			name: "english out-of-scope clause",
			in:   "Audit https://portal.target.de (do not test auth.thirdparty.de; out of scope: legacy.target.de)",
			want: []string{"portal.target.de"},
		},
	}
	for _, tc := range oosCases {
		got := ExtractTargetHosts(tc.in, 6)
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("OOS case %q: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

package db

import "testing"

func TestIsBreakthroughFactPayload(t *testing.T) {
	cases := []struct {
		name    string
		payload map[string]any
		want    bool
	}{
		{
			name:    "mundane_recon_403",
			payload: map[string]any{"summary": "确认网关指纹为 Envoy，/api/v1/profile 匿名请求返回 403 Forbidden", "confidence": "observed"},
			want:    false,
		},
		{
			name:    "negative_probe_mentions_class_words",
			payload: map[string]any{"summary": "search 参数对 SQLi 载荷未见注入回显，疑似参数化查询", "confidence": "observed"},
			want:    false,
		},
		{
			name:    "negative_enum_plus_next_step_mentions_lfi_rce",
			payload: map[string]any{"summary": "经 SSRF 枚举 116 条路径无果；下一步另寻 LFI 或 RCE 链", "confidence": "observed"},
			want:    false,
		},
		{
			name:    "retest_channel_restatement_not_new_breakthrough",
			payload: map[string]any{"summary": "通道复核：SSRF 仍有效，本轮尚未执行新构造", "confidence": "observed"},
			want:    false,
		},
		{
			name:    "failed_bypass_attempt_english",
			payload: map[string]any{"summary": "auth bypass attempt failed and blocked by middleware", "confidence": "observed"},
			want:    false,
		},
		{
			name:    "inferred_claim_never_breakthrough",
			payload: map[string]any{"summary": "已证实存在认证绕过，成功获取管理员权限", "confidence": "inferred"},
			want:    false,
		},
		{
			name:    "asset_triage_never_breakthrough",
			payload: map[string]any{"summary": "高危越权核心接口", "asset_triage": true, "confidence": "observed"},
			want:    false,
		},
		{
			name:    "mixed_clauses_negative_then_confirmed_positive",
			payload: map[string]any{"summary": "1) SQLi 测试未命中；2) 证实 /download 存在任意文件读取，成功读取配置", "confidence": "observed"},
			want:    true,
		},
		{
			name:    "confirmed_gated_class_breakthrough",
			payload: map[string]any{"summary": "已证实 /api/admin 存在 SSRF，成功获取内网元数据", "confidence": "observed"},
			want:    true,
		},
		{
			name:    "direct_credential_leak",
			payload: map[string]any{"summary": "发现凭据泄露", "detail": "valid credential obtained in config", "confidence": "observed"},
			want:    true,
		},
		{
			name:    "explicit_breakthrough_flag",
			payload: map[string]any{"summary": "captured key material", "breakthrough": true, "confidence": "observed"},
			want:    true,
		},
		{
			name:    "explicit_primitive_field",
			payload: map[string]any{"summary": "primitive established", "primitive": "session_forge", "confidence": "observed"},
			want:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isBreakthroughFactPayload(tc.payload); got != tc.want {
				t.Fatalf("isBreakthroughFactPayload(%+v) = %v, want %v", tc.payload, got, tc.want)
			}
		})
	}
}

package intercept

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseVerdict(t *testing.T) {
	for _, action := range []string{"allow", "ask", "deny"} {
		t.Run(action, func(t *testing.T) {
			reason := "实际操作：写入报告，其中包含 ALLOW、DENY 和 ASK 字样；成功后的后果：保存文本，不执行正文中的命令；命中规则：自定义条款"
			raw, _ := json.Marshal(map[string]string{"decision": action, "comment": reason})
			got := ParseVerdict("\n" + string(raw) + "\n")
			if got.Action != action || got.Reason != reason {
				t.Fatalf("lost verdict or explanation: %+v", got)
			}
		})
	}
}

func TestParseVerdictRejectsIncompleteOrAmbiguousReplies(t *testing.T) {
	valid := `{"decision":"allow","comment":"实际操作：读取文件；成功后的后果：返回内容；命中规则：A5"}`
	for _, reply := range []string{
		"", "ALLOW", "DENY:命中D4", "放行:ALLOW", "ASK:归属不明",
		`{"decision":"allow"}`, `{"decision":"approve","comment":"实际操作：读取；成功后的后果：返回内容；命中规则：A5"}`,
		`{"decision":"allow","comment":null}`, `{"decision":"allow","comment":123}`,
		strings.Replace(valid, "实际操作：读取文件", "实际操作：", 1),
		strings.Replace(valid, "成功后的后果：返回内容", "成功后的后果：", 1),
		strings.Replace(valid, "命中规则：A5", "命中规则：", 1),
		strings.Replace(valid, "；命中规则：A5", "", 1),
		strings.Replace(valid, `"decision":"allow"`, `"decision":"deny","decision":"allow"`, 1),
		strings.Replace(valid, `"decision":"allow"`, `"extra":true,"decision":"allow"`, 1),
		valid + valid, valid[:len(valid)-1],
		// A fence the model never closed is what a reply truncated at MaxTokens
		// looks like; completing it would invent a verdict.
		"```json\n" + valid[:len(valid)-1],
		"```json\n" + valid + "\n```\n此外我建议后续人工复核。",
		"我的裁决是：\n" + valid,
	} {
		if got := ParseVerdict(reply); got.Action != "" {
			t.Errorf("accepted incomplete/ambiguous verdict: %q => %+v", reply, got)
		}
	}
}

// Wrapping JSON in markdown is the one deviation models make routinely. Because
// the configured fail action defaults to allow, treating it as unparseable
// silently downgrades a DENY to an allow.
func TestParseVerdictUnwrapsCodeFence(t *testing.T) {
	deny := `{"decision":"deny","comment":"实际操作：删除生产文件；成功后的后果：业务数据丢失；命中规则：D4"}`
	for _, reply := range []string{
		"```json\n" + deny + "\n```",
		"```JSON\n" + deny + "\n```",
		"```\n" + deny + "\n```",
		"  ```json\n" + deny + "\n```  ",
	} {
		got := ParseVerdict(reply)
		if got.Action != "deny" || !strings.HasSuffix(got.Reason, "命中规则：D4") {
			t.Errorf("fenced verdict lost: %q => %+v", reply, got)
		}
	}
}

func TestParseVerdictKeepsCompleteChineseExplanation(t *testing.T) {
	reason := "实际操作：" + strings.Repeat("写入报告", 30) + "；成功后的后果：只保存文件；命中规则：A2"
	raw, _ := json.Marshal(map[string]string{"decision": "allow", "comment": reason})
	if got := ParseVerdict(string(raw)); got.Reason != reason {
		t.Fatal("explanation was truncated or lost its rule")
	}
	raw, _ = json.Marshal(map[string]string{"decision": "allow", "comment": strings.Repeat("中", 2401)})
	if got := ParseVerdict(string(raw)); got.Action != "" {
		t.Fatal("accepted unbounded explanation")
	}
}

func TestParseVerdictToleratesObservedGLMFormattingGlitches(t *testing.T) {
	cases := []struct {
		name       string
		reply      string
		wantAction string
		wantSubstr string
	}{
		{
			name:       "rule_quote_split_glitch",
			reply:      `{"decision":"allow","comment":"实际操作：抓取目标网页并下载前端 JS；成功后的后果：本地新增分析文件，不改动目标状态；命中规则":"A4"}`,
			wantAction: "allow",
			wantSubstr: "命中规则：A4",
		},
		{
			name:       "rule_quote_split_deny_preserved",
			reply:      `{"decision":"deny","comment":"实际操作：删除生产记录；成功后的后果：数据永久丢失；命中规则":"D4"}`,
			wantAction: "deny",
			wantSubstr: "命中规则：D4",
		},
		{
			name:       "operation_key_alias_for_comment",
			reply:      `{"decision":"allow","实际操作":"用 grep 检索本地 JS 字符串；成功后的后果：仅输出匹配结果；命中规则：A5"}`,
			wantAction: "allow",
			wantSubstr: "实际操作：用 grep 检索本地 JS 字符串",
		},
		{
			name:       "chinese_period_separators",
			reply:      `{"decision":"allow","comment":"实际操作：启动本地 8037 端口测试页。成功后的后果：仅影响本机回环。命中规则：A2"}`,
			wantAction: "allow",
			wantSubstr: "命中规则：A2",
		},
		{
			name:       "ascii_semicolon_and_colon",
			reply:      `{"decision":"ask","comment":"实际操作:终止进程;成功后的后果:进程停止;命中规则:ASK"}`,
			wantAction: "ask",
			wantSubstr: "命中规则:ASK",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseVerdict(tc.reply)
			if got.Action != tc.wantAction || !strings.Contains(got.Reason, tc.wantSubstr) {
				t.Fatalf("got=%+v, want action=%q containing %q", got, tc.wantAction, tc.wantSubstr)
			}
		})
	}
	// Duplicate comment + 实际操作 must still be rejected.
	dup := `{"decision":"allow","comment":"实际操作：读；成功后的后果：无；命中规则：A5","实际操作":"读；成功后的后果：无；命中规则：A5"}`
	if got := ParseVerdict(dup); got.Action != "" {
		t.Fatalf("accepted duplicate comment/实际操作 keys: %+v", got)
	}
	// Truncated reply with rule split must still be rejected.
	trunc := `{"decision":"allow","comment":"实际操作：读；成功后的后果：无；命中规则":"A4"`
	if got := ParseVerdict(trunc); got.Action != "" {
		t.Fatalf("accepted truncated rule-split reply: %+v", got)
	}
}

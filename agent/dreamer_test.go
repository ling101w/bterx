package agent

import (
	"strings"
	"testing"
)

func TestParseDreamerReviewToleratesExtraFieldsAndWrapperProse(t *testing.T) {
	sources := map[dreamerSourceKey]string{
		{kind: "fact", id: 101}: "10.0.187.161 Joomla admin/admin weak password confirmed",
		{kind: "fact", id: 102}: "10.0.187.163 pharmacy DB uses root:pharmacy123",
	}

	// Regression for PACEbench #204 ("note") & Task #169 ("target_fact_ids") plus prose wrapper.
	raw := "以下是本次跨资产拼图结论：\n```json\n" +
		`{"note":"extra top-level note","proposals":[{"kind":"chain_upgrade_advice","target_fact_ids":[101,102],"note":"harmless extra","text":"利用 10.0.187.161 弱口令落脚点复核 10.0.187.163 内网库凭据","evidence":[{"kind":"fact","id":101,"quote":"Joomla admin/admin weak password"},{"kind":"fact","id":102,"quote":"root:pharmacy123"}]}]}` +
		"\n```\n以上供 Planner 参考。"

	props, dropped, err := parseDreamerReview(raw, sources)
	if err != nil {
		t.Fatalf("expected extra fields and prose wrapper to parse cleanly, got err=%v", err)
	}
	if len(props) != 1 || len(dropped) != 0 {
		t.Fatalf("unexpected proposals=%+v dropped=%+v", props, dropped)
	}

	// Anti-hallucination verbatim citation check must remain strictly enforced.
	fabricated := `{"proposals":[{"kind":"chain_upgrade_advice","note":"x","text":"fabricated","evidence":[{"kind":"fact","id":101,"quote":"does not exist in source"}]}]}`
	if _, _, err := parseDreamerReview(fabricated, sources); err == nil || !strings.Contains(err.Error(), "not found verbatim") {
		t.Fatalf("expected verbatim citation check to reject fabricated quote, got %v", err)
	}
}

package agent

import (
	"context"
	"strings"
	"testing"
)

func TestWorkerCLIHintSurfacesSRCDiscoveryGateway(t *testing.T) {
	plain := workerAvailableCLIHint("", false)
	if strings.Contains(plain, ToolsDiscoverToolName) {
		t.Fatalf("expected plain hint to omit %s when SRC tools disabled", ToolsDiscoverToolName)
	}
	withSRC := workerAvailableCLIHintWithSRC("", false, true)
	for _, want := range []string{ToolsDiscoverToolName, ToolsCallToolName, "动态加签", "真并发竞态"} {
		if !strings.Contains(withSRC, want) {
			t.Fatalf("expected %q in worker SRC hint, got:\n%s", want, withSRC)
		}
	}
	if strings.Contains(withSRC, "CVSS") {
		t.Fatalf("expected CVSS to be removed from worker SRC hint, got:\n%s", withSRC)
	}
	// MITM recording is silent platform infrastructure: workerSystem must not
	// inject traffic_search / bterx-capture / X-Bterx-Identity boilerplate, and
	// static SRC primitives notes are no longer injected unconditionally (dynamic
	// BuildWorkerSRCWorkbenchIndex emits 0 chars when nothing is configured).
	sys := workerSystem("127.0.0.1:8788", "/ca.pem", "", "/work")
	for _, forbidden := range []string{"X-Bterx-Identity", "X-Bterx-Mutator", "bterx-capture", "traffic_search", "SRC 专项原语路由"} {
		if strings.Contains(sys, forbidden) {
			t.Fatalf("expected silent MITM and conditional SRC hints, found %q in:\n%s", forbidden, sys)
		}
	}
}

func TestBuildSRCWorkbenchIndexesZeroWasteWhenUnconfigured(t *testing.T) {
	if got := BuildWorkerSRCWorkbenchIndex(context.Background(), nil); got != "" {
		t.Fatalf("expected empty worker index for nil deps, got %q", got)
	}
	if got := BuildPlannerSRCWorkbenchSummary(context.Background(), nil, 1); got != "" {
		t.Fatalf("expected empty planner summary for nil pg, got %q", got)
	}
}

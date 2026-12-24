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
	for _, want := range []string{ToolsDiscoverToolName, ToolsCallToolName, "OAST", "CVSS3.1"} {
		if !strings.Contains(withSRC, want) {
			t.Fatalf("expected %q in worker SRC hint, got:\n%s", want, withSRC)
		}
	}
	if got := workerSRCPrimitivesNote(false); got != "" {
		t.Fatalf("expected empty primitives note when SRC tools off, got %q", got)
	}
	note := workerSRCPrimitivesNote(true)
	for _, want := range []string{"identity_diff", "race_probe", "oast_allocate", "oast_poll", "http_send", "object_lease_acquire", "coverage_record"} {
		if !strings.Contains(note, want) {
			t.Fatalf("expected %q in worker SRC primitives note, got:\n%s", want, note)
		}
	}
	tb := workerTrafficBlock(true)
	for _, want := range []string{"X-Bterx-Identity", "X-Bterx-Mutator"} {
		if !strings.Contains(tb, want) {
			t.Fatalf("expected %q in workerTrafficBlock, got:\n%s", want, tb)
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

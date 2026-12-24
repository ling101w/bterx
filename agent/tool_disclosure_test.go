package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func dummyTool(name, desc string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        name,
		Description: desc,
		Schema:      map[string]any{"type": "object", "properties": map[string]any{"x": map[string]any{"type": "string"}}},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision { return permission.Allowed() },
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok:" + name + ":" + string(in)), nil
		},
	})
}

func TestProgressiveToolDisclosurePartitionAndGuardrailEnforcement(t *testing.T) {
	all := []actool.CoreTool{
		dummyTool("insert_assets", "core asset insert"),
		dummyTool("report_finding", "core finding"),
		dummyTool("race_probe", "concurrent race probe"),
		dummyTool("oast_allocate", "allocate OAST callback"),
		dummyTool("identity_diff", "multi-role diff"),
		dummyTool("openapi_compare", "shadow API compare"),
	}
	eager, gw := PartitionToolsForDisclosure(all)
	if len(eager) != 2 {
		t.Fatalf("expected 2 eager core tools, got %d", len(eager))
	}
	if gw == nil || !gw.HasTools() {
		t.Fatalf("expected non-empty disclosure gateway")
	}

	var preHookCalled, postHookCalled bool
	gw.OnBeforeCall = func(_ context.Context, toolName string, input json.RawMessage) (bool, string, json.RawMessage) {
		preHookCalled = true
		if toolName == "race_probe" {
			return true, "blocked by policy", nil
		}
		return false, "", nil
	}
	gw.OnAfterCall = func(_ context.Context, toolName string, _ json.RawMessage, _ string, _ bool) string {
		postHookCalled = true
		return "art-0001-deadbeef"
	}

	gwTools := gw.GatewayTools()
	discover, call := gwTools[0], gwTools[1]

	// 1. Overview mode returns compact subdomains without full schemas.
	ovRes, err := discover.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || ovRes.IsError {
		t.Fatalf("discover overview failed: %v / %s", err, ovRes.Flatten())
	}
	if !strings.Contains(ovRes.Flatten(), "traffic-exploit") || !strings.Contains(ovRes.Flatten(), "surface-ingest") {
		t.Fatalf("unexpected overview: %s", ovRes.Flatten())
	}

	// 2. Domain filter returns exact schema.
	domRes, err := discover.Call(context.Background(), json.RawMessage(`{"domain":"identity"}`), nil)
	if err != nil || domRes.IsError || !strings.Contains(domRes.Flatten(), "identity_diff") {
		t.Fatalf("discover domain failed: %v / %s", err, domRes.Flatten())
	}

	// 3. PreToolUse block enforced on bterx_tools_call.
	blkRes, err := call.Call(context.Background(), json.RawMessage(`{"tool":"race_probe","arguments":{"x":"1"}}`), nil)
	if err != nil || !blkRes.IsError || !preHookCalled || !strings.Contains(blkRes.Flatten(), "blocked by policy") {
		t.Fatalf("expected PreToolUse block, got err=%v isErr=%v text=%s", err, blkRes.IsError, blkRes.Flatten())
	}

	// 4. Allowed call runs through PostToolUse and appends host artifact_id.
	okRes, err := call.Call(context.Background(), json.RawMessage(`{"tool":"identity_diff","arguments":{"x":"ok"}}`), nil)
	if err != nil || okRes.IsError || !postHookCalled || !strings.Contains(okRes.Flatten(), "art-0001-deadbeef") {
		t.Fatalf("expected allowed call + artifact_id, got err=%v isErr=%v text=%s", err, okRes.IsError, okRes.Flatten())
	}

	// 5. Unknown/out-of-role tool rejected (INV-001).
	unkRes, err := call.Call(context.Background(), json.RawMessage(`{"tool":"bash","arguments":{}}`), nil)
	if err != nil || !unkRes.IsError {
		t.Fatalf("expected unknown tool rejection, got %+v", unkRes)
	}
}

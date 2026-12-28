package intercept

import "testing"

func TestDefaultEnabledToolsIncludesLazyNetworkProbes(t *testing.T) {
	got := make(map[string]bool, len(defaultEnabledTools))
	for _, name := range defaultEnabledTools {
		got[name] = true
	}
	for _, want := range []string{"Bash", "Write", "Edit", "http_send", "race_probe", "ws_probe"} {
		if !got[want] {
			t.Fatalf("defaultEnabledTools missing %q (got=%v)", want, defaultEnabledTools)
		}
	}
}

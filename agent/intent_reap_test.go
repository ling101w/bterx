package agent

import (
	"strings"
	"testing"
)

func TestNewIntentProcessTagAndAppendEnv(t *testing.T) {
	tag1 := newIntentProcessTag("task/168:prod", 20316)
	tag2 := newIntentProcessTag("task/168:prod", 20316)
	if tag1 == tag2 {
		t.Fatalf("expected unique random suffixes, got identical %q", tag1)
	}
	if !strings.HasPrefix(tag1, "ttask168prod_i20316_") {
		t.Fatalf("unexpected sanitized tag format: %q", tag1)
	}

	env := appendIntentTagEnv([]string{
		"PATH=/usr/bin",
		intentTagEnvKey + "=stale_tag",
		"HOME=/tmp",
	}, tag1)
	found := 0
	for _, kv := range env {
		if strings.HasPrefix(kv, intentTagEnvKey+"=") {
			found++
			if kv != intentTagEnvKey+"="+tag1 {
				t.Fatalf("expected %s=%s, got %q", intentTagEnvKey, tag1, kv)
			}
		}
	}
	if found != 1 {
		t.Fatalf("expected exactly 1 %s entry, got %d (%v)", intentTagEnvKey, found, env)
	}
}

func TestEnvironHasKeyValue(t *testing.T) {
	raw := []byte("PATH=/usr/bin\x00ARTEX_INTENT_TAG=t168_i20316_deadbeef\x00HOME=/home/maming\x00")
	if !environHasKeyValue(raw, "ARTEX_INTENT_TAG", "t168_i20316_deadbeef") {
		t.Fatalf("expected exact match to succeed")
	}
	if environHasKeyValue(raw, "ARTEX_INTENT_TAG", "t168_i20316_dead") {
		t.Fatalf("prefix value must not match")
	}
	if environHasKeyValue(raw, "ARTEX_INTENT_TAG", "t168_i20316_deadbeef2") {
		t.Fatalf("longer value must not match")
	}
	if environHasKeyValue(raw, "ARTEX_INTENT_TAG_OTHER", "t168_i20316_deadbeef") {
		t.Fatalf("different key must not match")
	}
	// Trailing entry without trailing NUL should still match.
	noTail := []byte("FOO=bar\x00ARTEX_INTENT_TAG=t1_i2_abcd")
	if !environHasKeyValue(noTail, "ARTEX_INTENT_TAG", "t1_i2_abcd") {
		t.Fatalf("expected last entry without trailing NUL to match")
	}
}

func TestResolvePiScopeConfigAndBuildArgs(t *testing.T) {
	t.Setenv("ARTEX_PI_CGROUP_SCOPE", "")
	t.Setenv("ARTEX_PI_MEMORY_MAX", "")
	t.Setenv("ARTEX_PI_TASKS_MAX", "")

	cfg := resolvePiScopeConfig()
	if cfg.Mode != "auto" || cfg.MemoryMax != defaultPiScopeMemoryMax || cfg.TasksMax != defaultPiScopeTasksMax {
		t.Fatalf("unexpected default scope config: %+v", cfg)
	}

	args := buildSystemdScopeArgs("artex-pi-t1_i2_abcd.scope", "/tmp/run", cfg, true, true, "/usr/bin/pi", []string{"--mode", "rpc"})
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--user --scope --quiet --collect --unit=artex-pi-t1_i2_abcd.scope",
		"--working-directory=/tmp/run",
		"-p MemoryMax=2G",
		"-p TasksMax=512",
		"-- /usr/bin/pi --mode rpc",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in args: %s", want, joined)
		}
	}

	// Without memory/pids delegation, scope args omit -p flags cleanly.
	noCtrl := buildSystemdScopeArgs("artex-pi-t1_i2_abcd.scope", "/tmp/run", cfg, false, false, "/usr/bin/pi", []string{"--mode", "rpc"})
	if strings.Contains(strings.Join(noCtrl, " "), "MemoryMax") || strings.Contains(strings.Join(noCtrl, " "), "TasksMax") {
		t.Fatalf("unexpected resource flags when controllers absent: %v", noCtrl)
	}

	// Explicit opt-out env vars.
	t.Setenv("ARTEX_PI_CGROUP_SCOPE", "off")
	t.Setenv("ARTEX_PI_MEMORY_MAX", "0")
	t.Setenv("ARTEX_PI_TASKS_MAX", "none")
	offCfg := resolvePiScopeConfig()
	if offCfg.Mode != "off" || offCfg.MemoryMax != "" || offCfg.TasksMax != "" {
		t.Fatalf("unexpected opt-out config: %+v", offCfg)
	}
}

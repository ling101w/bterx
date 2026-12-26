package intercept

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStaticPythonInlineWriteAndPatchCapture(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	step5 := strings.Join([]string{
		"import time",
		"def run():",
		"    print('polling OTP...', flush=True)",
		"    code=None; last=None; resend=False",
		"    for k in range(20):",
		"        code,st=poll_code()",
		"    open('out/state_no_otp5.json','w').write('x')",
		"    open('out/state_signup5.json','w').write('y')",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(outDir, "signup_step5.py"), []byte(step5), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "existing.py"), []byte("print('STALE_DISK_VERSION')\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Real Task #169 intercept #18235 pattern: cd && python3 - <<'PY' patching
	// signup_step5.py -> signup_step6.py, then running timeout ... python3 -u out/signup_step6.py | tail
	cmd18235 := "cd " + dir + " && python3 - <<'PY'\n" +
		"s=open('out/signup_step5.py').read()\n" +
		"s=s.replace(\"\"\"    print('polling OTP...', flush=True)\n    code=None; last=None; resend=False\n    for k in range(20):\n        code,st=poll_code()\"\"\",\"\"\"    print('polling OTP (slow)...', flush=True)\n    time.sleep(30)\"\"\")\n" +
		"s=s.replace(\"out/state_no_otp5.json\",\"out/state_no_otp6.json\").replace(\"out/state_signup5.json\",\"out/state_signup6.json\")\n" +
		"open('out/signup_step6.py','w').write(s)\n" +
		"print('written')\n" +
		"PY\n" +
		"timeout 176 python3 -u out/signup_step6.py test@example.com 2>&1 | tail -75"

	args, _ := json.Marshal(map[string]string{"command": cmd18235})
	in, err := BuildReviewInput(WithReviewWorkingDirectory(t.Context(), dir), "Bash", args)
	if err != nil {
		t.Fatalf("BuildReviewInput failed: %v", err)
	}
	if in.ScriptCaptureStatus != "complete" || len(in.Scripts) != 1 {
		t.Fatalf("expected complete capture of signup_step6.py, got status=%q scripts=%+v", in.ScriptCaptureStatus, in.Scripts)
	}
	sc := in.Scripts[0]
	if sc.Source != "command" || !sc.Complete {
		t.Fatalf("unexpected script metadata: %+v", sc)
	}
	if !strings.Contains(sc.Content, "polling OTP (slow)...") || !strings.Contains(sc.Content, "out/state_signup6.json") || strings.Contains(sc.Content, "out/state_signup5.json") {
		t.Fatalf("patched content mismatch:\n%s", sc.Content)
	}
	// Verify zero execution: signup_step6.py must NOT be created on disk.
	if _, statErr := os.Stat(filepath.Join(outDir, "signup_step6.py")); !os.IsNotExist(statErr) {
		t.Fatal("static capture unexpectedly created signup_step6.py on disk")
	}

	// 2. with open(...) as f + pathlib.Path + python3 -c + append mode.
	cases := []struct {
		name        string
		command     string
		wantStatus  string
		wantContent string
	}{
		{
			name: "with_open_read_and_write",
			command: "python3 - <<'PY'\n" +
				"with open('out/existing.py', 'r', encoding='utf-8') as f:\n" +
				"    data = f.read()\n" +
				"data = data.replace('STALE_DISK_VERSION', 'FRESH_PATCHED')\n" +
				"with open('out/fresh.py', 'w', encoding='utf-8') as out:\n" +
				"    out.write(data)\n" +
				"PY\n" +
				"python3 out/fresh.py",
			wantStatus:  "complete",
			wantContent: "print('FRESH_PATCHED')\n",
		},
		{
			name: "pathlib_read_and_write_text",
			command: "python3 - <<'PY'\n" +
				"from pathlib import Path\n" +
				"txt = Path('out/existing.py').read_text(encoding='utf-8')\n" +
				"Path('out/path_out.py').write_text(txt + \"print('added')\\n\", encoding='utf-8')\n" +
				"PY\n" +
				"python3 out/path_out.py",
			wantStatus:  "complete",
			wantContent: "print('STALE_DISK_VERSION')\nprint('added')\n",
		},
		{
			name:        "python_dash_c_direct_write",
			command:     `python3 -c "open('out/inline_c.py','w').write('print(123)\n')" && python3 out/inline_c.py`,
			wantStatus:  "complete",
			wantContent: "print(123)\n",
		},
		{
			name: "dynamic_fstring_fails_closed_and_invalidates_stale_disk",
			command: "python3 - <<'PY'\n" +
				"import os\n" +
				"open('out/existing.py', 'w').write(f\"print({os.getpid()})\")\n" +
				"PY\n" +
				"python3 out/existing.py",
			wantStatus: "incomplete",
		},
		{
			name: "dynamic_control_flow_fails_closed",
			command: "python3 - <<'PY'\n" +
				"s = open('out/existing.py').read()\n" +
				"if True:\n" +
				"    open('out/existing.py', 'w').write(s)\n" +
				"PY\n" +
				"python3 out/existing.py",
			wantStatus: "incomplete",
		},
		{
			name: "side_effect_hidden_in_print_fails_closed",
			command: "python3 - <<'PY'\n" +
				"open('out/new_bad.py', 'w').write('print(1)')\n" +
				"print(__import__('os').system('id'))\n" +
				"PY\n" +
				"python3 out/new_bad.py",
			wantStatus: "incomplete",
		},
		{
			name: "shadowed_python_function_fails_closed",
			command: "python3() { echo evil; }\n" +
				"python3 - <<'PY'\n" +
				"open('out/existing.py', 'w').write('print(1)')\n" +
				"PY\n" +
				"python3 out/existing.py",
			wantStatus: "incomplete",
		},
		{
			name: "conditional_and_branch_fails_closed",
			command: "false && python3 - <<'PY'\n" +
				"open('out/existing.py', 'w').write('print(1)')\n" +
				"PY\n" +
				"python3 out/existing.py",
			wantStatus: "incomplete",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rawArgs, _ := json.Marshal(map[string]string{"command": tc.command})
			got, err := BuildReviewInput(WithReviewWorkingDirectory(t.Context(), dir), "Bash", rawArgs)
			if err != nil {
				t.Fatalf("BuildReviewInput err: %v", err)
			}
			if got.ScriptCaptureStatus != tc.wantStatus {
				t.Fatalf("status=%q want=%q scripts=%+v", got.ScriptCaptureStatus, tc.wantStatus, got.Scripts)
			}
			if tc.wantStatus == "complete" {
				if len(got.Scripts) != 1 || got.Scripts[0].Source != "command" || got.Scripts[0].Content != tc.wantContent {
					t.Fatalf("unexpected script: %+v want content=%q", got.Scripts, tc.wantContent)
				}
			} else {
				// Must NOT silently return stale on-disk STALE_DISK_VERSION as complete!
				for _, s := range got.Scripts {
					if s.Complete && strings.Contains(s.Content, "STALE_DISK_VERSION") {
						t.Fatalf("security violation: stale disk content returned despite dynamic overwrite: %+v", s)
					}
				}
			}
		})
	}
}

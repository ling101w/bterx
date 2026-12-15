package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestProxyEnvEmptyIsNil(t *testing.T) {
	if env := proxyEnv("", ""); env != nil {
		t.Fatalf("proxyEnv(\"\", \"\") = %v, want nil (direct)", env)
	}
}

func TestProxyEnvSetsAllProxyForSocks5(t *testing.T) {
	// Capture-off egress path: a socks5 proxy, no MITM CA. ALL_PROXY must be set
	// (curl reads socks5 only from there), and no CA vars should appear.
	env := proxyEnv("socks5://10.0.0.1:1080", "")
	has := func(prefix string) bool {
		for _, e := range env {
			if strings.HasPrefix(e, prefix) {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"HTTP_PROXY=", "HTTPS_PROXY=", "ALL_PROXY=", "all_proxy="} {
		if !has(want) {
			t.Errorf("proxyEnv missing %s: %v", want, env)
		}
	}
	if has("SSL_CERT_FILE=") || has("CURL_CA_BUNDLE=") {
		t.Errorf("proxyEnv without CA must not inject CA vars: %v", env)
	}
}

func TestProxyEnvInjectsCAWhenRecording(t *testing.T) {
	env := proxyEnv("http://127.0.0.1:8788", "/data/ca.pem")
	has := func(prefix string) bool {
		for _, e := range env {
			if strings.HasPrefix(e, prefix) {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"SSL_CERT_FILE=", "CURL_CA_BUNDLE=", "REQUESTS_CA_BUNDLE=", "NODE_EXTRA_CA_CERTS="} {
		if !has(want) {
			t.Errorf("proxyEnv with CA missing %s: %v", want, env)
		}
	}
}

func TestWorkerBashEnvFullMITMDefaultAndOptInToggle(t *testing.T) {
	t.Setenv("ARTEX_FORCE_MITM_PROXY", "")
	origFn := WorkerFullMITMCaptureEnabled
	t.Cleanup(func() { WorkerFullMITMCaptureEnabled = origFn })
	WorkerFullMITMCaptureEnabled = nil

	runDir := t.TempDir()
	binDir := installCaptureWrapper(runDir, "http://127.0.0.1:8788", "/data/ca.pem")
	if binDir == "" {
		t.Fatalf("expected non-empty capture bin dir")
	}

	// Default mode: full MITM recording ON -> injects HTTP_PROXY/HTTPS_PROXY + CA automatically.
	fullEnv := strings.Join(workerBashEnv("", "http://127.0.0.1:8788", "/data/ca.pem", binDir), "\n")
	for _, want := range []string{"HTTP_PROXY=http://127.0.0.1:8788", "HTTPS_PROXY=http://127.0.0.1:8788", "SSL_CERT_FILE=/data/ca.pem", "CURL_CA_BUNDLE=/data/ca.pem"} {
		if !strings.Contains(fullEnv, want) {
			t.Fatalf("default full-MITM workerBashEnv missing %q: %s", want, fullEnv)
		}
	}

	// Setting toggled OFF -> opt-in mode: MUST NOT force HTTP_PROXY or CA globally; bterx-capture still works.
	WorkerFullMITMCaptureEnabled = func() bool { return false }
	env := workerBashEnv("", "http://127.0.0.1:8788", "/data/ca.pem", binDir)
	joined := strings.Join(env, "\n")
	for _, forbidden := range []string{"HTTP_PROXY=", "HTTPS_PROXY=", "SSL_CERT_FILE=", "CURL_CA_BUNDLE="} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("opt-in workerBashEnv must not inject global %s: %v", forbidden, env)
		}
	}
	for _, want := range []string{"ARTEX_RECORD_PROXY=http://127.0.0.1:8788", "ARTEX_RECORD_CA=/data/ca.pem", "PATH=" + binDir} {
		if !strings.Contains(joined, want) {
			t.Fatalf("opt-in workerBashEnv missing %q: %v", want, env)
		}
	}

	// Execute bterx-capture wrapper to verify per-command opt-in MITM env works when full capture is off.
	wrapper := filepath.Join(binDir, "bterx-capture")
	out, err := exec.Command(wrapper, "sh", "-c", "printf '%s|%s' \"$HTTPS_PROXY\" \"$SSL_CERT_FILE\"").CombinedOutput()
	if err != nil {
		t.Fatalf("bterx-capture failed: %v (%s)", err, string(out))
	}
	if string(out) != "http://127.0.0.1:8788|/data/ca.pem" {
		t.Fatalf("unexpected bterx-capture env output: %q", string(out))
	}

	// Plain egress proxy + opt-in recording proxy when full capture is off.
	egressEnv := workerBashEnv("socks5://10.0.0.1:1080", "http://127.0.0.1:8788", "/data/ca.pem", binDir)
	egressJoined := strings.Join(egressEnv, "\n")
	if !strings.Contains(egressJoined, "ALL_PROXY=socks5://10.0.0.1:1080") || !strings.Contains(egressJoined, "ARTEX_RECORD_PROXY=http://127.0.0.1:8788") {
		t.Fatalf("expected plain egress + opt-in record vars: %v", egressEnv)
	}
	if strings.Contains(egressJoined, "SSL_CERT_FILE=") {
		t.Fatalf("plain egress mode must not inject MITM CA globally: %v", egressEnv)
	}

	// Env override: ARTEX_FORCE_MITM_PROXY=1 overrides off setting; =0 overrides on setting.
	t.Setenv("ARTEX_FORCE_MITM_PROXY", "1")
	forced := strings.Join(workerBashEnv("", "http://127.0.0.1:8788", "/data/ca.pem", binDir), "\n")
	if !strings.Contains(forced, "HTTPS_PROXY=http://127.0.0.1:8788") || !strings.Contains(forced, "SSL_CERT_FILE=/data/ca.pem") {
		t.Fatalf("ARTEX_FORCE_MITM_PROXY=1 should inject MITM proxy + CA: %s", forced)
	}
	WorkerFullMITMCaptureEnabled = func() bool { return true }
	t.Setenv("ARTEX_FORCE_MITM_PROXY", "0")
	disabled := strings.Join(workerBashEnv("", "http://127.0.0.1:8788", "/data/ca.pem", binDir), "\n")
	if strings.Contains(disabled, "HTTPS_PROXY=") {
		t.Fatalf("ARTEX_FORCE_MITM_PROXY=0 should disable global MITM proxy: %s", disabled)
	}

	t.Setenv("ARTEX_FORCE_MITM_PROXY", "")
	w := NewWorker(nil, "m", runDir, nil, 0, 0)
	w.SetProxy("http://127.0.0.1:8788", "/data/ca.pem")
	eg, rec, ca := w.resolveWorkerProxies()
	if eg != "" || rec != "http://127.0.0.1:8788" || ca != "/data/ca.pem" {
		t.Fatalf("legacy SetProxy resolution unexpected: eg=%q rec=%q ca=%q", eg, rec, ca)
	}
	w.SetProxy("http://127.0.0.1:19999", "")
	w.SetRecordingProxy("http://127.0.0.1:8788", "/data/ca.pem")
	eg, rec, ca = w.resolveWorkerProxies()
	if eg != "http://127.0.0.1:19999" || rec != "http://127.0.0.1:8788" || ca != "/data/ca.pem" {
		t.Fatalf("explicit separation failed: eg=%q rec=%q ca=%q", eg, rec, ca)
	}
	if st, err := os.Stat(wrapper); err != nil || st.Mode().Perm()&0o111 == 0 {
		t.Fatalf("expected executable bterx-capture wrapper, err=%v mode=%v", err, st)
	}
}

package agent

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSmartToolSummarySkipsNoiseAndSurfacesSignals(t *testing.T) {
	// 1. Skips Python urllib3 InsecureRequestWarning and decorative banners.
	noisy := strings.Join([]string{
		"========================",
		"/usr/lib/python3/urllib3/connectionpool.py:1099: InsecureRequestWarning: Unverified HTTPS request is being made",
		"  warnings.warn(",
		"  Adding certificate verification is strongly advised.",
		"[+] HTTP/2 200 OK admin_uid=12345 role=superadmin",
	}, "\n")
	got := smartToolSummary(noisy, false, 200)
	if strings.Contains(got, "InsecureRequestWarning") || strings.Contains(got, "====") {
		t.Fatalf("noisy banner/warning leaked into summary: %q", got)
	}
	if !strings.Contains(got, "HTTP/2 200 OK") || !strings.Contains(got, "[5行]") {
		t.Fatalf("expected clean signal line with line count, got: %q", got)
	}

	// 2. Error output jumps to real exception line at bottom instead of "Traceback (...)".
	tb := strings.Join([]string{
		"Starting request probe...",
		"Traceback (most recent call last):",
		"  File \"probe.py\", line 42, in <module>",
		"    main()",
		"KeyError: 'csrf_token'",
	}, "\n")
	gotErr := smartToolSummary(tb, true, 200)
	if !strings.Contains(gotErr, "KeyError: 'csrf_token'") {
		t.Fatalf("expected concrete exception line in error summary, got: %q", gotErr)
	}

	// 3. Normal multi-line output surfaces middle high-signal line alongside head.
	multi := strings.Join([]string{
		"probing 20 paths on api.example.test",
		"GET /health -> 404",
		"GET /metrics -> 404",
		"HTTP/1.1 200 OK /api/v1/export Set-Cookie: sid=abc",
		"done probing.",
	}, "\n")
	gotMulti := smartToolSummary(multi, false, 200)
	if !strings.Contains(gotMulti, "probing 20 paths") || !strings.Contains(gotMulti, "关键:") || !strings.Contains(gotMulti, "200 OK /api/v1/export") {
		t.Fatalf("expected head + middle high-signal line, got: %q", gotMulti)
	}

	// 4. Single-line output stays verbatim without line-count prefix.
	single := `{"ok":true,"count":3}`
	if s := smartToolSummary(single, false, 200); s != single {
		t.Fatalf("single line mutated: got %q, want %q", s, single)
	}

	// 5. Strictly respects max rune cap and never contains newlines.
	longOut := strings.Repeat("line with http/1.1 200 ok token=abcdef0123456789\n", 10)
	capped := smartToolSummary(longOut, false, 120)
	if utf8.RuneCountInString(capped) > 120 || strings.Contains(capped, "\n") {
		t.Fatalf("summary exceeded cap or contained newline (len=%d): %q", utf8.RuneCountInString(capped), capped)
	}

	// 6. Injected clock footer must never hide a tool validation error.
	artErr := "artifact_id \"art-0002-dead\" 不属于本轮宿主机真实落盘产物（严禁编造或跨轮借用）\n⏱ 现在(UTC+8) 21:28"
	gotArtErr := smartToolSummary(artErr, true, 200)
	if strings.Contains(gotArtErr, "⏱ 现在") || !strings.Contains(gotArtErr, "不属于本轮宿主机真实落盘产物") {
		t.Fatalf("clock footer displaced error summary: got %q", gotArtErr)
	}
}

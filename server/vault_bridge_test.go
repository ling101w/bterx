package server

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateUTF8RunesPreservesValidUTF8ForPG(t *testing.T) {
	// Construct a Chinese summary whose 80th byte splits the 3-byte UTF-8
	// sequence of '，' (0xef 0xbc 0x8c) right after 0xef — the exact SQLSTATE
	// 22021 failure observed in Task 169 material#330.
	summary := strings.Repeat("a", 79) + "，测试中文凭据摘要：含 Bearer Token 与 Cookie"
	if utf8.ValidString(summary[:80]) {
		t.Fatalf("fixture sanity check failed: byte slice [:80] should be invalid UTF-8")
	}

	got := truncateUTF8Runes(summary, 80)
	if !utf8.ValidString(got) {
		t.Fatalf("truncateUTF8Runes produced invalid UTF-8: %x", []byte(got))
	}
	if len([]rune(got)) != 80 {
		t.Fatalf("rune length = %d, want 80", len([]rune(got)))
	}
	if !strings.HasSuffix(got, "，") {
		t.Fatalf("expected clean boundary rune '，', got %q", got)
	}

	// Verify NUL bytes and raw invalid UTF-8 bytes are also sanitized cleanly.
	dirty := "token\x00摘要" + string([]byte{0xef, 0xbc}) + "末尾"
	clean := truncateUTF8Runes(dirty, 80)
	if !utf8.ValidString(clean) || strings.ContainsRune(clean, 0) {
		t.Fatalf("dirty string was not sanitized cleanly: %q (%x)", clean, []byte(clean))
	}
}

func TestTruncateProxyErrorPreservesValidUTF8(t *testing.T) {
	raw := strings.Repeat("p", 239) + "，代理连接失败\x00" + string([]byte{0xe4, 0xb8}) + strings.Repeat("中文", 40)
	got := truncateProxyError(errors.New(raw))
	if !utf8.ValidString(got) || strings.ContainsRune(got, 0) {
		t.Fatalf("truncateProxyError produced invalid/NUL UTF-8: %q (%x)", got, []byte(got))
	}
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("expected ellipsis suffix, got %q", got)
	}
	if n := len([]rune(got)); n != 241 {
		t.Fatalf("expected 240 runes + ellipsis (241), got %d", n)
	}
}

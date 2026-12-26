package agent

import (
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateUTF8BytesAndSanitize(t *testing.T) {
	// 3-byte Chinese rune starting right at byte 2047 (would be split by [:2048]).
	payload := []byte(strings.Repeat("a", 2047) + "中文测试内容" + strings.Repeat("b", 100))
	if utf8.Valid(payload[:2048]) {
		t.Fatalf("fixture sanity check failed: [:2048] should split multi-byte rune")
	}
	got := sanitizeUTF8Text(truncateUTF8Bytes(payload, 2048))
	if !utf8.ValidString(got) {
		t.Fatalf("truncateUTF8Bytes produced invalid UTF-8: %x", []byte(got))
	}
	if len(got) != 2047 {
		t.Fatalf("expected cut at byte 2047, got %d", len(got))
	}

	// 4-byte emoji starting at byte 2046 (spans 2046..2049).
	emojiPayload := []byte(strings.Repeat("x", 2046) + "😀trailing")
	gotEmoji := sanitizeUTF8Text(truncateUTF8Bytes(emojiPayload, 2048))
	if !utf8.ValidString(gotEmoji) || len(gotEmoji) != 2046 {
		t.Fatalf("4-byte boundary failed: valid=%v len=%d", utf8.ValidString(gotEmoji), len(gotEmoji))
	}

	// NUL and invalid binary sequences are stripped safely.
	dirty := []byte("ok\x00" + string([]byte{0xff, 0xfe, 0x80}) + "中文")
	clean := sanitizeUTF8Text(truncateUTF8Bytes(dirty, 2048))
	if !utf8.ValidString(clean) || strings.ContainsRune(clean, 0) || !strings.Contains(clean, "中文") {
		t.Fatalf("dirty payload not sanitized cleanly: %q", clean)
	}
}

func TestExtractCompactHeadersUTF8Truncation(t *testing.T) {
	h := http.Header{}
	h.Set("Server", strings.Repeat("a", 199)+"中文服务器版本信息"+strings.Repeat("字", 50))
	out, _ := extractCompactHeadersAndCookies(h)
	got := out["Server"]
	if !utf8.ValidString(got) {
		t.Fatalf("header value is invalid UTF-8: %x", []byte(got))
	}
	if !strings.HasSuffix(got, "…") || len([]rune(got)) != 201 {
		t.Fatalf("unexpected header truncation: runes=%d val=%q", len([]rune(got)), got)
	}
}

func TestMaskSecretPreviewUTF8(t *testing.T) {
	urlRaw := "https://example.com/" + strings.Repeat("a", 99) + "中文路径参数" + strings.Repeat("测", 30)
	gotURL := maskSecretPreview(urlRaw)
	if !utf8.ValidString(gotURL) || !strings.HasSuffix(gotURL, "…") || len([]rune(gotURL)) != 121 {
		t.Fatalf("unexpected URL mask: valid=%v runes=%d val=%q", utf8.ValidString(gotURL), len([]rune(gotURL)), gotURL)
	}

	secretRaw := "密钥前缀测试秘密内容尾部验证"
	gotSecret := maskSecretPreview(secretRaw)
	if !utf8.ValidString(gotSecret) {
		t.Fatalf("masked secret invalid UTF-8: %x", []byte(gotSecret))
	}
	if gotSecret != "密钥前缀测试…尾部验证" {
		t.Fatalf("masked secret = %q, want %q", gotSecret, "密钥前缀测试…尾部验证")
	}
}

package agent

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

var (
	hostExtractURLRe   = regexp.MustCompile(`(?i)https?://[^\s"'<>()\[\]{}，。；、]+`)
	hostExtractTokenRe = regexp.MustCompile(`(?i)(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::\d{1,5})?`)
	// oosClauseMarkerRe detects clauses/parentheticals that explicitly designate
	// domains as out-of-scope / forbidden to test so negative scope reminders in
	// Planner summaries (e.g. "[*.]eid-service.de 一律 OOS 禁测") are never
	// mistaken for active target hosts or host_lock keys.
	oosClauseMarkerRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:oos|out[\s_-]*of[\s_-]*scope|not[\s_-]*in[\s_-]*scope|do\s+not\s+test|don't\s+test|never\s+test|forbidden|prohibited|excluded?)(?:$|[^a-z0-9])|禁测|禁止(?:测试|探测|触碰|访问|扫描)|严禁(?:测试|探测|触碰|访问|扫描)|勿测|不要(?:测试|探测|触碰)|不得(?:测试|探测|触碰)|免测|不测|范围外|非目标|不在范围|排除(?:资产|域名|目标)`)
)

// stripOOSHostClauses removes sentence/clause segments and parentheticals that
// carry explicit OOS/forbidden-test markers while preserving positive target
// clauses in the same summary. Also propagates OOS marking across comma-separated
// bare host lists (e.g. "a.oos.de, b.oos.de 一律禁测" or "禁测 a.oos.de, b.oos.de").
func stripOOSHostClauses(text string) string {
	if !oosClauseMarkerRe.MatchString(text) {
		return text
	}
	isStrongDelim := func(r rune) bool {
		switch r {
		case '\n', '\r', '。', '；', ';', '！', '!', '？', '?', '（', '）', '(', ')':
			return true
		}
		return false
	}
	isSoftDelim := func(r rune) bool {
		return r == '，' || r == ','
	}
	isBareHostListClause := func(seg string) bool {
		cleaned := hostExtractURLRe.ReplaceAllString(seg, " ")
		cleaned = hostExtractTokenRe.ReplaceAllString(cleaned, " ")
		cleaned = strings.NewReplacer(
			"[", " ", "]", " ", "*", " ", "/", " ", "、", " ", "&", " ",
			"和", " ", "与", " ", "及", " ", "或", " ", "`", " ", "'", " ", "\"", " ",
		).Replace(cleaned)
		return strings.TrimSpace(cleaned) == ""
	}

	// Split into strong-delimited chunks first so parentheticals and sentences are isolated.
	var strongParts []string
	var cur strings.Builder
	for _, r := range text {
		if isStrongDelim(r) {
			if cur.Len() > 0 {
				strongParts = append(strongParts, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		strongParts = append(strongParts, cur.String())
	}

	var kept []string
	for _, part := range strongParts {
		if !oosClauseMarkerRe.MatchString(part) {
			kept = append(kept, part)
			continue
		}
		// Sub-split on commas so "测试 api.a.com，*.eid-service.de 禁测" keeps api.a.com
		// while "a.oos.de, b.oos.de 一律禁测" drops both.
		var sub []string
		var sc strings.Builder
		for _, r := range part {
			if isSoftDelim(r) {
				sub = append(sub, sc.String())
				sc.Reset()
				continue
			}
			sc.WriteRune(r)
		}
		sub = append(sub, sc.String())

		marked := make([]bool, len(sub))
		for i, s := range sub {
			if oosClauseMarkerRe.MatchString(s) {
				marked[i] = true
			}
		}
		// Backward propagation for trailing OOS predicate ("a.oos.de, b.oos.de 一律禁测").
		for i := len(sub) - 2; i >= 0; i-- {
			if marked[i+1] && isBareHostListClause(sub[i]) {
				marked[i] = true
			}
		}
		// Forward propagation for leading OOS verb ("禁测 a.oos.de, b.oos.de").
		for i := 1; i < len(sub); i++ {
			if marked[i-1] && isBareHostListClause(sub[i]) {
				marked[i] = true
			}
		}
		for i, s := range sub {
			if !marked[i] && strings.TrimSpace(s) != "" {
				kept = append(kept, s)
			}
		}
	}
	return strings.Join(kept, "\n")
}

func isHostBoundaryByte(b byte) bool {
	return !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-')
}

// nonHostExtensions filters out common filenames/code references (e.g.
// WORKPAD.json, script.py, index.html, payload.txt) so prose and technical
// summaries do not masquerade as target domains.
var nonHostExtensions = map[string]bool{
	"json": true, "js": true, "mjs": true, "cjs": true, "ts": true, "tsx": true, "jsx": true,
	"py": true, "pyc": true, "go": true, "rs": true, "rb": true, "java": true, "class": true,
	"sh": true, "bash": true, "zsh": true, "bat": true, "ps1": true,
	"md": true, "txt": true, "rst": true, "log": true, "csv": true, "tsv": true,
	"html": true, "htm": true, "xhtml": true, "css": true, "scss": true, "less": true, "map": true,
	"xml": true, "yaml": true, "yml": true, "toml": true, "ini": true, "conf": true, "cfg": true, "env": true,
	"sql": true, "db": true, "sqlite": true, "lock": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "ico": true, "webp": true, "bmp": true,
	"pdf": true, "doc": true, "docx": true, "xls": true, "xlsx": true, "ppt": true, "pptx": true,
	"zip": true, "tar": true, "gz": true, "tgz": true, "bz2": true, "xz": true, "rar": true, "7z": true,
	"php": true, "phtml": true, "jsp": true, "jspx": true, "asp": true, "aspx": true, "do": true, "action": true,
	"bak": true, "old": true, "orig": true, "tmp": true, "swp": true, "dist": true, "example": true,
	"pem": true, "crt": true, "cer": true, "key": true, "p12": true, "pfx": true,
	"exe": true, "dll": true, "so": true, "dylib": true, "bin": true, "wasm": true, "apk": true, "ipa": true, "jar": true, "war": true,
	"woff": true, "woff2": true, "ttf": true, "otf": true, "eot": true, "mp4": true, "mp3": true, "wav": true,
	"pb": true, "proto": true, "graphql": true, "gql": true, "har": true, "pcap": true,
}

func isPlausibleTargetHost(raw string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimPrefix(h, "*.")
	h = strings.Trim(h, ".,;:()[]{}<>\"'")
	if h == "" || len(h) > 253 {
		return "", false
	}
	if ip := net.ParseIP(h); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			if v4[0] == 0 {
				return "", false
			}
			return v4.String(), true
		}
		return "", false
	}
	if !strings.Contains(h, ".") {
		return "", false
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return "", false
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 || len(tld) > 16 {
		return "", false
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return "", false
		}
	}
	if nonHostExtensions[tld] {
		return "", false
	}
	for _, lbl := range labels {
		if lbl == "" || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", false
		}
	}
	return h, true
}

// ExtractTargetHosts extracts distinct lowercase hostnames and IPv4 addresses
// from free text (URLs, bare domains, bare IPv4s) while skipping common
// filenames, version strings, and domains mentioned inside explicit OOS /
// forbidden-to-test clauses. Passing limit > 0 stops after collecting limit
// unique hosts.
func ExtractTargetHosts(text string, limit int) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	text = stripOOSHostClauses(text)
	if strings.TrimSpace(text) == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(candidate string) bool {
		h, ok := isPlausibleTargetHost(candidate)
		if !ok || seen[h] {
			return false
		}
		seen[h] = true
		out = append(out, h)
		return limit > 0 && len(out) >= limit
	}

	// 1. Explicit URLs first (highest precision).
	for _, rawURL := range hostExtractURLRe.FindAllString(text, -1) {
		rawURL = strings.TrimRight(rawURL, ".,;:)]}>\"'")
		if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
			if add(u.Hostname()) {
				return out
			}
		}
	}

	// 2. Bare domains / IPv4 / host:port tokens (using index checks so adjacent
	// newline-separated hosts never consume each other's delimiters).
	for _, loc := range hostExtractTokenRe.FindAllStringIndex(text, -1) {
		start, end := loc[0], loc[1]
		if start > 0 && !isHostBoundaryByte(text[start-1]) {
			continue
		}
		if end < len(text) && !isHostBoundaryByte(text[end]) {
			continue
		}
		tok := text[start:end]
		if h, _, err := net.SplitHostPort(tok); err == nil && h != "" {
			tok = h
		}
		if add(tok) {
			return out
		}
	}
	return out
}

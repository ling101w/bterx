package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

const (
	jsExtractMaxTargets       = 10
	jsExtractDefaultBundles   = 15
	jsExtractMaxBundlesCap    = 30
	jsExtractConcurrency      = 6
	jsExtractMaxBodyBytes     = 1024 * 1024
	jsExtractMaxItemsPerCat   = 80
	jsExtractMaxSourceMaps    = 8
	jsExtractSourceMapTimeout = 3 * time.Second
)

var (
	scriptSrcRe       = regexp.MustCompile(`(?is)<script[^>]+src=["']([^"']+)["']`)
	modulePreloadRe   = regexp.MustCompile(`(?is)<link[^>]+rel=["'][^"']*preload[^"']*["'][^>]+href=["']([^"']+\.m?js(?:\?[^"']*)?)["']`)
	inlineScriptRe    = regexp.MustCompile(`(?is)<script(?:\s+([^>]*))?>(.*?)</script>`)
	sourceMapComment  = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=([^\s'"]+)`)
	jsEndpointRe      = regexp.MustCompile(`["'` + "`" + `]((?:https?://[a-zA-Z0-9._:-]+)?/(?:api|v[0-9]+|graphql|admin|auth|oauth|internal|rest|rpc|ws|wss|user|account|order|file|upload|download|export|config|debug|actuator|metrics|swagger|openapi)[a-zA-Z0-9._~/:?=&%${}-]{0,160})["'` + "`" + `]`)
	jsFetchCallRe     = regexp.MustCompile(`(?i)(?:fetch|axios\.(?:get|post|put|patch|delete|request)|router\.push|open)\s*\(\s*["'` + "`" + `](/[a-zA-Z0-9._~/:?=&%${}-]{2,160})["'` + "`" + `]`)
	jsConfigKeyRe     = regexp.MustCompile(`\b((?:NEXT_PUBLIC|VITE|REACT_APP|VUE_APP|NUXT_PUBLIC)_[A-Z0-9_]{2,48})\b`)
	jsParamNameRe     = regexp.MustCompile(`[?&]([a-zA-Z_][a-zA-Z0-9_.-]{1,32})=`)
	jsPathParamRe     = regexp.MustCompile(`(?::([a-zA-Z_][a-zA-Z0-9_]{1,31})\b|\{([a-zA-Z_][a-zA-Z0-9_]{1,31})\})`)
	jsGraphQLOpRe     = regexp.MustCompile(`\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{1,48})\b`)
	jsAsyncChunkRe    = regexp.MustCompile(`(?i)(?:/_next/static/chunks/[a-zA-Z0-9._/-]+\.js|/_next/static/[a-zA-Z0-9_-]+/_buildManifest\.js|/assets/[a-zA-Z0-9._/-]+\.m?js|/static/js/[a-zA-Z0-9._/-]+\.js|\b[a-zA-Z0-9._-]+\.chunk\.js)`)
	jsCloudBucketRe   = regexp.MustCompile(`(?i)https?://(?:[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|storage\.googleapis\.com/[a-z0-9._-]+|[a-z0-9.-]+\.oss-[a-z0-9-]+\.aliyuncs\.com|[a-z0-9.-]+\.blob\.core\.windows\.net/[a-z0-9._-]+)`)
	jsAWSAccessKeyRe  = regexp.MustCompile(`\b((?:AKIA|ASIA)[0-9A-Z]{16})\b`)
	jsGCPKeyRe        = regexp.MustCompile(`\b(AIza[0-9A-Za-z_-]{35})\b`)
	jsGitHubTokenRe   = regexp.MustCompile(`\b((?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36})\b`)
	jsSlackTokenRe    = regexp.MustCompile(`\b(xox[baprs]-[0-9A-Za-z-]{10,48})\b`)
	jsJWTLiteralRe    = regexp.MustCompile(`\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b`)
	jsPrivateKeyRe    = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)
	jsStaticExtSuffix = []string{
		".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp",
		".css", ".scss", ".less", ".woff", ".woff2", ".ttf", ".eot", ".otf",
		".mp4", ".mp3", ".webm", ".wav", ".pdf", ".zip", ".map",
	}
	jsEndpointPropNames = map[string]bool{
		"url": true, "endpoint": true, "baseurl": true, "apiurl": true,
		"apibase": true, "path": true, "route": true, "graphqlurl": true,
		"wsurl": true, "action": true, "fetchurl": true,
	}
)

type jsSecretHint struct {
	Kind    string `json:"kind"`
	Preview string `json:"preview"`
	Source  string `json:"source"`
}

type jsSourceMapInfo struct {
	URL        string `json:"url"`
	Accessible bool   `json:"accessible"`
	StatusCode int    `json:"status_code,omitempty"`
}

type jsExtractAccumulator struct {
	mu             sync.Mutex
	endpoints      map[string]bool
	externalURLs   map[string]bool
	graphqlOps     map[string]bool
	params         map[string]bool
	configKeys     map[string]bool
	secretSeen     map[string]bool
	secretHints    []jsSecretHint
	sourceMapURLs  map[string]bool
	chunks         map[string]bool
	baseURLs       map[string]bool
	fetched        []string
	blocked        []string
	errors         []string
	astParsedCount int
}

func newJSExtractAccumulator() *jsExtractAccumulator {
	return &jsExtractAccumulator{
		endpoints:     make(map[string]bool),
		externalURLs:  make(map[string]bool),
		graphqlOps:    make(map[string]bool),
		params:        make(map[string]bool),
		configKeys:    make(map[string]bool),
		secretSeen:    make(map[string]bool),
		sourceMapURLs: make(map[string]bool),
		chunks:        make(map[string]bool),
		baseURLs:      make(map[string]bool),
	}
}

func (a *jsExtractAccumulator) addSecret(kind, raw, source string) {
	preview := maskSecretPreview(raw)
	key := kind + "|" + preview
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.secretSeen[key] || len(a.secretHints) >= 30 {
		return
	}
	a.secretSeen[key] = true
	a.secretHints = append(a.secretHints, jsSecretHint{
		Kind:    kind,
		Preview: preview,
		Source:  source,
	})
}

func maskSecretPreview(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "-----BEGIN") {
		if len(s) > 120 {
			return s[:120] + "…"
		}
		return s
	}
	if len(s) <= 10 {
		return s
	}
	return s[:6] + "…" + s[len(s)-4:]
}

// NewJSExtractTool constructs a read-only static endpoint, GraphQL, sourcemap,
// and secret-hint extractor powered by pure-Go JavaScript AST parsing
// (github.com/tdewolff/parse/v2/js).
func NewJSExtractTool(as *db.AssetStore, taskID int64, proxyFn func() string) actool.CoreTool {
	return NewJSExtractToolWithWorkDir(as, taskID, "", proxyFn)
}

// NewJSExtractToolWithWorkDir enables automatic SourceMap package.json ->
// offline CVE advisory lookup against workDir's host-shared advisory catalog.
func NewJSExtractToolWithWorkDir(as *db.AssetStore, taskID int64, workDir string, proxyFn func() string) actool.CoreTool {
	return readTool(JSExtractToolName,
		"基于纯 Go JS AST 解析器的前端路由/接口/GraphQL/tRPC/构建清单/SourceMap 解包与依赖 CVE 线索提取工具（最多 10 个入口 URL）：自动探测 10 类构建清单，按业务优先/Vendor 滞后双队列抓取脚本与异步 chunk，跨包回填 baseURL，自动解包可达 .js.map 提取源码路由与 package.json 并匹配离线 CVE 索引。",
		obj(map[string]any{
			"urls": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "待分析的页面或 JS 文件 URL 列表（最多 10 个）",
			},
			"follow_scripts": map[string]any{
				"type":        "boolean",
				"description": "可选：是否自动并发抓取关联 <script src>、构建清单与同源异步 chunk（默认 true）",
			},
			"max_bundles": map[string]any{
				"type":        "integer",
				"description": "可选：最多抓取的关联 JS 包数量（默认 15，上限 30）",
			},
			"check_sourcemaps": map[string]any{
				"type":        "boolean",
				"description": "可选：发现 sourceMappingURL 时是否做 HEAD 可达性检查（默认 true，最多查 8 个）",
			},
			"unpack_sourcemaps": map[string]any{
				"type":        "boolean",
				"description": "可选：可达 .js.map 时是否自动解包源码提取路由与 package.json 并匹配离线 CVE（默认 true）",
			},
			"auto_insert_assets": map[string]any{
				"type":        "boolean",
				"description": "可选：是否将提取到的端点自动去重写入任务 assets 台账（默认 false）",
			},
			"headers": map[string]any{
				"type":                 "object",
				"additionalProperties": map[string]any{"type": "string"},
				"description":          "可选：附带请求头（如 Authorization）",
			},
			"cookie": map[string]any{
				"type":        "string",
				"description": "可选：附带 Cookie 请求头用于提取登录后前端路由",
			},
		}, "urls"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URLs             []string          `json:"urls"`
				FollowScripts    *bool             `json:"follow_scripts"`
				MaxBundles       int               `json:"max_bundles"`
				CheckSourceMaps  *bool             `json:"check_sourcemaps"`
				UnpackSourceMaps *bool             `json:"unpack_sourcemaps"`
				AutoInsertAssets bool              `json:"auto_insert_assets"`
				Headers          map[string]string `json:"headers"`
				Cookie           string            `json:"cookie"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid js_extract input: %v", err)), nil
			}
			if len(a.URLs) == 0 {
				return actool.Errorf("urls 不能为空"), nil
			}
			if len(a.URLs) > jsExtractMaxTargets {
				a.URLs = a.URLs[:jsExtractMaxTargets]
			}
			follow := a.FollowScripts == nil || *a.FollowScripts
			checkMaps := a.CheckSourceMaps == nil || *a.CheckSourceMaps
			unpackMaps := a.UnpackSourceMaps == nil || *a.UnpackSourceMaps
			maxBundles := a.MaxBundles
			if maxBundles <= 0 {
				maxBundles = jsExtractDefaultBundles
			}
			if maxBundles > jsExtractMaxBundlesCap {
				maxBundles = jsExtractMaxBundlesCap
			}
			proxyURL := ""
			if proxyFn != nil {
				proxyURL = proxyFn()
			}
			client := buildGatedInventoryHTTPClient(proxyURL, reconProbeTimeout, true, as, taskID, nil)

			acc := newJSExtractAccumulator()
			seenMu := sync.Mutex{}
			seenURLs := make(map[string]bool)
			queuedSet := make(map[string]bool)
			var bizQueue []string
			var vendorQueue []string

			queueBundle := func(raw string) {
				seenMu.Lock()
				defer seenMu.Unlock()
				if seenURLs[raw] || queuedSet[raw] {
					return
				}
				if len(bizQueue)+len(vendorQueue) >= maxBundles*2 {
					return
				}
				queuedSet[raw] = true
				if isVendorBundleURL(raw) {
					vendorQueue = append(vendorQueue, raw)
				} else {
					bizQueue = append(bizQueue, raw)
				}
			}

			drainQueue := func(limit int) []string {
				seenMu.Lock()
				defer seenMu.Unlock()
				out := make([]string, 0, minInt(limit, len(bizQueue)+len(vendorQueue)))
				// Business chunks ALWAYS drain before vendor chunks.
				for len(bizQueue) > 0 && len(out) < limit {
					out = append(out, bizQueue[0])
					bizQueue = bizQueue[1:]
				}
				for len(vendorQueue) > 0 && len(out) < limit {
					out = append(out, vendorQueue[0])
					vendorQueue = vendorQueue[1:]
				}
				return out
			}

			fetchOne := func(rawURL string, allowDiscover bool) {
				normURL, err := normalizeTargetURL(rawURL)
				if err != nil {
					acc.mu.Lock()
					acc.errors = append(acc.errors, err.Error())
					acc.mu.Unlock()
					return
				}
				seenMu.Lock()
				if seenURLs[normURL] {
					seenMu.Unlock()
					return
				}
				seenURLs[normURL] = true
				seenMu.Unlock()

				allowed, reason := checkAssetGateForURL(as, taskID, normURL)
				if !allowed {
					acc.mu.Lock()
					acc.blocked = append(acc.blocked, fmt.Sprintf("%s (%s)", normURL, reason))
					acc.mu.Unlock()
					return
				}

				req, err := http.NewRequestWithContext(ctx, http.MethodGet, normURL, nil)
				if err != nil {
					acc.mu.Lock()
					acc.errors = append(acc.errors, err.Error())
					acc.mu.Unlock()
					return
				}
				applyOptionalRequestHeaders(req, a.Headers, a.Cookie)

				resp, err := client.Do(req)
				if err != nil {
					var gateErr *assetGateRedirectError
					acc.mu.Lock()
					if errors.As(err, &gateErr) {
						acc.blocked = append(acc.blocked, fmt.Sprintf("%s (%s)", gateErr.URL, gateErr.Reason))
					} else {
						acc.errors = append(acc.errors, fmt.Sprintf("%s: %v", normURL, err))
					}
					acc.mu.Unlock()
					return
				}
				bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, jsExtractMaxBodyBytes))
				if closeErr := resp.Body.Close(); closeErr != nil {
					log.Printf("[js_extract] close body %s: %v", normURL, closeErr)
				}
				if readErr != nil {
					acc.mu.Lock()
					acc.errors = append(acc.errors, fmt.Sprintf("%s: %v", normURL, readErr))
					acc.mu.Unlock()
					return
				}

				finalURL := normURL
				if resp.Request != nil && resp.Request.URL != nil {
					finalURL = resp.Request.URL.String()
				}
				acc.mu.Lock()
				acc.fetched = append(acc.fetched, normURL)
				acc.mu.Unlock()

				text := string(bodyBytes)
				ct := strings.ToLower(resp.Header.Get("Content-Type"))
				isHTML := strings.Contains(ct, "text/html") || looksLikeHTMLDocument(text)

				if isHTML {
					extractHTMLAndInlineJS(text, finalURL, acc, follow && allowDiscover, queueBundle)
				} else {
					analyzeJSContent(bodyBytes, text, finalURL, acc, follow && allowDiscover, queueBundle)
					extractTRPCAndBaseURLs(text, acc)
				}
			}

			// Stage 1: Fetch entry URLs (concurrently when multiple).
			runPool := func(urls []string, allowDiscover bool) {
				if len(urls) == 0 {
					return
				}
				sem := make(chan struct{}, jsExtractConcurrency)
				var wg sync.WaitGroup
				for _, u := range urls {
					wg.Add(1)
					go func(target string) {
						defer wg.Done()
						select {
						case sem <- struct{}{}:
							defer func() { <-sem }()
						case <-ctx.Done():
							return
						}
						fetchOne(target, allowDiscover)
					}(u)
				}
				wg.Wait()
			}

			runPool(a.URLs, true)

			// Stage 1b: Probe build manifests on the first entry origin (Vite/Next/Nuxt/Webpack).
			var manifestsFound []string
			if follow && len(a.URLs) > 0 {
				if firstNorm, err := normalizeTargetURL(a.URLs[0]); err == nil {
					if firstU, uerr := url.Parse(firstNorm); uerr == nil {
						mURLs, mBundles := discoverBuildManifestBundles(ctx, firstU, client, as, taskID, a.Headers, a.Cookie)
						manifestsFound = mURLs
						for _, mb := range mBundles {
							queueBundle(mb)
						}
					}
				}
			}

			// Stage 2: Fetch discovered <script src>, modulepreload, and manifest bundles
			// (business chunks first, vendor chunks second).
			stage2 := drainQueue(maxBundles)
			runPool(stage2, true)

			// Stage 3: Fetch newly discovered async chunks (capped by remaining budget).
			remaining := maxBundles - len(stage2)
			if remaining > 0 {
				stage3 := drainQueue(remaining)
				runPool(stage3, false)
			}

			// Cross-bundle baseURL backfill for unambiguous single client prefix.
			backfillCrossBundleEndpoints(acc)

			// Optional: Probe discovered sourceMappingURLs via gated HEAD, and unpack
			// accessible sourcemaps into verified endpoints + package.json -> CVE matches.
			var (
				sourceMaps        []jsSourceMapInfo
				sourcemapVerified []string
				pkgObservations   []jsPkgObservation
				cveMatches        []jsCVEMatchHint
			)
			mapCandidates := sortedCappedKeys(acc.sourceMapURLs, jsExtractMaxSourceMaps)
			if len(mapCandidates) > 0 {
				if checkMaps {
					sourceMaps = checkSourceMapAvailability(ctx, mapCandidates, as, taskID, proxyURL, a.Headers, a.Cookie)
					if unpackMaps {
						sourcemapVerified, pkgObservations, cveMatches = unpackAccessibleSourceMaps(
							ctx, sourceMaps, as, taskID, workDir, proxyURL, a.Headers, a.Cookie, acc,
						)
					}
				} else {
					for _, mu := range mapCandidates {
						sourceMaps = append(sourceMaps, jsSourceMapInfo{URL: mu})
					}
				}
			}

			endpoints := sortedCappedKeys(acc.endpoints, jsExtractMaxItemsPerCat)
			insertedAssets := 0
			if a.AutoInsertAssets && as != nil {
				insertedAssets = autoInsertJSEndpointAssets(as, taskID, a.URLs, endpoints)
			}

			sort.Strings(acc.fetched)
			sort.Strings(acc.blocked)
			sort.Strings(acc.errors)

			respObj := map[string]any{
				"fetched_count":               len(acc.fetched),
				"fetched_urls":                acc.fetched,
				"ast_parsed_count":            acc.astParsedCount,
				"build_manifests":             manifestsFound,
				"endpoints":                   endpoints,
				"sourcemap_verified_endpoints": sourcemapVerified,
				"external_urls":               sortedCappedKeys(acc.externalURLs, 40),
				"graphql_ops":                 sortedCappedKeys(acc.graphqlOps, 40),
				"params":                      sortedCappedKeys(acc.params, jsExtractMaxItemsPerCat),
				"config_keys":                 sortedCappedKeys(acc.configKeys, 40),
				"chunks":                      sortedCappedKeys(acc.chunks, 30),
				"secret_hints":                acc.secretHints,
				"sourcemaps":                  sourceMaps,
				"package_observations":        pkgObservations,
				"cve_matches":                 cveMatches,
				"auto_inserted_assets":        insertedAssets,
				"blocked_urls":                acc.blocked,
				"errors":                      acc.errors,
			}
			return jsonResult(respObj)
		})
}

func looksLikeHTMLDocument(text string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	return strings.HasPrefix(trimmed, "<!doctype html") ||
		strings.HasPrefix(trimmed, "<html") ||
		strings.Contains(trimmed[:minInt(len(trimmed), 512)], "<script")
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func resolveSameOrAnyScriptURL(baseU *url.URL, rawRef string, sameOriginOnly bool) string {
	src := strings.TrimSpace(rawRef)
	if src == "" || strings.HasPrefix(strings.ToLower(src), "data:") || strings.HasPrefix(strings.ToLower(src), "javascript:") {
		return ""
	}
	ref, err := url.Parse(src)
	if err != nil {
		return ""
	}
	resolved := baseU.ResolveReference(ref)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return ""
	}
	if sameOriginOnly && !strings.EqualFold(resolved.Host, baseU.Host) {
		return ""
	}
	return resolved.String()
}

func extractHTMLAndInlineJS(htmlText, pageURL string, acc *jsExtractAccumulator, discoverScripts bool, queueBundle func(string)) {
	baseU, baseErr := url.Parse(pageURL)
	if discoverScripts && baseErr == nil {
		for _, m := range scriptSrcRe.FindAllStringSubmatch(htmlText, 40) {
			if resolved := resolveSameOrAnyScriptURL(baseU, m[1], false); resolved != "" {
				queueBundle(resolved)
			}
		}
		for _, m := range modulePreloadRe.FindAllStringSubmatch(htmlText, 20) {
			if resolved := resolveSameOrAnyScriptURL(baseU, m[1], true); resolved != "" {
				queueBundle(resolved)
			}
		}
	}

	// Parse inline <script>...</script> blocks through the JS AST parser.
	for _, m := range inlineScriptRe.FindAllStringSubmatch(htmlText, 30) {
		if len(m) < 3 {
			continue
		}
		attrs := strings.ToLower(m[1])
		body := strings.TrimSpace(m[2])
		if body == "" {
			continue
		}
		if strings.Contains(attrs, "src=") {
			continue
		}
		if strings.Contains(attrs, "application/ld+json") || strings.Contains(attrs, "text/template") {
			continue
		}
		if strings.Contains(attrs, "application/json") {
			// e.g. __NEXT_DATA__ — extract config/endpoint/chunk hints without JS parse error.
			extractRegexJSArtifacts(body, pageURL, baseU, acc, discoverScripts, queueBundle)
			continue
		}
		analyzeJSContent([]byte(body), body, pageURL+"#inline", acc, discoverScripts, queueBundle)
	}

	// Also capture top-level HTML config keys/endpoint hints outside script tags.
	extractRegexJSArtifacts(htmlText, pageURL, baseU, acc, discoverScripts, queueBundle)
}

func analyzeJSContent(rawBytes []byte, text, sourceURL string, acc *jsExtractAccumulator, discoverChunks bool, queueBundle func(string)) {
	baseU, parseErr := url.Parse(sourceURL)
	if parseErr != nil {
		baseU = nil
	}

	// Always scan comments & raw text for sourceMappingURL and env identifier references
	// (AST strips comments and identifier expressions like NEXT_PUBLIC_API_BASE).
	if baseU != nil {
		for _, m := range sourceMapComment.FindAllStringSubmatch(text, 4) {
			if len(m) >= 2 {
				if resolved := resolveSameOrAnyScriptURL(baseU, m[1], true); resolved != "" {
					acc.mu.Lock()
					acc.sourceMapURLs[resolved] = true
					acc.mu.Unlock()
				}
			}
		}
	}
	for _, m := range jsConfigKeyRe.FindAllStringSubmatch(text, 100) {
		if len(m) >= 2 {
			acc.mu.Lock()
			acc.configKeys[m[1]] = true
			acc.mu.Unlock()
		}
	}

	// Pure-Go JS AST parse (handles ES2022+, template literals, dynamic calls, object literals).
	// Allocate a copy with +1 byte capacity as required by parse.NewInputBytes.
	buf := make([]byte, len(rawBytes), len(rawBytes)+1)
	copy(buf, rawBytes)
	ast, err := js.Parse(parse.NewInputBytes(buf), js.Options{})
	if err == nil && ast != nil {
		acc.mu.Lock()
		acc.astParsedCount++
		acc.mu.Unlock()

		v := &jsASTVisitor{
			sourceURL:      sourceURL,
			baseU:          baseU,
			acc:            acc,
			discoverChunks: discoverChunks,
			queueBundle:    queueBundle,
		}
		js.Walk(v, ast)
		return
	}

	// Graceful fallback if bundle was truncated at 1MB or uses non-standard syntax.
	extractRegexJSArtifacts(text, sourceURL, baseU, acc, discoverChunks, queueBundle)
}

type jsASTVisitor struct {
	sourceURL      string
	baseU          *url.URL
	acc            *jsExtractAccumulator
	discoverChunks bool
	queueBundle    func(string)
}

func (v *jsASTVisitor) Enter(n js.INode) js.IVisitor {
	switch node := n.(type) {
	case *js.CallExpr:
		v.inspectCallExpr(node)
	case *js.ObjectExpr:
		v.inspectObjectExpr(node)
	case *js.TemplateExpr:
		if s, ok := evalTemplateExpr(node); ok {
			v.classifyCandidateString(s, false)
		}
	case *js.BinaryExpr:
		if node.Op == js.AddToken {
			if s, ok := evalStringExpr(node); ok && strings.Contains(s, "/") {
				v.classifyCandidateString(s, false)
			}
		}
	case *js.LiteralExpr:
		if node.TokenType == js.StringToken {
			if s, ok := unquoteJSString(string(node.Data)); ok {
				v.classifyCandidateString(s, false)
			}
		}
	}
	return v
}

func (v *jsASTVisitor) Exit(js.INode) {}

func (v *jsASTVisitor) inspectCallExpr(call *js.CallExpr) {
	callee := strings.ToLower(extractCalleeName(call.X))
	if callee == "" || len(call.Args.List) == 0 {
		return
	}
	// Identify HTTP, WebSocket, and router navigation calls.
	argIdx := -1
	switch {
	case callee == "fetch" || callee == "import" || callee == "websocket" || callee == "eventsource":
		argIdx = 0
	case callee == "axios" || strings.HasPrefix(callee, "axios.") ||
		strings.HasSuffix(callee, ".get") || strings.HasSuffix(callee, ".post") ||
		strings.HasSuffix(callee, ".put") || strings.HasSuffix(callee, ".patch") ||
		strings.HasSuffix(callee, ".delete") || strings.HasSuffix(callee, ".request") ||
		strings.HasSuffix(callee, ".push") || strings.HasSuffix(callee, ".replace") ||
		callee == "navigate":
		argIdx = 0
	case callee == "open" || strings.HasSuffix(callee, ".open"):
		if len(call.Args.List) >= 2 {
			argIdx = 1
		}
	}
	if argIdx < 0 || argIdx >= len(call.Args.List) {
		return
	}
	argVal := call.Args.List[argIdx].Value
	if s, ok := evalStringExpr(argVal); ok {
		v.classifyCandidateString(s, true)
	}
}

func (v *jsASTVisitor) inspectObjectExpr(obj *js.ObjectExpr) {
	for _, prop := range obj.List {
		if prop.Name == nil || prop.Value == nil {
			continue
		}
		key := strings.ToLower(strings.Trim(prop.Name.String(), `"'`))
		if jsEndpointPropNames[key] {
			if s, ok := evalStringExpr(prop.Value); ok {
				v.classifyCandidateString(s, true)
			}
		}
	}
}

func extractCalleeName(expr js.IExpr) string {
	switch e := expr.(type) {
	case *js.Var:
		return string(e.Data)
	case *js.LiteralExpr:
		return string(e.Data)
	case *js.DotExpr:
		left := extractCalleeName(e.X)
		right := extractCalleeName(e.Y)
		if left != "" && right != "" {
			return left + "." + right
		}
		return right
	default:
		return ""
	}
}

func evalStringExpr(expr js.IExpr) (string, bool) {
	switch e := expr.(type) {
	case *js.LiteralExpr:
		if e.TokenType == js.StringToken {
			return unquoteJSString(string(e.Data))
		}
		return "", false
	case *js.TemplateExpr:
		return evalTemplateExpr(e)
	case *js.BinaryExpr:
		if e.Op != js.AddToken {
			return "", false
		}
		ls, lok := evalStringPart(e.X)
		rs, rok := evalStringPart(e.Y)
		if !lok && !rok {
			return "", false
		}
		return ls + rs, true
	default:
		return "", false
	}
}

func evalStringPart(expr js.IExpr) (string, bool) {
	if s, ok := evalStringExpr(expr); ok {
		return s, true
	}
	name := placeholderName(expr)
	if name != "" {
		return "{" + name + "}", false
	}
	return "{param}", false
}

func evalTemplateExpr(t *js.TemplateExpr) (string, bool) {
	var b strings.Builder
	for _, part := range t.List {
		chunk := cleanTemplateRawChunk(string(part.Value))
		b.WriteString(chunk)
		name := placeholderName(part.Expr)
		if name == "" {
			name = "param"
		}
		b.WriteString("{")
		b.WriteString(name)
		b.WriteString("}")
	}
	b.WriteString(cleanTemplateRawChunk(string(t.Tail)))
	out := b.String()
	return out, out != ""
}

func cleanTemplateRawChunk(raw string) string {
	s := raw
	if strings.HasPrefix(s, "`") {
		s = s[1:]
	} else if strings.HasPrefix(s, "}") {
		s = s[1:]
	}
	if strings.HasSuffix(s, "${") {
		s = s[:len(s)-2]
	} else if strings.HasSuffix(s, "`") {
		s = s[:len(s)-1]
	}
	return s
}

func placeholderName(expr js.IExpr) string {
	switch e := expr.(type) {
	case *js.Var:
		return sanitizePlaceholder(string(e.Data))
	case *js.DotExpr:
		return sanitizePlaceholder(extractCalleeName(e.Y))
	default:
		return ""
	}
}

func sanitizePlaceholder(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > 32 {
		return ""
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
			return ""
		}
	}
	return s
}

func unquoteJSString(raw string) (string, bool) {
	if len(raw) < 2 {
		return "", false
	}
	quote := raw[0]
	if (quote != '"' && quote != '\'') || raw[len(raw)-1] != quote {
		return "", false
	}
	inner := raw[1 : len(raw)-1]
	if quote == '"' {
		if uq, err := strconv.Unquote(raw); err == nil {
			return uq, true
		}
	}
	// Handle common escapes in single-quoted JS strings cleanly.
	r := strings.NewReplacer(`\'`, `'`, `\"`, `"`, `\/`, `/`, `\\`, `\`, `\n`, "\n", `\t`, "\t")
	return r.Replace(inner), true
}

func (v *jsASTVisitor) classifyCandidateString(raw string, highConfidence bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 4096 {
		return
	}

	// 1. Secret / cloud storage hints (safe redacted preview).
	scanSecretHints(s, v.sourceURL, v.acc)

	// 2. GraphQL operations inside string/template literals.
	for _, m := range jsGraphQLOpRe.FindAllStringSubmatch(s, 10) {
		if len(m) >= 3 {
			v.acc.mu.Lock()
			v.acc.graphqlOps[strings.ToLower(m[1])+" "+m[2]] = true
			v.acc.mu.Unlock()
		}
	}

	// 3. Async chunk discovery (Webpack / Vite / Next.js).
	if v.discoverChunks && v.baseU != nil && strings.Contains(s, ".js") && len(s) < 240 {
		for _, cm := range jsAsyncChunkRe.FindAllString(s, 8) {
			if resolved := resolveSameOrAnyScriptURL(v.baseU, cm, true); resolved != "" {
				v.acc.mu.Lock()
				v.acc.chunks[resolved] = true
				v.acc.mu.Unlock()
				v.queueBundle(resolved)
			}
		}
	}

	// Skip multiline text blocks (CSS, SVG, GraphQL query bodies) from URL path classification.
	if strings.ContainsAny(s, "\r\n \t<>") || len(s) > 220 {
		return
	}

	// Strip leading dynamic base placeholder like "{apiBase}/api/v1/users/{id}" -> "/api/v1/users/{id}".
	normalized := s
	if strings.HasPrefix(normalized, "{") {
		if closeIdx := strings.IndexByte(normalized, '}'); closeIdx > 0 && closeIdx+1 < len(normalized) && normalized[closeIdx+1] == '/' {
			normalized = normalized[closeIdx+1:]
		}
	}

	// 4. Absolute URLs (http/https/ws/wss).
	low := strings.ToLower(normalized)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") ||
		strings.HasPrefix(low, "ws://") || strings.HasPrefix(low, "wss://") {
		if isNoisyExternalURL(low) {
			return
		}
		if u, err := url.Parse(normalized); err == nil && u.Hostname() != "" {
			if v.baseU != nil && strings.EqualFold(u.Host, v.baseU.Host) {
				v.recordEndpoint(normalized)
			} else {
				v.acc.mu.Lock()
				v.acc.externalURLs[normalized] = true
				v.acc.mu.Unlock()
				if highConfidence {
					v.recordEndpoint(normalized)
				}
			}
			v.extractParamsFromPath(normalized)
		}
		return
	}

	// 5. Relative path endpoints.
	if !strings.HasPrefix(normalized, "/") || strings.HasPrefix(normalized, "//") || normalized == "/" {
		return
	}
	if hasStaticAssetSuffix(normalized) {
		return
	}
	if highConfidence || looksLikeAppEndpointPath(normalized) {
		v.recordEndpoint(normalized)
		v.extractParamsFromPath(normalized)
	}
}

func (v *jsASTVisitor) recordEndpoint(ep string) {
	v.acc.mu.Lock()
	v.acc.endpoints[ep] = true
	v.acc.mu.Unlock()
}

func (v *jsASTVisitor) extractParamsFromPath(ep string) {
	for _, m := range jsParamNameRe.FindAllStringSubmatch(ep, 20) {
		if len(m) >= 2 {
			v.acc.mu.Lock()
			v.acc.params[m[1]] = true
			v.acc.mu.Unlock()
		}
	}
	for _, m := range jsPathParamRe.FindAllStringSubmatch(ep, 10) {
		name := m[1]
		if name == "" {
			name = m[2]
		}
		if name != "" && name != "param" {
			v.acc.mu.Lock()
			v.acc.params[name] = true
			v.acc.mu.Unlock()
		}
	}
}

func hasStaticAssetSuffix(p string) bool {
	base := p
	if q := strings.IndexAny(base, "?#"); q >= 0 {
		base = base[:q]
	}
	low := strings.ToLower(base)
	for _, suf := range jsStaticExtSuffix {
		if strings.HasSuffix(low, suf) {
			return true
		}
	}
	return false
}

func isNoisyExternalURL(low string) bool {
	noisy := []string{
		"http://www.w3.org/", "https://www.w3.org/",
		"http://schemas.", "https://schemas.",
		"https://reactjs.org/", "https://fb.me/",
		"https://developer.mozilla.org/", "https://github.com/facebook/",
		"https://fonts.googleapis.com/", "https://fonts.gstatic.com/",
	}
	for _, n := range noisy {
		if strings.HasPrefix(low, n) {
			return true
		}
	}
	return false
}

func looksLikeAppEndpointPath(p string) bool {
	// Reject regexes, MIME types, or bare short tokens.
	if len(p) < 3 || strings.ContainsAny(p, "()*[]\\^") {
		return false
	}
	low := strings.ToLower(p)
	// Skip MIME-like strings such as "/json" or "/html".
	if strings.Count(low, "/") == 1 {
		seg := strings.TrimPrefix(low, "/")
		switch seg {
		case "json", "html", "xml", "plain", "octet-stream", "javascript", "css", "svg+xml", "x-www-form-urlencoded", "form-data":
			return false
		}
	}
	highSignalPrefixes := []string{
		"/api", "/v1/", "/v2/", "/v3/", "/v4/", "/graphql", "/admin", "/auth",
		"/oauth", "/sso", "/login", "/logout", "/register", "/token", "/session",
		"/internal", "/rest", "/rpc", "/trpc", "/ws", "/wss", "/socket",
		"/user", "/users", "/account", "/accounts", "/org", "/tenant", "/team",
		"/order", "/orders", "/invoice", "/invoices", "/payment", "/billing",
		"/file", "/files", "/upload", "/download", "/export", "/import",
		"/config", "/settings", "/debug", "/actuator", "/metrics", "/health",
		"/swagger", "/openapi", "/docs", "/webhook", "/callback", "/proxy",
		"/search", "/query", "/report", "/dashboard", "/manage", "/system",
	}
	for _, pre := range highSignalPrefixes {
		if strings.HasPrefix(low, pre) {
			return true
		}
	}
	// Multi-segment dynamic routes with query params or placeholders (e.g. /items/{id}, /projects/:id/members).
	if strings.Contains(p, "?") || strings.Contains(p, "{") || strings.Contains(p, "/:") {
		return true
	}
	return false
}

func scanSecretHints(text, sourceURL string, acc *jsExtractAccumulator) {
	for _, m := range jsAWSAccessKeyRe.FindAllStringSubmatch(text, 4) {
		acc.addSecret("aws_access_key", m[1], sourceURL)
	}
	for _, m := range jsGCPKeyRe.FindAllStringSubmatch(text, 4) {
		acc.addSecret("gcp_api_key", m[1], sourceURL)
	}
	for _, m := range jsGitHubTokenRe.FindAllStringSubmatch(text, 4) {
		acc.addSecret("github_token", m[1], sourceURL)
	}
	for _, m := range jsSlackTokenRe.FindAllStringSubmatch(text, 4) {
		acc.addSecret("slack_token", m[1], sourceURL)
	}
	for _, m := range jsJWTLiteralRe.FindAllStringSubmatch(text, 4) {
		acc.addSecret("hardcoded_jwt", m[1], sourceURL)
	}
	if jsPrivateKeyRe.MatchString(text) {
		acc.addSecret("private_key_material", "-----BEGIN PRIVATE KEY-----", sourceURL)
	}
	for _, m := range jsCloudBucketRe.FindAllString(text, 4) {
		acc.addSecret("cloud_storage_bucket", m, sourceURL)
	}
}

func extractRegexJSArtifacts(text, sourceURL string, baseU *url.URL, acc *jsExtractAccumulator, discoverChunks bool, queueBundle func(string)) {
	for _, m := range jsEndpointRe.FindAllStringSubmatch(text, 200) {
		if len(m) >= 2 {
			ep := strings.TrimSpace(m[1])
			if ep != "" && !hasStaticAssetSuffix(ep) {
				acc.mu.Lock()
				acc.endpoints[ep] = true
				acc.mu.Unlock()
			}
		}
	}
	for _, m := range jsFetchCallRe.FindAllStringSubmatch(text, 200) {
		if len(m) >= 2 {
			ep := strings.TrimSpace(m[1])
			if ep != "" && !hasStaticAssetSuffix(ep) {
				acc.mu.Lock()
				acc.endpoints[ep] = true
				acc.mu.Unlock()
			}
		}
	}
	for _, m := range jsParamNameRe.FindAllStringSubmatch(text, 200) {
		if len(m) >= 2 {
			acc.mu.Lock()
			acc.params[m[1]] = true
			acc.mu.Unlock()
		}
	}
	for _, m := range jsConfigKeyRe.FindAllStringSubmatch(text, 100) {
		if len(m) >= 2 {
			acc.mu.Lock()
			acc.configKeys[m[1]] = true
			acc.mu.Unlock()
		}
	}
	for _, m := range jsGraphQLOpRe.FindAllStringSubmatch(text, 20) {
		if len(m) >= 3 {
			acc.mu.Lock()
			acc.graphqlOps[strings.ToLower(m[1])+" "+m[2]] = true
			acc.mu.Unlock()
		}
	}
	if discoverChunks && baseU != nil {
		for _, cm := range jsAsyncChunkRe.FindAllString(text, 20) {
			if resolved := resolveSameOrAnyScriptURL(baseU, cm, true); resolved != "" {
				queueBundle(resolved)
			}
		}
	}
	scanSecretHints(text, sourceURL, acc)
}

func checkSourceMapAvailability(
	ctx context.Context,
	urls []string,
	as *db.AssetStore,
	taskID int64,
	proxyURL string,
	headers map[string]string,
	cookie string,
) []jsSourceMapInfo {
	client := buildGatedInventoryHTTPClient(proxyURL, jsExtractSourceMapTimeout, false, as, taskID, nil)
	out := make([]jsSourceMapInfo, 0, len(urls))
	for _, u := range urls {
		if ok, _ := checkAssetGateForURL(as, taskID, u); !ok {
			continue
		}
		hctx, cancel := context.WithTimeout(ctx, jsExtractSourceMapTimeout)
		req, err := http.NewRequestWithContext(hctx, http.MethodHead, u, nil)
		if err != nil {
			cancel()
			continue
		}
		applyOptionalRequestHeaders(req, headers, cookie)
		resp, derr := client.Do(req)
		if derr != nil {
			cancel()
			out = append(out, jsSourceMapInfo{URL: u, Accessible: false})
			continue
		}
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Printf("[js_extract] close sourcemap head %s: %v", u, closeErr)
		}
		cancel()
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		accessible := resp.StatusCode == http.StatusOK && !strings.Contains(ct, "text/html")
		out = append(out, jsSourceMapInfo{
			URL:        u,
			Accessible: accessible,
			StatusCode: resp.StatusCode,
		})
	}
	return out
}

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const (
	jsExtractMaxSourceMapBytes = 8 * 1024 * 1024 // 8 MiB cap per .js.map
	jsExtractMaxUnpackMaps     = 4
	jsExtractMaxUnpackFiles    = 60
)

var (
	jsBuildManifestPaths = []string{
		"/.vite/manifest.json",
		"/vite-manifest.json",
		"/asset-manifest.json",
		"/_next/static/build-manifest.json",
		"/_next/static/app-build-manifest.json",
		"/_nuxt/builds/latest.json",
		"/ngsw.json",
		"/build/manifest.json",
		"/webpack-manifest.json",
		"/manifest.json",
	}
	jsTRPCRe    = regexp.MustCompile(`\btrpc\.([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+){0,4})\.(?:useQuery|useMutation|useInfiniteQuery|query|mutate)\b`)
	jsBaseURLRe = regexp.MustCompile(`(?i)\b(?:baseURL|prefixUrl|apiBase|API_BASE_URL)\s*[:=]\s*["'` + "`" + `]((?:https?://[^"'` + "`" + `\s]+|/[a-zA-Z0-9._/-]+))["'` + "`" + `]`)
	jsVendorRe  = regexp.MustCompile(`(?i)(?:^|[/_.-])(?:vendor|vendors|chunk-vendors|polyfill|polyfills|runtime|framework|react-dom|lodash|moment|antd|element-ui|element-plus|echarts|monaco|three|jquery|bootstrap|core-js)(?:[._-]|$)`)
)

// jsPkgObservation captures one frontend dependency version extracted from a
// SourceMap-embedded package.json.
type jsPkgObservation struct {
	Name          string `json:"name"`
	RawSpec       string `json:"raw_spec"`
	ParsedVersion string `json:"parsed_version"`
	IsRangeSpec   bool   `json:"is_range_spec,omitempty"`
	Source        string `json:"source"`
}

// jsCVEMatchHint links an extracted SourceMap package.json dependency to a
// host-shared offline advisory match (INV-008: verification reference only).
type jsCVEMatchHint struct {
	Package          string `json:"package"`
	ObservedVersion  string `json:"observed_version"`
	IsRangeSpec      bool   `json:"is_range_spec,omitempty"`
	AdvisoryID       string `json:"advisory_id"`
	Severity         string `json:"severity,omitempty"`
	KEV              bool   `json:"kev,omitempty"`
	Summary          string `json:"summary,omitempty"`
	AffectedVersions string `json:"affected_versions,omitempty"`
	VerificationNote string `json:"verification_note"`
}

// isVendorBundleURL detects third-party vendor chunks so business chunks are
// always fetched and parsed ahead of vendor bundles.
func isVendorBundleURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	path := rawURL
	if err == nil && u.Path != "" {
		path = u.Path
	}
	return jsVendorRe.MatchString(path)
}

// discoverBuildManifestBundles probes standard Vite/Next/Nuxt/Webpack/CRA build
// manifests on the target origin to uncover lazy-loaded JS chunks not referenced
// in the initial HTML.
func discoverBuildManifestBundles(
	ctx context.Context,
	originURL *url.URL,
	client *http.Client,
	as *db.AssetStore,
	taskID int64,
	headers map[string]string,
	cookie string,
) (manifestURLs []string, bundleURLs []string) {
	if originURL == nil || originURL.Hostname() == "" || client == nil {
		return nil, nil
	}
	baseOrigin := &url.URL{Scheme: originURL.Scheme, Host: originURL.Host}
	seenBundles := make(map[string]bool)

	for _, relPath := range jsBuildManifestPaths {
		if ctx.Err() != nil {
			break
		}
		target := baseOrigin.ResolveReference(&url.URL{Path: relPath}).String()
		if ok, _ := checkAssetGateForURL(as, taskID, target); !ok {
			continue
		}
		mctx, cancel := context.WithTimeout(ctx, jsExtractSourceMapTimeout)
		req, err := http.NewRequestWithContext(mctx, http.MethodGet, target, nil)
		if err != nil {
			cancel()
			continue
		}
		applyOptionalRequestHeaders(req, headers, cookie)
		resp, derr := client.Do(req)
		if derr != nil {
			cancel()
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		_ = resp.Body.Close()
		cancel()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		trimmed := strings.TrimSpace(string(body))
		if strings.Contains(ct, "text/html") || !strings.HasPrefix(trimmed, "{") {
			continue
		}
		var doc any
		if json.Unmarshal(body, &doc) != nil {
			continue
		}
		foundAny := false
		collectManifestJSRefs(doc, baseOrigin, func(u string) {
			if !seenBundles[u] {
				seenBundles[u] = true
				bundleURLs = append(bundleURLs, u)
				foundAny = true
			}
		})
		if foundAny {
			manifestURLs = append(manifestURLs, target)
		}
	}
	return manifestURLs, bundleURLs
}

func collectManifestJSRefs(node any, baseOrigin *url.URL, emit func(string)) {
	switch v := node.(type) {
	case map[string]any:
		for _, child := range v {
			collectManifestJSRefs(child, baseOrigin, emit)
		}
	case []any:
		for _, child := range v {
			collectManifestJSRefs(child, baseOrigin, emit)
		}
	case string:
		s := strings.TrimSpace(v)
		low := strings.ToLower(s)
		if !strings.HasSuffix(low, ".js") && !strings.HasSuffix(low, ".mjs") {
			return
		}
		if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
			if resolved := resolveSameOrAnyScriptURL(baseOrigin, s, true); resolved != "" {
				emit(resolved)
			}
			return
		}
		if !strings.HasPrefix(s, "/") {
			s = "/" + s
		}
		if resolved := resolveSameOrAnyScriptURL(baseOrigin, s, true); resolved != "" {
			emit(resolved)
		}
	}
}

// extractTRPCAndBaseURLs extracts tRPC router procedure paths and client baseURL
// bindings so relative endpoints discovered in sibling chunks can be backfilled.
func extractTRPCAndBaseURLs(text string, acc *jsExtractAccumulator) {
	for _, m := range jsTRPCRe.FindAllStringSubmatch(text, 40) {
		if len(m) >= 2 {
			proc := strings.TrimSpace(m[1])
			if proc != "" {
				acc.mu.Lock()
				acc.endpoints["/api/trpc/"+proc] = true
				acc.mu.Unlock()
			}
		}
	}
	for _, m := range jsBaseURLRe.FindAllStringSubmatch(text, 10) {
		if len(m) >= 2 {
			base := strings.TrimRight(strings.TrimSpace(m[1]), "/")
			if base != "" && base != "/" {
				acc.mu.Lock()
				acc.baseURLs[base] = true
				acc.mu.Unlock()
			}
		}
	}
}

// backfillCrossBundleEndpoints combines discovered client baseURL prefixes with
// relative endpoints when an unambiguous single baseURL prefix exists.
func backfillCrossBundleEndpoints(acc *jsExtractAccumulator) {
	acc.mu.Lock()
	defer acc.mu.Unlock()
	if len(acc.baseURLs) != 1 {
		return
	}
	var prefix string
	for k := range acc.baseURLs {
		prefix = k
	}
	if !strings.HasPrefix(prefix, "/") {
		return
	}
	var added []string
	for ep := range acc.endpoints {
		if !strings.HasPrefix(ep, "/") || strings.HasPrefix(ep, prefix+"/") || ep == prefix {
			continue
		}
		if strings.HasPrefix(ep, "/api/") || strings.HasPrefix(ep, "/v1/") || strings.HasPrefix(ep, "/v2/") {
			continue
		}
		added = append(added, prefix+ep)
	}
	for _, ep := range added {
		acc.endpoints[ep] = true
	}
}

type sourceMapV3 struct {
	Version        int      `json:"version"`
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
}

// unpackAccessibleSourceMaps downloads accessible .js.map files, extracts
// non-node_modules sourcesContent into the AST analyzer (tagging endpoints as
// sourcemap_verified), and parses embedded package.json files into dependency
// observations for deterministic CVE lookup.
func unpackAccessibleSourceMaps(
	ctx context.Context,
	maps []jsSourceMapInfo,
	as *db.AssetStore,
	taskID int64,
	workDir string,
	proxyURL string,
	headers map[string]string,
	cookie string,
	acc *jsExtractAccumulator,
) (verifiedEndpoints []string, pkgObs []jsPkgObservation, cveMatches []jsCVEMatchHint) {
	client := buildGatedInventoryHTTPClient(proxyURL, reconProbeTimeout, false, as, taskID, nil)
	verifiedSet := make(map[string]bool)
	pkgSeen := make(map[string]bool)
	unpackedMaps := 0
	unpackedFiles := 0

	for _, sm := range maps {
		if !sm.Accessible || unpackedMaps >= jsExtractMaxUnpackMaps || ctx.Err() != nil {
			continue
		}
		if ok, _ := checkAssetGateForURL(as, taskID, sm.URL); !ok {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, sm.URL, nil)
		if err != nil {
			continue
		}
		applyOptionalRequestHeaders(req, headers, cookie)
		resp, derr := client.Do(req)
		if derr != nil {
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, jsExtractMaxSourceMapBytes))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		var doc sourceMapV3
		if json.Unmarshal(raw, &doc) != nil || len(doc.SourcesContent) == 0 {
			continue
		}
		unpackedMaps++
		baseU, _ := url.Parse(sm.URL)

		for idx, content := range doc.SourcesContent {
			if unpackedFiles >= jsExtractMaxUnpackFiles || strings.TrimSpace(content) == "" {
				break
			}
			srcName := fmt.Sprintf("source_%d.js", idx)
			if idx < len(doc.Sources) && strings.TrimSpace(doc.Sources[idx]) != "" {
				srcName = strings.TrimSpace(doc.Sources[idx])
			}
			lowName := strings.ToLower(srcName)

			// Extract package.json dependencies (including inside node_modules/<pkg>/package.json).
			if strings.HasSuffix(lowName, "package.json") {
				for _, obs := range parsePackageJSONObservations([]byte(content), sm.URL+"#"+srcName) {
					key := obs.Name + "@" + obs.ParsedVersion
					if !pkgSeen[key] {
						pkgSeen[key] = true
						pkgObs = append(pkgObs, obs)
					}
				}
				continue
			}

			// Skip third-party node_modules source files when extracting app routes.
			if strings.Contains(lowName, "node_modules/") || strings.Contains(lowName, "webpack/runtime") {
				continue
			}
			if !isUnpackableSourceFile(lowName) {
				continue
			}
			unpackedFiles++
			subAcc := newJSExtractAccumulator()
			analyzeJSContent([]byte(content), content, sm.URL+"#"+srcName, subAcc, false, func(string) {})
			extractTRPCAndBaseURLs(content, subAcc)
			if baseU != nil {
				for ep := range subAcc.endpoints {
					verifiedSet[ep] = true
					acc.mu.Lock()
					acc.endpoints[ep] = true
					acc.mu.Unlock()
				}
				for p := range subAcc.params {
					acc.mu.Lock()
					acc.params[p] = true
					acc.mu.Unlock()
				}
				for op := range subAcc.graphqlOps {
					acc.mu.Lock()
					acc.graphqlOps[op] = true
					acc.mu.Unlock()
				}
				for _, sh := range subAcc.secretHints {
					acc.addSecret(sh.Kind, sh.Preview, sh.Source)
				}
			}
		}
	}

	verifiedEndpoints = sortedCappedKeys(verifiedSet, jsExtractMaxItemsPerCat)
	if len(pkgObs) > 0 && strings.TrimSpace(workDir) != "" {
		cveMatches = matchSourceMapPackagesToAdvisories(ctx, workDir, pkgObs)
	}
	return verifiedEndpoints, pkgObs, cveMatches
}

func isUnpackableSourceFile(lowName string) bool {
	for _, ext := range []string{".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"} {
		if strings.HasSuffix(lowName, ext) {
			return true
		}
	}
	return false
}

// parsePackageJSONObservations extracts concrete package versions from either a
// root package.json (dependencies/devDependencies/peerDependencies) or a
// library's own package.json (name + version).
func parsePackageJSONObservations(raw []byte, source string) []jsPkgObservation {
	var doc struct {
		Name             string            `json:"name"`
		Version          string            `json:"version"`
		Dependencies     map[string]string `json:"dependencies"`
		DevDependencies  map[string]string `json:"devDependencies"`
		PeerDependencies map[string]string `json:"peerDependencies"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var out []jsPkgObservation
	add := func(name, spec string) {
		name = strings.TrimSpace(name)
		spec = strings.TrimSpace(spec)
		if name == "" || spec == "" {
			return
		}
		parsed, isRange, ok := normalizePackageSemVer(spec)
		if !ok {
			return
		}
		out = append(out, jsPkgObservation{
			Name:          strings.ToLower(name),
			RawSpec:       spec,
			ParsedVersion: parsed,
			IsRangeSpec:   isRange,
			Source:        source,
		})
	}
	if doc.Name != "" && doc.Version != "" {
		add(doc.Name, doc.Version)
	}
	for k, v := range doc.Dependencies {
		add(k, v)
	}
	for k, v := range doc.DevDependencies {
		add(k, v)
	}
	for k, v := range doc.PeerDependencies {
		add(k, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func normalizePackageSemVer(raw string) (ver string, isRange bool, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "*" || strings.EqualFold(s, "latest") || strings.Contains(s, "://") || strings.HasPrefix(s, "workspace:") || strings.HasPrefix(s, "file:") {
		return "", false, false
	}
	if strings.HasPrefix(s, "^") || strings.HasPrefix(s, "~") || strings.HasPrefix(s, ">=") || strings.HasPrefix(s, "<=") || strings.Contains(s, "||") {
		isRange = true
	}
	s = strings.TrimLeft(s, "^~>=<vV ")
	if idx := strings.IndexAny(s, " ,|"); idx > 0 {
		s = s[:idx]
		isRange = true
	}
	if _, parsedOK := parseComparableVersion(s); !parsedOK {
		return "", isRange, false
	}
	return s, isRange, true
}

func matchSourceMapPackagesToAdvisories(ctx context.Context, workDir string, obs []jsPkgObservation) []jsCVEMatchHint {
	const maxPackagesToQuery = 25
	const maxMatches = 20
	var matches []jsCVEMatchHint
	seen := make(map[string]bool)

	for i, pkg := range obs {
		if i >= maxPackagesToQuery || len(matches) >= maxMatches || ctx.Err() != nil {
			break
		}
		recs, _, err := queryLocalAdvisories(ctx, workDir, advisoryQueryParams{
			Product: pkg.Name,
			Version: pkg.ParsedVersion,
			Limit:   5,
		})
		if err != nil {
			continue
		}
		for _, r := range recs {
			key := pkg.Name + "|" + r.ID
			if seen[key] {
				continue
			}
			seen[key] = true
			note := "INV-008：仅作 SourceMap 依赖版本线索，严禁凭版本号直接报洞，须实测验证受影响接口/功能后再 report_finding"
			if pkg.IsRangeSpec {
				note = "INV-008：package.json 为范围声明(" + pkg.RawSpec + ")，实际运行版本可能已打补丁，须实测确认"
			}
			matches = append(matches, jsCVEMatchHint{
				Package:          pkg.Name,
				ObservedVersion:  pkg.ParsedVersion,
				IsRangeSpec:      pkg.IsRangeSpec,
				AdvisoryID:       r.ID,
				Severity:         r.Severity,
				KEV:              r.KEV,
				Summary:          r.Summary,
				AffectedVersions: r.AffectedVersions,
				VerificationNote: note,
			})
			if len(matches) >= maxMatches {
				break
			}
		}
	}
	return matches
}

// autoInsertJSEndpointAssets optionally upserts discovered endpoints into the
// task's assets table as endpoint records (strictly respecting EvaluateAssetGate).
func autoInsertJSEndpointAssets(as *db.AssetStore, taskID int64, entryURLs, endpoints []string) int {
	if as == nil || len(entryURLs) == 0 || len(endpoints) == 0 {
		return 0
	}
	baseU, err := url.Parse(entryURLs[0])
	if err != nil || baseU.Hostname() == "" {
		return 0
	}
	inserted := 0
	limit := minInt(len(endpoints), 50)
	for _, ep := range endpoints[:limit] {
		full := ep
		if strings.HasPrefix(ep, "/") {
			full = baseU.ResolveReference(&url.URL{Path: ep}).String()
		}
		if ok, _ := checkAssetGateForURL(as, taskID, full); !ok {
			continue
		}
		u, uerr := url.Parse(full)
		if uerr != nil || u.Hostname() == "" {
			continue
		}
		if _, err := as.UpsertEndpoint(db.UpsertEndpointReq{
			URL:    full,
			Method: http.MethodGet,
			TaskID: taskID,
		}); err != nil {
			log.Printf("[js_extract] upsert endpoint %s: %v", full, err)
			continue
		}
		inserted++
	}
	return inserted
}

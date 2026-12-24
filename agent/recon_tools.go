package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	ReconProbeToolName      = "recon_probe"
	JSExtractToolName       = "js_extract"
	reconProbeMaxTargets    = 20
	reconProbeConcurrency   = 5
	reconProbeTimeout       = 8 * time.Second
	reconProbeMaxBodyBytes  = 256 * 1024
	reconFaviconMaxBytes    = 128 * 1024
	reconFaviconTimeout     = 3 * time.Second
	reconMaxRedirectHops    = 3
	reconCommonPathTimeout  = 4 * time.Second
	reconCommonPathMaxBytes = 32 * 1024

	reconBrowserUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

var (
	htmlTitleRe     = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	wsSpaceCollapse = regexp.MustCompile(`\s+`)

	reconCommonProbePaths = []string{
		"/robots.txt",
		"/openapi.json",
		"/swagger.json",
		"/graphql",
		"/actuator/health",
	}

	reconInterestingHeaderKeys = []string{
		"Server",
		"X-Powered-By",
		"Content-Type",
		"X-Frame-Options",
		"Content-Security-Policy",
		"Strict-Transport-Security",
		"Access-Control-Allow-Origin",
		"WWW-Authenticate",
		"X-AspNet-Version",
		"X-Jenkins",
	}
)

type assetGateRedirectError struct {
	URL    string
	Reason string
}

func (e *assetGateRedirectError) Error() string {
	return fmt.Sprintf("redirect blocked by asset gate: %s (%s)", e.URL, e.Reason)
}

// buildGatedInventoryHTTPClient builds an HTTP client that checks EvaluateAssetGate
// on every redirect hop when followRedirects is enabled, ensuring out-of-scope
// 3xx redirects can never bypass asset intercept rules.
func buildGatedInventoryHTTPClient(
	proxyURL string,
	timeout time.Duration,
	followRedirects bool,
	as *db.AssetStore,
	taskID int64,
	onHop func(hopURL string),
) *http.Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // authorized targets frequently use internal/staging certs
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 15 * time.Second,
		}).DialContext,
		MaxIdleConns:        16,
		IdleConnTimeout:     15 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	if p := strings.TrimSpace(proxyURL); p != "" {
		if pu, err := url.Parse(p); err == nil && pu.Scheme != "" && pu.Host != "" {
			transport.Proxy = http.ProxyURL(pu)
		}
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}
	if !followRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		return client
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= reconMaxRedirectHops {
			return http.ErrUseLastResponse
		}
		nextURL := req.URL.String()
		allowed, reason := checkAssetGateForURL(as, taskID, nextURL)
		if !allowed {
			return &assetGateRedirectError{URL: nextURL, Reason: reason}
		}
		if onHop != nil {
			onHop(nextURL)
		}
		return nil
	}
	return client
}

func applyOptionalRequestHeaders(req *http.Request, headers map[string]string, cookie string) {
	req.Header.Set("User-Agent", reconBrowserUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	for k, v := range headers {
		k = strings.TrimSpace(k)
		if k == "" || strings.EqualFold(k, "Host") {
			continue
		}
		req.Header.Set(k, v)
	}
	if c := strings.TrimSpace(cookie); c != "" && req.Header.Get("Cookie") == "" {
		req.Header.Set("Cookie", c)
	}
}

func checkAssetGateForURL(as *db.AssetStore, taskID int64, rawURL string) (bool, string) {
	if as == nil {
		return true, ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false, "invalid URL"
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	var domains, ips []string
	if ip := net.ParseIP(host); ip != nil {
		ips = append(ips, host)
	} else if host != "" {
		domains = append(domains, host)
	}
	blockRules, err := as.ListAssetInterceptRules()
	if err != nil {
		return true, ""
	}
	var allowRules []db.AssetInterceptRule
	if taskID > 0 {
		if tb, ta, err := as.TaskInterceptRulesSplit(taskID); err == nil {
			blockRules = append(blockRules, tb...)
			allowRules = ta
		}
	}
	decision := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, []string{rawURL})
	return decision.Allowed, decision.Reason
}

func normalizeTargetURL(raw string) (string, error) {
	u, _, err := normalizeTargetURLWithSchemeInfo(raw)
	return u, err
}

func normalizeTargetURLWithSchemeInfo(raw string) (normalized string, schemeInferred bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, fmt.Errorf("empty target")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
		schemeInferred = true
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "", schemeInferred, fmt.Errorf("invalid target URL %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", schemeInferred, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	return u.String(), schemeInferred, nil
}

type reconProbedPath struct {
	Path        string `json:"path"`
	StatusCode  int    `json:"status_code"`
	ContentType string `json:"content_type,omitempty"`
	Size        int64  `json:"size,omitempty"`
}

type reconProbeResult struct {
	Target           string            `json:"target"`
	URL              string            `json:"url"`
	FinalURL         string            `json:"final_url,omitempty"`
	RedirectChain    []string          `json:"redirect_chain,omitempty"`
	Allowed          bool              `json:"allowed"`
	BlockedReason    string            `json:"blocked_reason,omitempty"`
	IP               string            `json:"ip,omitempty"`
	StatusCode       int               `json:"status_code,omitempty"`
	ContentLength    int64             `json:"content_length,omitempty"`
	ContentType      string            `json:"content_type,omitempty"`
	Location         string            `json:"location,omitempty"`
	Title            string            `json:"title,omitempty"`
	Server           string            `json:"server,omitempty"`
	FaviconHash      string            `json:"favicon_hash,omitempty"`
	Technologies     []string          `json:"technologies,omitempty"`
	Components       []DetectedTech    `json:"components,omitempty"`
	Headers          map[string]string `json:"headers,omitempty"`
	CookieNames      []string          `json:"cookie_names,omitempty"`
	CertNames        []string          `json:"cert_names,omitempty"`
	InterestingPaths []reconProbedPath `json:"interesting_paths,omitempty"`
	AssetID          int64             `json:"asset_id,omitempty"`
	Error            string            `json:"error,omitempty"`
}

func extractHTMLTitle(body string) string {
	m := htmlTitleRe.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	t := strings.TrimSpace(wsSpaceCollapse.ReplaceAllString(m[1], " "))
	if r := []rune(t); len(r) > 120 {
		t = string(r[:120]) + "…"
	}
	return t
}

func extractCompactHeadersAndCookies(h http.Header) (map[string]string, []string) {
	out := make(map[string]string)
	for _, k := range reconInterestingHeaderKeys {
		if v := strings.TrimSpace(h.Get(k)); v != "" {
			if len(v) > 200 {
				v = v[:200] + "…"
			}
			out[k] = v
		}
	}
	if len(out) == 0 {
		out = nil
	}
	seenCookies := make(map[string]bool)
	for _, raw := range h.Values("Set-Cookie") {
		if eq := strings.IndexByte(raw, '='); eq > 0 {
			name := strings.TrimSpace(raw[:eq])
			if name != "" {
				seenCookies[name] = true
			}
		}
	}
	return out, sortedCappedKeys(seenCookies, 20)
}

type reconProbeOpts struct {
	Persist          bool
	FollowRedirects  bool
	FetchFavicon     bool
	ProbeCommonPaths bool
	Headers          map[string]string
	Cookie           string
	ProxyURL         string
}

// NewReconProbeTool constructs the host-side batched HTTP service inventory &
// fingerprinting tool powered by projectdiscovery/wappalyzergo +
// chainreactors/fingers (fingers + EHole + Favicon hash).
// Enforces asset gate rules before every request/redirect and automatically
// upserts discovered live services into the task's assets table.
func NewReconProbeTool(as *db.AssetStore, taskID int64, proxyFn func() string) actool.CoreTool {
	return writeTool(ReconProbeToolName,
		"批量 HTTP 存活、Wappalyzer+Fingers+EHole+Favicon 多引擎指纹识别与证书探测并自动入库（最多 20 个目标/次）：缺协议自动 https→http 回退，每跳重定向均校验资产拦截闸门，提取精确组件版本号（可直接喂给 cve_lookup）、Favicon Hash、安全响应头与 TLS SAN，并合并写入 assets 资产台账。",
		obj(map[string]any{
			"targets": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "待探测的 URL 或主机列表（最多 20 个，缺协议默认先试 https://，连接失败自动回退 http://）",
			},
			"persist": map[string]any{
				"type":        "boolean",
				"description": "可选：是否自动写入资产表（默认 true）",
			},
			"follow_redirects": map[string]any{
				"type":        "boolean",
				"description": "可选：是否安全跟随最多 3 跳重定向（每跳校验资产闸门，默认 true）",
			},
			"fetch_favicon": map[string]any{
				"type":        "boolean",
				"description": "可选：是否顺带拉取 favicon 计算 MMH3 哈希并做图标指纹识别（默认 true）",
			},
			"probe_common_paths": map[string]any{
				"type":        "boolean",
				"description": "可选：是否探测 /robots.txt、/openapi.json、/swagger.json、/graphql、/actuator/health（默认 false）",
			},
			"headers": map[string]any{
				"type":                 "object",
				"additionalProperties": map[string]any{"type": "string"},
				"description":          "可选：附带请求头（如 Authorization）",
			},
			"cookie": map[string]any{
				"type":        "string",
				"description": "可选：附带 Cookie 请求头用于探测登录态页面",
			},
		}, "targets"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Targets          []string          `json:"targets"`
				Persist          *bool             `json:"persist"`
				FollowRedirects  *bool             `json:"follow_redirects"`
				FetchFavicon     *bool             `json:"fetch_favicon"`
				ProbeCommonPaths *bool             `json:"probe_common_paths"`
				Headers          map[string]string `json:"headers"`
				Cookie           string            `json:"cookie"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid recon_probe input: %v", err)), nil
			}
			if len(a.Targets) == 0 {
				return actool.Errorf("targets 不能为空"), nil
			}
			if len(a.Targets) > reconProbeMaxTargets {
				a.Targets = a.Targets[:reconProbeMaxTargets]
			}
			proxyURL := ""
			if proxyFn != nil {
				proxyURL = proxyFn()
			}
			opts := reconProbeOpts{
				Persist:          a.Persist == nil || *a.Persist,
				FollowRedirects:  a.FollowRedirects == nil || *a.FollowRedirects,
				FetchFavicon:     a.FetchFavicon == nil || *a.FetchFavicon,
				ProbeCommonPaths: a.ProbeCommonPaths != nil && *a.ProbeCommonPaths,
				Headers:          a.Headers,
				Cookie:           a.Cookie,
				ProxyURL:         proxyURL,
			}

			results := make([]reconProbeResult, len(a.Targets))
			sem := make(chan struct{}, reconProbeConcurrency)
			var wg sync.WaitGroup
			for i, raw := range a.Targets {
				wg.Add(1)
				go func(idx int, target string) {
					defer wg.Done()
					select {
					case sem <- struct{}{}:
						defer func() { <-sem }()
					case <-ctx.Done():
						results[idx] = reconProbeResult{Target: target, Error: ctx.Err().Error()}
						return
					}
					results[idx] = probeOneInventoryTarget(ctx, as, taskID, target, opts)
				}(i, raw)
			}
			wg.Wait()
			return jsonResult(map[string]any{
				"count":   len(results),
				"results": results,
			})
		})
}

func probeOneInventoryTarget(ctx context.Context, as *db.AssetStore, taskID int64, raw string, opts reconProbeOpts) reconProbeResult {
	res := reconProbeResult{Target: raw}
	normURL, schemeInferred, err := normalizeTargetURLWithSchemeInfo(raw)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.URL = normURL
	allowed, reason := checkAssetGateForURL(as, taskID, normURL)
	res.Allowed = allowed
	if !allowed {
		res.BlockedReason = reason
		return res
	}

	if u, perr := url.Parse(normURL); perr == nil && u.Hostname() != "" {
		if net.ParseIP(u.Hostname()) != nil {
			res.IP = u.Hostname()
		} else {
			rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			addrs, lerr := net.DefaultResolver.LookupHost(rctx, u.Hostname())
			cancel()
			if lerr == nil && len(addrs) > 0 {
				res.IP = addrs[0]
			}
		}
	}

	doFetch := func(targetURL string) (*http.Response, []string, error) {
		var hops []string
		client := buildGatedInventoryHTTPClient(opts.ProxyURL, reconProbeTimeout, opts.FollowRedirects, as, taskID, func(hop string) {
			hops = append(hops, hop)
		})
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if rerr != nil {
			return nil, nil, rerr
		}
		applyOptionalRequestHeaders(req, opts.Headers, opts.Cookie)
		resp, derr := client.Do(req)
		return resp, hops, derr
	}

	resp, hops, err := doFetch(normURL)
	// Automatic https -> http fallback when caller omitted scheme and HTTPS failed to connect.
	if err != nil && schemeInferred && strings.HasPrefix(normURL, "https://") {
		var gateErr *assetGateRedirectError
		if !errors.As(err, &gateErr) {
			httpURL := "http://" + strings.TrimPrefix(normURL, "https://")
			okHTTP, reasonHTTP := checkAssetGateForURL(as, taskID, httpURL)
			if !okHTTP {
				res.Allowed = false
				res.BlockedReason = reasonHTTP
				return res
			}
			resp2, hops2, err2 := doFetch(httpURL)
			if err2 == nil {
				normURL = httpURL
				res.URL = httpURL
				resp, hops, err = resp2, hops2, nil
			}
		}
	}

	if err != nil {
		var gateErr *assetGateRedirectError
		if errors.As(err, &gateErr) {
			res.Allowed = false
			res.BlockedReason = gateErr.Error()
			return res
		}
		res.Error = err.Error()
		return res
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Printf("[recon_probe] close body %s: %v", normURL, closeErr)
		}
	}()

	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, reconProbeMaxBodyBytes))
	if readErr != nil {
		res.Error = readErr.Error()
		return res
	}
	bodyStr := string(bodyBytes)
	finalURL := normURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	if finalURL != normURL {
		res.FinalURL = finalURL
	}
	if len(hops) > 0 {
		res.RedirectChain = hops
	}

	res.StatusCode = resp.StatusCode
	res.ContentLength = int64(len(bodyBytes))
	res.ContentType = strings.TrimSpace(resp.Header.Get("Content-Type"))
	res.Location = strings.TrimSpace(resp.Header.Get("Location"))
	res.Server = strings.TrimSpace(resp.Header.Get("Server"))
	res.Title = extractHTMLTitle(bodyStr)
	res.Headers, res.CookieNames = extractCompactHeadersAndCookies(resp.Header)

	var faviconBytes []byte
	if opts.FetchFavicon {
		if favURL := extractFaviconURL(finalURL, bodyStr); favURL != "" {
			if okFav, _ := checkAssetGateForURL(as, taskID, favURL); okFav {
				faviconBytes = fetchFaviconBytes(ctx, favURL, opts)
			}
		}
	}

	res.Technologies, res.Components, res.FaviconHash = fingerprintHTTPResponse(
		resp.StatusCode,
		resp.Proto,
		resp.Header,
		resp.TLS,
		bodyBytes,
		faviconBytes,
	)

	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		cert := resp.TLS.PeerCertificates[0]
		seen := map[string]bool{}
		for _, san := range cert.DNSNames {
			if !seen[san] && len(res.CertNames) < 8 {
				seen[san] = true
				res.CertNames = append(res.CertNames, san)
			}
		}
	}

	if opts.ProbeCommonPaths {
		res.InterestingPaths = probeTargetCommonPaths(ctx, finalURL, as, taskID, opts)
	}

	if opts.Persist && as != nil {
		sc := res.StatusCode
		cl := res.ContentLength
		persistURL := finalURL
		if persistURL == "" {
			persistURL = normURL
		}
		aid, uerr := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL:           persistURL,
			Technologies:  res.Technologies,
			StatusCode:    &sc,
			ContentLength: &cl,
			PageTitle:     res.Title,
			IP:            res.IP,
			TaskID:        taskID,
		})
		if uerr == nil {
			res.AssetID = aid
		}
	}
	return res
}

func fetchFaviconBytes(ctx context.Context, favURL string, opts reconProbeOpts) []byte {
	fctx, cancel := context.WithTimeout(ctx, reconFaviconTimeout)
	defer cancel()
	client := buildGatedInventoryHTTPClient(opts.ProxyURL, reconFaviconTimeout, false, nil, 0, nil)
	req, err := http.NewRequestWithContext(fctx, http.MethodGet, favURL, nil)
	if err != nil {
		return nil
	}
	applyOptionalRequestHeaders(req, opts.Headers, opts.Cookie)
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Printf("[recon_probe] close favicon %s: %v", favURL, closeErr)
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, reconFaviconMaxBytes))
	if err != nil || len(data) == 0 {
		return nil
	}
	// Reject HTML 200 fallback pages disguised as favicon.ico.
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/html") {
		return nil
	}
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(bytes.ToLower(trimmed), []byte("<!doctype html")) || bytes.HasPrefix(bytes.ToLower(trimmed), []byte("<html")) {
		return nil
	}
	return data
}

func probeTargetCommonPaths(ctx context.Context, baseRawURL string, as *db.AssetStore, taskID int64, opts reconProbeOpts) []reconProbedPath {
	baseU, err := url.Parse(baseRawURL)
	if err != nil || baseU.Scheme == "" || baseU.Host == "" {
		return nil
	}
	origin := baseU.Scheme + "://" + baseU.Host
	client := buildGatedInventoryHTTPClient(opts.ProxyURL, reconCommonPathTimeout, false, as, taskID, nil)
	var out []reconProbedPath
	for _, p := range reconCommonProbePaths {
		full := origin + p
		if ok, _ := checkAssetGateForURL(as, taskID, full); !ok {
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, reconCommonPathTimeout)
		req, rerr := http.NewRequestWithContext(pctx, http.MethodGet, full, nil)
		if rerr != nil {
			cancel()
			continue
		}
		applyOptionalRequestHeaders(req, opts.Headers, opts.Cookie)
		resp, derr := client.Do(req)
		if derr != nil {
			cancel()
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, reconCommonPathMaxBytes))
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Printf("[recon_probe] close common path %s: %v", full, closeErr)
		}
		cancel()
		if readErr != nil {
			continue
		}
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable {
			continue
		}
		ct := strings.TrimSpace(resp.Header.Get("Content-Type"))
		// Skip generic SPA HTML catch-all for JSON endpoints.
		if strings.HasSuffix(p, ".json") && strings.Contains(strings.ToLower(ct), "text/html") {
			continue
		}
		out = append(out, reconProbedPath{
			Path:        p,
			StatusCode:  resp.StatusCode,
			ContentType: ct,
			Size:        int64(len(body)),
		})
	}
	return out
}

func sortedCappedKeys(m map[string]bool, capN int) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if capN > 0 && len(out) > capN {
		out = out[:capN]
	}
	return out
}

// workerAvailableCLIHint returns a concise 1-line summary of pre-installed CLI
// tools and wordlists directory so Worker does not waste early turns probing PATH.
func workerAvailableCLIHint(workDir string, inContainer bool) string {
	return workerAvailableCLIHintWithSRC(workDir, inContainer, false)
}

func workerAvailableCLIHintWithSRC(workDir string, inContainer, hasSRCTools bool) string {
	candidates := []string{"curl", "python3", "jq", "rg", "httpx", "dnsx", "subfinder", "katana", "ffuf", "nmap"}
	var present []string
	if inContainer {
		present = []string{"curl", "python3", "jq", "rg", "httpx", "dnsx", "katana", "ffuf"}
	} else {
		for _, bin := range candidates {
			if _, err := exec.LookPath(bin); err == nil {
				present = append(present, bin)
			}
		}
	}
	wordlists := resolveWordlistsDir(workDir)
	if inContainer && wordlists != "" {
		wordlists = defaultWorkerContainerWordlists
	}
	var parts []string
	if len(present) > 0 {
		parts = append(parts, "预装 CLI: "+strings.Join(present, ", "))
	}
	if wordlists != "" {
		parts = append(parts, "精简词典目录: "+wordlists)
	}
	builtinDesc := "内置工具: recon_probe(批量探活+多引擎指纹+版本号入库), js_extract(JS AST/SourceMap路由与依赖CVE线索提取)"
	if ResolveKnowledgeIndexInfo(workDir).Ready {
		builtinDesc += ", kb_query(离线知识库检索)"
	}
	if ResolveAdvisoryIndexInfo(workDir).Ready {
		builtinDesc += ", cve_lookup(离线组件版本检索)"
	}
	if hasSRCTools {
		builtinDesc += ", bterx_tools_discover/bterx_tools_call(按需展开扩展 SRC 工具：密封多身份对比/动态加签/托管发包/WS-SSE探测/真并发竞态/OAST外带/OpenAPI-GraphQL-gRPC差分/覆盖率/脏对象租约/长期记忆/CVSS3.1)"
	}
	parts = append(parts, builtinDesc)
	return "\n**工具箱速览**：" + strings.Join(parts, "；") + "。"
}

package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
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
	jsExtractMaxTargets     = 10
	jsExtractMaxBundles     = 12
	jsExtractMaxBodyBytes   = 1024 * 1024
	jsExtractMaxItemsPerCat = 60
)

var (
	htmlTitleRe     = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	scriptSrcRe     = regexp.MustCompile(`(?is)<script[^>]+src=["']([^"']+)["']`)
	jsEndpointRe    = regexp.MustCompile(`["'` + "`" + `]((?:https?://[a-zA-Z0-9._:-]+)?/(?:api|v[0-9]+|graphql|admin|auth|oauth|internal|rest|rpc|ws|wss|user|account|order|file|upload|download|export|config|debug|actuator|metrics|swagger|openapi)[a-zA-Z0-9._~/:?=&%-]{0,160})["'` + "`" + `]`)
	jsFetchCallRe   = regexp.MustCompile(`(?i)(?:fetch|axios\.(?:get|post|put|patch|delete|request)|router\.push|open)\s*\(\s*["'` + "`" + `](/[a-zA-Z0-9._~/:?=&%${}-]{2,160})["'` + "`" + `]`)
	jsConfigKeyRe   = regexp.MustCompile(`\b((?:NEXT_PUBLIC|VITE|REACT_APP|VUE_APP)_[A-Z0-9_]{2,48})\b`)
	jsParamNameRe   = regexp.MustCompile(`[?&]([a-zA-Z_][a-zA-Z0-9_.-]{1,32})=`)
	wsSpaceCollapse = regexp.MustCompile(`\s+`)
)

func buildInventoryHTTPClient(proxyURL string, timeout time.Duration, followRedirects bool) *http.Client {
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
	}
	return client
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
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("empty target")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("invalid target URL %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	return u.String(), nil
}

type reconProbeResult struct {
	Target        string   `json:"target"`
	URL           string   `json:"url"`
	Allowed       bool     `json:"allowed"`
	BlockedReason string   `json:"blocked_reason,omitempty"`
	IP            string   `json:"ip,omitempty"`
	StatusCode    int      `json:"status_code,omitempty"`
	ContentLength int64    `json:"content_length,omitempty"`
	Location      string   `json:"location,omitempty"`
	Title         string   `json:"title,omitempty"`
	Server        string   `json:"server,omitempty"`
	Technologies  []string `json:"technologies,omitempty"`
	CertNames     []string `json:"cert_names,omitempty"`
	AssetID       int64    `json:"asset_id,omitempty"`
	Error         string   `json:"error,omitempty"`
}

func detectResponseTechnologies(headers http.Header, body string) []string {
	seen := map[string]bool{}
	add := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
		}
	}
	server := strings.ToLower(headers.Get("Server"))
	powered := strings.ToLower(headers.Get("X-Powered-By"))
	lowBody := strings.ToLower(body)

	checks := []struct {
		hay   string
		sub   string
		label string
	}{
		{server, "nginx", "Nginx"},
		{server, "apache", "Apache"},
		{server, "cloudflare", "Cloudflare"},
		{server, "envoy", "Envoy"},
		{server, "caddy", "Caddy"},
		{server, "openresty", "OpenResty"},
		{server, "iis", "IIS"},
		{powered, "next.js", "Next.js"},
		{powered, "express", "Express"},
		{powered, "php", "PHP"},
		{powered, "asp.net", "ASP.NET"},
		{lowBody, "/_next/static/", "Next.js"},
		{lowBody, "__next_data__", "Next.js"},
		{lowBody, "grafana", "Grafana"},
		{lowBody, "swagger-ui", "Swagger UI"},
		{lowBody, "graphql", "GraphQL"},
		{lowBody, "wp-content/", "WordPress"},
		{lowBody, "keycloak", "Keycloak"},
		{lowBody, "gitlab", "GitLab"},
		{lowBody, "minio", "MinIO"},
	}
	for _, c := range checks {
		if strings.Contains(c.hay, c.sub) {
			add(c.label)
		}
	}
	if headers.Get("X-Amz-Request-Id") != "" || headers.Get("X-Minio-Deployment-Id") != "" {
		add("S3-Compatible")
	}
	if headers.Get("X-Application-Context") != "" {
		add("Spring")
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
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

// NewReconProbeTool constructs the host-side batched HTTP service inventory tool.
// Enforces asset gate rules before any request and automatically upserts discovered
// live services into the task's assets table when an AssetStore is wired.
func NewReconProbeTool(as *db.AssetStore, taskID int64, proxyFn func() string) actool.CoreTool {
	return writeTool(ReconProbeToolName,
		"批量 HTTP 存活、指纹与证书探测并自动入库（最多 20 个目标/次）：自动过资产拦截闸门（block 优先于 allow），并发抓取解析 IP、状态码、跳转、标题、Server/组件指纹与 TLS SAN，并直接合并写入 assets 资产台账。",
		obj(map[string]any{
			"targets": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "待探测的 URL 或主机列表（最多 20 个，缺协议默认 https://）",
			},
			"persist": map[string]any{
				"type":        "boolean",
				"description": "可选：是否自动写入资产表（默认 true）",
			},
		}, "targets"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Targets []string `json:"targets"`
				Persist *bool    `json:"persist"`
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
			persist := a.Persist == nil || *a.Persist
			proxyURL := ""
			if proxyFn != nil {
				proxyURL = proxyFn()
			}
			client := buildInventoryHTTPClient(proxyURL, reconProbeTimeout, false)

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
					results[idx] = probeOneInventoryTarget(ctx, client, as, taskID, target, persist)
				}(i, raw)
			}
			wg.Wait()
			return jsonResult(map[string]any{
				"count":   len(results),
				"results": results,
			})
		})
}

func probeOneInventoryTarget(ctx context.Context, client *http.Client, as *db.AssetStore, taskID int64, raw string, persist bool) reconProbeResult {
	res := reconProbeResult{Target: raw}
	normURL, err := normalizeTargetURL(raw)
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

	if u, err := url.Parse(normURL); err == nil && u.Hostname() != "" {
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

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, normURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "BTERX-Inventory/1.0")
	resp, err := client.Do(req)
	if err != nil {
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
	res.StatusCode = resp.StatusCode
	res.ContentLength = int64(len(bodyBytes))
	res.Location = strings.TrimSpace(resp.Header.Get("Location"))
	res.Server = strings.TrimSpace(resp.Header.Get("Server"))
	res.Title = extractHTMLTitle(bodyStr)
	res.Technologies = detectResponseTechnologies(resp.Header, bodyStr)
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

	if persist && as != nil {
		sc := res.StatusCode
		cl := res.ContentLength
		aid, uerr := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL:           normURL,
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

// NewJSExtractTool constructs a read-only static endpoint & route extractor for
// authorized web pages and JavaScript bundles. Every fetched page and linked
// <script src> URL is checked against the task's asset intercept gate first.
func NewJSExtractTool(as *db.AssetStore, taskID int64, proxyFn func() string) actool.CoreTool {
	return readTool(JSExtractToolName,
		"前端 HTML/JS 路由与接口线索静态提取工具（最多 10 个入口 URL）：自动校验资产拦截闸门，抓取页面及同源/静态 JS 包，去重提取 API 路径、GraphQL/WebSocket 端点、常见查询参数名与前端公开环境变量键名。",
		obj(map[string]any{
			"urls": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "待分析的页面或 JS 文件 URL 列表（最多 10 个）",
			},
			"follow_scripts": map[string]any{
				"type":        "boolean",
				"description": "可选：输入为 HTML 页面时是否自动抓取关联 <script src>（默认 true，最多 12 个）",
			},
		}, "urls"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URLs          []string `json:"urls"`
				FollowScripts *bool    `json:"follow_scripts"`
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
			proxyURL := ""
			if proxyFn != nil {
				proxyURL = proxyFn()
			}
			client := buildInventoryHTTPClient(proxyURL, reconProbeTimeout, true)

			endpoints := map[string]bool{}
			params := map[string]bool{}
			configKeys := map[string]bool{}
			fetched := make([]string, 0, len(a.URLs))
			blocked := make([]string, 0)
			errorsList := make([]string, 0)
			seenURLs := map[string]bool{}
			var bundleQueue []string

			fetchAndParse := func(rawURL string, allowDiscoverScripts bool) {
				normURL, err := normalizeTargetURL(rawURL)
				if err != nil {
					errorsList = append(errorsList, err.Error())
					return
				}
				if seenURLs[normURL] {
					return
				}
				seenURLs[normURL] = true
				allowed, reason := checkAssetGateForURL(as, taskID, normURL)
				if !allowed {
					blocked = append(blocked, fmt.Sprintf("%s (%s)", normURL, reason))
					return
				}
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, normURL, nil)
				if err != nil {
					errorsList = append(errorsList, err.Error())
					return
				}
				req.Header.Set("User-Agent", "BTERX-Inventory/1.0")
				resp, err := client.Do(req)
				if err != nil {
					errorsList = append(errorsList, fmt.Sprintf("%s: %v", normURL, err))
					return
				}
				bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, jsExtractMaxBodyBytes))
				if closeErr := resp.Body.Close(); closeErr != nil {
					log.Printf("[js_extract] close body %s: %v", normURL, closeErr)
				}
				if readErr != nil {
					errorsList = append(errorsList, fmt.Sprintf("%s: %v", normURL, readErr))
					return
				}
				fetched = append(fetched, normURL)
				text := string(bodyBytes)
				extractStaticJSArtifacts(text, endpoints, params, configKeys)

				if allowDiscoverScripts && follow {
					baseU, err := url.Parse(normURL)
					if err == nil {
						for _, m := range scriptSrcRe.FindAllStringSubmatch(text, 40) {
							if len(bundleQueue) >= jsExtractMaxBundles {
								break
							}
							src := strings.TrimSpace(m[1])
							if src == "" || strings.HasPrefix(src, "data:") {
								continue
							}
							ref, err := url.Parse(src)
							if err != nil {
								continue
							}
							resolved := baseU.ResolveReference(ref)
							if resolved.Scheme != "http" && resolved.Scheme != "https" {
								continue
							}
							if !seenURLs[resolved.String()] {
								bundleQueue = append(bundleQueue, resolved.String())
							}
						}
					}
				}
			}

			for _, u := range a.URLs {
				fetchAndParse(u, true)
			}
			for _, jsURL := range bundleQueue {
				fetchAndParse(jsURL, false)
			}

			return jsonResult(map[string]any{
				"fetched_count": len(fetched),
				"fetched_urls":  fetched,
				"endpoints":     sortedCappedKeys(endpoints, jsExtractMaxItemsPerCat),
				"params":        sortedCappedKeys(params, jsExtractMaxItemsPerCat),
				"config_keys":   sortedCappedKeys(configKeys, 40),
				"blocked_urls":  blocked,
				"errors":        errorsList,
			})
		})
}

func extractStaticJSArtifacts(text string, endpoints, params, configKeys map[string]bool) {
	for _, m := range jsEndpointRe.FindAllStringSubmatch(text, 200) {
		if len(m) >= 2 {
			ep := strings.TrimSpace(m[1])
			if ep != "" && !strings.HasSuffix(strings.ToLower(ep), ".png") && !strings.HasSuffix(strings.ToLower(ep), ".svg") {
				endpoints[ep] = true
			}
		}
	}
	for _, m := range jsFetchCallRe.FindAllStringSubmatch(text, 200) {
		if len(m) >= 2 {
			ep := strings.TrimSpace(m[1])
			if ep != "" {
				endpoints[ep] = true
			}
		}
	}
	for _, m := range jsParamNameRe.FindAllStringSubmatch(text, 200) {
		if len(m) >= 2 {
			params[m[1]] = true
		}
	}
	for _, m := range jsConfigKeyRe.FindAllStringSubmatch(text, 100) {
		if len(m) >= 2 {
			configKeys[m[1]] = true
		}
	}
}

func sortedCappedKeys(m map[string]bool, capN int) []string {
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
	parts = append(parts, "内置工具: recon_probe(批量探活指纹入库), js_extract(提取前端路由), cve_lookup(离线组件版本检索)")
	return "\n**工具箱速览**：" + strings.Join(parts, "；") + "。"
}

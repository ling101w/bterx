package agent

import (
	"bytes"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/chainreactors/fingers"
	"github.com/chainreactors/fingers/common"
	"github.com/chainreactors/utils/encode"
	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

// DetectedTech captures a structured component fingerprint result combining
// Wappalyzer, chainreactors/fingers (+ EHole + Favicon hash), and deterministic
// header/cookie/meta version extraction. Designed so exact name+version pairs
// can be passed directly into cve_lookup.
type DetectedTech struct {
	Name       string   `json:"name"`
	Version    string   `json:"version,omitempty"`
	CPE        string   `json:"cpe,omitempty"`
	Categories []string `json:"categories,omitempty"`
	Sources    []string `json:"sources,omitempty"`
}

var (
	fpInitOnce     sync.Once
	fpWappalyzer   *wappalyzer.Wappalyze
	fpFingers      *fingers.Engine
	fpFingersGuard sync.Mutex

	htmlMetaGeneratorRe = regexp.MustCompile(`(?is)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{1,120})["']`)
	htmlMetaGenerator2  = regexp.MustCompile(`(?is)<meta[^>]+content=["']([^"']{1,120})["'][^>]+name=["']generator["']`)
	htmlFaviconLinkRe   = regexp.MustCompile(`(?is)<link[^>]+rel=["'][^"']*icon[^"']*["'][^>]+href=["']([^"']+)["']`)
	htmlFaviconLink2Re  = regexp.MustCompile(`(?is)<link[^>]+href=["']([^"']+)["'][^>]+rel=["'][^"']*icon[^"']*["']`)
	productVersionRe    = regexp.MustCompile(`(?i)\b([a-z][a-z0-9._-]{1,31})[/ (]v?([0-9]+(?:\.[0-9]+){1,3}(?:[-+][a-z0-9._-]+)?)\)?`)
)

func initFingerprintEngines() {
	fpInitOnce.Do(func() {
		w, err := wappalyzer.New()
		if err != nil {
			log.Printf("[recon_probe] init wappalyzergo failed: %v", err)
		} else {
			fpWappalyzer = w
		}
		eng, err := fingers.NewEngine(fingers.FingersEngine, fingers.EHoleEngine)
		if err != nil {
			log.Printf("[recon_probe] init chainreactors/fingers failed: %v", err)
		} else {
			fpFingers = eng
		}
	})
}

type techMergeEntry struct {
	name       string
	version    string
	cpe        string
	categories map[string]bool
	sources    map[string]bool
}

var canonicalTechDisplay = map[string]string{
	"nginx":              "Nginx",
	"apache":             "Apache",
	"apache http server": "Apache",
	"httpd":              "Apache",
	"openresty":          "OpenResty",
	"cloudflare":         "Cloudflare",
	"caddy":              "Caddy",
	"envoy":              "Envoy",
	"iis":                "IIS",
	"microsoft-iis":      "IIS",
	"next.js":            "Next.js",
	"nextjs":             "Next.js",
	"express":            "Express",
	"php":                "PHP",
	"asp.net":            "ASP.NET",
	"wordpress":          "WordPress",
	"grafana":            "Grafana",
	"gitlab":             "GitLab",
	"keycloak":           "Keycloak",
	"minio":              "MinIO",
	"spring":             "Spring",
	"spring-boot":        "Spring Boot",
	"spring boot":        "Spring Boot",
	"apache shiro":       "Apache Shiro",
	"shiro":              "Apache Shiro",
	"apache tomcat":      "Apache Tomcat",
	"tomcat":             "Apache Tomcat",
	"jenkins":            "Jenkins",
	"swagger ui":         "Swagger UI",
	"graphql":            "GraphQL",
	"nacos":              "Nacos",
	"django":             "Django",
	"laravel":            "Laravel",
	"drupal":             "Drupal",
	"jetty":              "Jetty",
	"werkzeug":           "Werkzeug",
	"gunicorn":           "Gunicorn",
	"uvicorn":            "Uvicorn",
	"kibana":             "Kibana",
	"sonarqube":          "SonarQube",
	"harbor":             "Harbor",
	"confluence":         "Confluence",
	"jira":               "Jira",
	"kong":               "Kong",
	"s3-compatible":      "S3-Compatible",
}

func canonicalTechName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if disp, ok := canonicalTechDisplay[strings.ToLower(s)]; ok {
		return disp
	}
	return s
}

func techNormKey(name string) string {
	return strings.ToLower(strings.TrimSpace(canonicalTechName(name)))
}

func addDetectedTech(acc map[string]*techMergeEntry, rawName, version, cpe string, cats []string, source string) {
	name := canonicalTechName(rawName)
	if name == "" {
		return
	}
	key := techNormKey(name)
	entry, ok := acc[key]
	if !ok {
		entry = &techMergeEntry{
			name:       name,
			categories: make(map[string]bool),
			sources:    make(map[string]bool),
		}
		acc[key] = entry
	}
	// Prefer mixed-case canonical display name over all-lowercase names from rule engines.
	if entry.name == strings.ToLower(entry.name) && name != strings.ToLower(name) {
		entry.name = name
	}
	if v := cleanDetectedVersion(version); v != "" {
		if entry.version == "" || len(v) > len(entry.version) {
			entry.version = v
		}
	}
	if c := cleanDetectedCPE(cpe); c != "" && entry.cpe == "" {
		entry.cpe = c
	}
	for _, cat := range cats {
		cat = strings.TrimSpace(cat)
		if cat != "" {
			entry.categories[cat] = true
		}
	}
	if source != "" {
		entry.sources[source] = true
	}
}

func cleanDetectedVersion(raw string) string {
	v := strings.TrimSpace(raw)
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
	if v == "" || v == "*" || v == "-" || len(v) > 40 {
		return ""
	}
	return v
}

func cleanDetectedCPE(raw string) string {
	c := strings.TrimSpace(raw)
	if c == "" {
		return ""
	}
	// Ignore placeholder wildcard CPEs with no vendor/product.
	if strings.HasPrefix(c, "cpe:2.3:a:*:*:") || strings.HasPrefix(c, "cpe:2.3:*:") {
		return ""
	}
	return c
}

// fingerprintHTTPResponse runs Wappalyzer, chainreactors/fingers (+ EHole + Favicon hash),
// and structured header/cookie/meta version extraction over a captured HTTP response.
func fingerprintHTTPResponse(
	statusCode int,
	proto string,
	headers http.Header,
	tlsState *tls.ConnectionState,
	body []byte,
	faviconBody []byte,
) (techNames []string, components []DetectedTech, faviconHash string) {
	initFingerprintEngines()
	acc := make(map[string]*techMergeEntry)

	// 1. ProjectDiscovery wappalyzergo (modern web/framework/CDN/CMS/JS fingerprint DB).
	if fpWappalyzer != nil {
		infoMap := fpWappalyzer.FingerprintWithInfo(headers, body)
		for appKey, info := range infoMap {
			name := appKey
			version := ""
			if idx := strings.IndexByte(appKey, ':'); idx > 0 {
				name = appKey[:idx]
				version = appKey[idx+1:]
			}
			addDetectedTech(acc, name, version, info.CPE, info.Categories, "wappalyzer")
		}
	}

	// 2. chainreactors/fingers (fingers + EHole + favicon hash engine).
	if fpFingers != nil {
		if proto == "" {
			proto = "HTTP/1.1"
		}
		if statusCode <= 0 {
			statusCode = http.StatusOK
		}
		synth := &http.Response{
			StatusCode: statusCode,
			Status:     http.StatusText(statusCode),
			Proto:      proto,
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     headers.Clone(),
			Body:       io.NopCloser(bytes.NewReader(body)),
			TLS:        tlsState,
		}
		fpFingersGuard.Lock()
		frames, ferr := fpFingers.DetectResponse(synth)
		var favFrames common.Frameworks
		if len(faviconBody) > 0 {
			favFrames = fpFingers.MatchFavicon(faviconBody)
		}
		fpFingersGuard.Unlock()

		if ferr == nil {
			for _, f := range frames {
				if f == nil || strings.TrimSpace(f.Name) == "" {
					continue
				}
				ver := ""
				if f.Attributes != nil {
					ver = f.Attributes.Version
				}
				src := "fingers"
				if f.From != common.FrameFromDefault {
					src = f.From.String()
				}
				addDetectedTech(acc, f.Name, ver, f.CPE(), f.Tags, src)
			}
		}
		for _, f := range favFrames {
			if f == nil || strings.TrimSpace(f.Name) == "" {
				continue
			}
			ver := ""
			if f.Attributes != nil {
				ver = f.Attributes.Version
			}
			addDetectedTech(acc, f.Name, ver, f.CPE(), f.Tags, "favicon")
		}
	}

	if len(faviconBody) > 0 {
		faviconHash = encode.Mmh3Hash32(faviconBody)
	}

	// 3. Deterministic header / Set-Cookie / HTML meta version extraction.
	extractHeaderCookieMetaTechs(acc, headers, string(body))

	components = make([]DetectedTech, 0, len(acc))
	techNames = make([]string, 0, len(acc))
	for _, e := range acc {
		dt := DetectedTech{
			Name:       e.name,
			Version:    e.version,
			CPE:        e.cpe,
			Categories: sortedCappedKeys(e.categories, 6),
			Sources:    sortedCappedKeys(e.sources, 6),
		}
		components = append(components, dt)
		techNames = append(techNames, e.name)
	}
	sort.Slice(components, func(i, j int) bool {
		if (components[i].Version != "") != (components[j].Version != "") {
			return components[i].Version != ""
		}
		return strings.ToLower(components[i].Name) < strings.ToLower(components[j].Name)
	})
	sort.Strings(techNames)
	return techNames, components, faviconHash
}

func extractHeaderCookieMetaTechs(acc map[string]*techMergeEntry, headers http.Header, body string) {
	parseHeaderProducts := func(val, src string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		for _, m := range productVersionRe.FindAllStringSubmatch(val, 8) {
			if len(m) >= 3 {
				name := m[1]
				ver := m[2]
				low := strings.ToLower(name)
				// Skip OS/protocol noise tokens commonly embedded in Server headers.
				if low == "http" || low == "https" || low == "ubuntu" || low == "debian" || low == "centos" || low == "openssl" || low == "mod_ssl" {
					continue
				}
				addDetectedTech(acc, name, ver, "", nil, src)
			}
		}
	}

	server := headers.Get("Server")
	powered := headers.Get("X-Powered-By")
	generator := headers.Get("X-Generator")
	parseHeaderProducts(server, "header")
	parseHeaderProducts(powered, "header")
	parseHeaderProducts(generator, "header")

	lowServer := strings.ToLower(server)
	lowPowered := strings.ToLower(powered)
	lowBody := strings.ToLower(body)

	headerSubChecks := []struct {
		hay   string
		sub   string
		label string
	}{
		{lowServer, "nginx", "Nginx"},
		{lowServer, "apache", "Apache"},
		{lowServer, "cloudflare", "Cloudflare"},
		{lowServer, "envoy", "Envoy"},
		{lowServer, "caddy", "Caddy"},
		{lowServer, "openresty", "OpenResty"},
		{lowServer, "iis", "IIS"},
		{lowServer, "jetty", "Jetty"},
		{lowServer, "werkzeug", "Werkzeug"},
		{lowServer, "gunicorn", "Gunicorn"},
		{lowServer, "uvicorn", "Uvicorn"},
		{lowServer, "kong", "Kong"},
		{lowPowered, "next.js", "Next.js"},
		{lowPowered, "express", "Express"},
		{lowPowered, "php", "PHP"},
		{lowPowered, "asp.net", "ASP.NET"},
		{lowBody, "/_next/static/", "Next.js"},
		{lowBody, "__next_data__", "Next.js"},
		{lowBody, "swagger-ui", "Swagger UI"},
		{lowBody, "wp-content/", "WordPress"},
		{lowBody, "grafana", "Grafana"},
		{lowBody, "keycloak", "Keycloak"},
		{lowBody, "gitlab", "GitLab"},
		{lowBody, "minio", "MinIO"},
	}
	for _, c := range headerSubChecks {
		if strings.Contains(c.hay, c.sub) {
			addDetectedTech(acc, c.label, "", "", nil, "heuristic")
		}
	}

	if v := strings.TrimSpace(headers.Get("X-AspNet-Version")); v != "" {
		addDetectedTech(acc, "ASP.NET", v, "", nil, "header")
	}
	if v := strings.TrimSpace(headers.Get("X-Jenkins")); v != "" {
		addDetectedTech(acc, "Jenkins", v, "", nil, "header")
	}
	if headers.Get("X-Amz-Request-Id") != "" || headers.Get("X-Minio-Deployment-Id") != "" {
		addDetectedTech(acc, "S3-Compatible", "", "", nil, "header")
	}
	if headers.Get("X-Minio-Deployment-Id") != "" {
		addDetectedTech(acc, "MinIO", "", "", nil, "header")
	}
	if headers.Get("X-Application-Context") != "" {
		addDetectedTech(acc, "Spring", "", "", nil, "header")
	}
	if headers.Get("X-Drupal-Cache") != "" || headers.Get("X-Drupal-Dynamic-Cache") != "" {
		addDetectedTech(acc, "Drupal", "", "", nil, "header")
	}

	for _, sc := range headers.Values("Set-Cookie") {
		lowCookie := strings.ToLower(sc)
		switch {
		case strings.Contains(lowCookie, "rememberme=deleteme"):
			addDetectedTech(acc, "Apache Shiro", "", "", nil, "cookie")
		case strings.Contains(lowCookie, "phpsessid="):
			addDetectedTech(acc, "PHP", "", "", nil, "cookie")
		case strings.Contains(lowCookie, "asp.net_sessionid="):
			addDetectedTech(acc, "ASP.NET", "", "", nil, "cookie")
		case strings.Contains(lowCookie, "laravel_session="):
			addDetectedTech(acc, "Laravel", "", "", nil, "cookie")
		case strings.Contains(lowCookie, "grafana_session="):
			addDetectedTech(acc, "Grafana", "", "", nil, "cookie")
		case strings.Contains(lowCookie, "_gitlab_session="):
			addDetectedTech(acc, "GitLab", "", "", nil, "cookie")
		}
	}

	// HTML <meta name="generator" content="WordPress 6.4.2">
	for _, re := range []*regexp.Regexp{htmlMetaGeneratorRe, htmlMetaGenerator2} {
		for _, m := range re.FindAllStringSubmatch(body, 4) {
			if len(m) >= 2 {
				parseHeaderProducts(m[1], "meta")
			}
		}
	}
}

// extractFaviconURL resolves an explicit <link rel="...icon..."> href or
// falls back to <scheme>://<host>/favicon.ico.
func extractFaviconURL(pageURL, htmlBody string) string {
	baseU, err := url.Parse(pageURL)
	if err != nil || baseU.Scheme == "" || baseU.Host == "" {
		return ""
	}
	for _, re := range []*regexp.Regexp{htmlFaviconLinkRe, htmlFaviconLink2Re} {
		if m := re.FindStringSubmatch(htmlBody); len(m) >= 2 {
			href := strings.TrimSpace(m[1])
			if href != "" && !strings.HasPrefix(strings.ToLower(href), "data:") {
				if ref, perr := url.Parse(href); perr == nil {
					resolved := baseU.ResolveReference(ref)
					if resolved.Scheme == "http" || resolved.Scheme == "https" {
						return resolved.String()
					}
				}
			}
		}
	}
	return baseU.Scheme + "://" + baseU.Host + "/favicon.ico"
}

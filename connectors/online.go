package connectors

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// OnlineQueryConfig holds runtime settings and late-bound credentials for an
// online connector (FOFA, Quake, Shodan, ZoomEye, GitHub, GitLab).
type OnlineQueryConfig struct {
	ConnectorID string
	BaseURL     string
	Query       string
	MaxItems    int
	// Credentials are resolved late at dispatch time from vault and never persisted in logs.
	Email string
	Key   string
	Token string
	Owner string // GitHub/GitLab repository owner/namespace
	Repo  string // GitHub/GitLab repository name
	Ref   string // branch/ref (default main)
}

// VerifyStatus reports live connector connectivity and remaining upstream quota.
type VerifyStatus struct {
	ConnectorID    string `json:"connector_id"`
	Status         string `json:"status"` // verified | permission_denied | quota_unknown | error
	QuotaRemaining *int64 `json:"quota_remaining,omitempty"`
	Detail         string `json:"detail,omitempty"`
}

// DispatchGuard enforces Muteki's `submitted_unknown_not_replayed` discipline:
// before dispatching a paid/external query with an idempotencyKey, it marks it
// `dispatched`; if a crash/retry sees an unresolved `dispatched` entry, it
// refuses to blindly replay and returns `external_outcome_unknown`.
type DispatchGuard struct {
	mu     sync.Mutex
	states map[string]string // key -> dispatched | completed | outcome_unknown
}

// NewDispatchGuard creates a concurrency-safe cost/replay guard.
func NewDispatchGuard() *DispatchGuard {
	return &DispatchGuard{states: make(map[string]string)}
}

// Begin atomically transitions key -> "dispatched" or returns an error if the
// key is already in an unresolved dispatched/outcome_unknown state.
func (g *DispatchGuard) Begin(key string) error {
	if g == nil || strings.TrimSpace(key) == "" {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if st, exists := g.states[key]; exists && st != "completed" {
		return fmt.Errorf("external_outcome_unknown: idempotency key %q is in state %q and will not be blindly replayed", key, st)
	}
	g.states[key] = "dispatched"
	return nil
}

// MarkCompleted marks key settled cleanly.
func (g *DispatchGuard) MarkCompleted(key string) {
	if g == nil || strings.TrimSpace(key) == "" {
		return
	}
	g.mu.Lock()
	g.states[key] = "completed"
	g.mu.Unlock()
}

// MarkUnknown marks key outcome_unknown after an ambiguous transport failure.
func (g *DispatchGuard) MarkUnknown(key string) {
	if g == nil || strings.TrimSpace(key) == "" {
		return
	}
	g.mu.Lock()
	g.states[key] = "outcome_unknown"
	g.mu.Unlock()
}

// VerifyConnectivity probes the provider's low-cost account/quota endpoint.
func VerifyConnectivity(ctx context.Context, client *http.Client, cfg OnlineQueryConfig) VerifyStatus {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	id := strings.ToLower(strings.TrimSpace(cfg.ConnectorID))
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = Registry[id].DefaultBase
	}
	var req *http.Request
	var err error
	switch id {
	case "fofa":
		u := fmt.Sprintf("%s/api/v1/info/my?email=%s&key=%s", base, url.QueryEscape(cfg.Email), url.QueryEscape(cfg.Key))
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	case "quake":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v3/user/info", nil)
		if err == nil {
			req.Header.Set("X-QuakeToken", cfg.Token)
		}
	case "shodan":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, base+"/api-info?key="+url.QueryEscape(cfg.Key), nil)
	case "zoomeye":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, base+"/resources-info", nil)
		if err == nil {
			req.Header.Set("API-KEY", cfg.Key)
		}
	case "github":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, base+"/rate_limit", nil)
		if err == nil && cfg.Token != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.Token)
		}
	case "gitlab":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v4/version", nil)
		if err == nil && cfg.Token != "" {
			req.Header.Set("PRIVATE-TOKEN", cfg.Token)
		}
	default:
		return VerifyStatus{ConnectorID: id, Status: "error", Detail: "unsupported online connector"}
	}
	if err != nil {
		return VerifyStatus{ConnectorID: id, Status: "error", Detail: err.Error()}
	}
	resp, derr := client.Do(req)
	if derr != nil {
		return VerifyStatus{ConnectorID: id, Status: "error", Detail: derr.Error()}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return VerifyStatus{ConnectorID: id, Status: "permission_denied", Detail: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return VerifyStatus{ConnectorID: id, Status: "error", Detail: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	}
	quota := extractQuota(id, body, resp.Header)
	st := "verified"
	if quota == nil && (id == "fofa" || id == "quake" || id == "shodan") {
		st = "quota_unknown"
	}
	return VerifyStatus{ConnectorID: id, Status: st, QuotaRemaining: quota}
}

// QueryOnline executes a single bounded query against FOFA, Quake, Shodan,
// ZoomEye, GitHub, or GitLab under DispatchGuard cost-safety discipline.
func QueryOnline(ctx context.Context, client *http.Client, guard *DispatchGuard, idempotencyKey string, cfg OnlineQueryConfig) (*ImportResult, error) {
	if err := guard.Begin(idempotencyKey); err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	id := strings.ToLower(strings.TrimSpace(cfg.ConnectorID))
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = Registry[id].DefaultBase
	}
	maxItems := cfg.MaxItems
	if maxItems <= 0 {
		maxItems = 100
	}
	if maxItems > 500 {
		maxItems = 500
	}

	var (
		res *ImportResult
		err error
	)
	switch id {
	case "fofa":
		res, err = queryFOFA(ctx, client, base, cfg, maxItems)
	case "quake":
		res, err = queryQuake(ctx, client, base, cfg, maxItems)
	case "shodan":
		res, err = queryShodan(ctx, client, base, cfg)
	case "github":
		res, err = queryGitHubRepo(ctx, client, base, cfg)
	case "gitlab":
		res, err = queryGitLabRepo(ctx, client, base, cfg)
	default:
		guard.MarkCompleted(idempotencyKey)
		return nil, fmt.Errorf("unsupported online connector %q", id)
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF) {
			guard.MarkUnknown(idempotencyKey)
		} else {
			guard.MarkCompleted(idempotencyKey)
		}
		return nil, err
	}
	guard.MarkCompleted(idempotencyKey)
	return res, nil
}

func queryFOFA(ctx context.Context, client *http.Client, base string, cfg OnlineQueryConfig, size int) (*ImportResult, error) {
	q64 := base64.StdEncoding.EncodeToString([]byte(cfg.Query))
	u := fmt.Sprintf("%s/api/v1/search/all?email=%s&key=%s&qbase64=%s&size=%d&fields=host,ip,port,protocol,title,domain",
		base, url.QueryEscape(cfg.Email), url.QueryEscape(cfg.Key), url.QueryEscape(q64), size)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("FOFA HTTP %d", resp.StatusCode)
	}
	var doc struct {
		Error   bool       `json:"error"`
		ErrMsg  string     `json:"errmsg"`
		Results [][]string `json:"results"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	if doc.Error {
		return nil, errors.New("FOFA error: " + doc.ErrMsg)
	}
	out := &ImportResult{ConnectorID: "fofa"}
	for i, row := range doc.Results {
		if len(row) < 3 {
			continue
		}
		port, _ := strconv.Atoi(row[2])
		title := ""
		if len(row) > 4 {
			title = row[4]
		}
		out.Assets = append(out.Assets, ImportedAsset{
			RowIndex:  i,
			AssetType: "service",
			Value:     row[0],
			Host:      row[0],
			IP:        row[1],
			Port:      port,
			Title:     title,
			Source:    "fofa",
		})
	}
	return out, nil
}

func queryQuake(ctx context.Context, client *http.Client, base string, cfg OnlineQueryConfig, size int) (*ImportResult, error) {
	payload, _ := json.Marshal(map[string]any{"query": cfg.Query, "start": 0, "size": size})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v3/search/quake_service", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-QuakeToken", cfg.Token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Quake HTTP %d", resp.StatusCode)
	}
	var doc struct {
		Data []struct {
			IP     string `json:"ip"`
			Port   int    `json:"port"`
			Domain string `json:"domain"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	out := &ImportResult{ConnectorID: "quake"}
	for i, item := range doc.Data {
		val := item.Domain
		if val == "" {
			val = fmt.Sprintf("%s:%d", item.IP, item.Port)
		}
		out.Assets = append(out.Assets, ImportedAsset{
			RowIndex:  i,
			AssetType: "service",
			Value:     val,
			Host:      item.Domain,
			IP:        item.IP,
			Port:      item.Port,
			Source:    "quake",
		})
	}
	return out, nil
}

func queryShodan(ctx context.Context, client *http.Client, base string, cfg OnlineQueryConfig) (*ImportResult, error) {
	u := fmt.Sprintf("%s/shodan/host/search?key=%s&query=%s", base, url.QueryEscape(cfg.Key), url.QueryEscape(cfg.Query))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Shodan HTTP %d", resp.StatusCode)
	}
	var doc struct {
		Matches []struct {
			IPStr     string   `json:"ip_str"`
			Port      int      `json:"port"`
			Hostnames []string `json:"hostnames"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	out := &ImportResult{ConnectorID: "shodan"}
	for i, m := range doc.Matches {
		host := ""
		if len(m.Hostnames) > 0 {
			host = m.Hostnames[0]
		}
		out.Assets = append(out.Assets, ImportedAsset{
			RowIndex:  i,
			AssetType: "service",
			Value:     fmt.Sprintf("%s:%d", m.IPStr, m.Port),
			Host:      host,
			IP:        m.IPStr,
			Port:      m.Port,
			Source:    "shodan",
		})
	}
	return out, nil
}

func queryGitHubRepo(ctx context.Context, client *http.Client, base string, cfg OnlineQueryConfig) (*ImportResult, error) {
	ref := strings.TrimSpace(cfg.Ref)
	if ref == "" {
		ref = "main"
	}
	u := fmt.Sprintf("%s/repos/%s/%s/commits/%s", base, url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo), url.PathEscape(ref))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub HTTP %d", resp.StatusCode)
	}
	var doc struct {
		SHA string `json:"sha"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	return &ImportResult{
		ConnectorID: "github",
		Assets: []ImportedAsset{{
			RowIndex:   0,
			AssetType:  "repository",
			Value:      cfg.Owner + "/" + cfg.Repo,
			Source:     "github",
			Attributes: map[string]string{"ref": ref, "head_sha": doc.SHA},
		}},
	}, nil
}

func queryGitLabRepo(ctx context.Context, client *http.Client, base string, cfg OnlineQueryConfig) (*ImportResult, error) {
	ref := strings.TrimSpace(cfg.Ref)
	if ref == "" {
		ref = "main"
	}
	proj := url.PathEscape(cfg.Owner + "/" + cfg.Repo)
	u := fmt.Sprintf("%s/api/v4/projects/%s/repository/commits/%s", base, proj, url.PathEscape(ref))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if cfg.Token != "" {
		req.Header.Set("PRIVATE-TOKEN", cfg.Token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitLab HTTP %d", resp.StatusCode)
	}
	var doc struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	return &ImportResult{
		ConnectorID: "gitlab",
		Assets: []ImportedAsset{{
			RowIndex:   0,
			AssetType:  "repository",
			Value:      cfg.Owner + "/" + cfg.Repo,
			Source:     "gitlab",
			Attributes: map[string]string{"ref": ref, "head_sha": doc.ID},
		}},
	}, nil
}

func extractQuota(id string, body []byte, hdr http.Header) *int64 {
	if rem := hdr.Get("X-RateLimit-Remaining"); rem != "" {
		if n, err := strconv.ParseInt(rem, 10, 64); err == nil {
			return &n
		}
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return nil
	}
	for _, k := range []string{"fcoin", "query_credits", "credit"} {
		if v, ok := m[k].(float64); ok {
			n := int64(v)
			return &n
		}
	}
	if data, ok := m["data"].(map[string]any); ok {
		if v, ok := data["credit"].(float64); ok {
			n := int64(v)
			return &n
		}
	}
	return nil
}

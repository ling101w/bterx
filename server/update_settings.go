package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/selfupdate"
)

const (
	updateSettingsKey    = "update.network"
	updateGitHubTokenKey = "update.github_token"
)

type updateSettings struct {
	Proxy          string `json:"proxy"`
	GitHubTokenSet bool   `json:"github_token_set,omitempty"`
}

func (cfg *updateSettings) validate() error {
	cfg.Proxy = strings.TrimSpace(cfg.Proxy)
	if _, err := selfupdate.ParseProxy(cfg.Proxy); err != nil {
		return err
	}
	return nil
}

func (s *Server) loadUpdateSettings() (updateSettings, error) {
	cfg := updateSettings{}
	raw, ok, err := s.m.pg.GetSetting(updateSettingsKey)
	if err != nil {
		return cfg, fmt.Errorf("读取更新网络设置失败: %w", err)
	}
	if ok {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			return cfg, fmt.Errorf("更新网络设置格式无效")
		}
	}
	if err := cfg.validate(); err != nil {
		return cfg, err
	}
	if tok, ok, err := s.m.pg.GetSetting(updateGitHubTokenKey); err == nil && ok && strings.TrimSpace(tok) != "" {
		cfg.GitHubTokenSet = true
	}
	return cfg, nil
}

func (s *Server) loadUpdateGitHubToken() string {
	if s.m == nil || s.m.pg == nil {
		return ""
	}
	if tok, ok, err := s.m.pg.GetSetting(updateGitHubTokenKey); err == nil && ok {
		return strings.TrimSpace(tok)
	}
	return ""
}

func (s *Server) getUpdateSettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.loadUpdateSettings()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, cfg)
}

func (s *Server) putUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Proxy       string  `json:"proxy"`
		GitHubToken *string `json:"github_token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil {
		writeErr(w, 400, "更新网络设置格式无效")
		return
	}
	cfg := updateSettings{Proxy: body.Proxy}
	if err := cfg.validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	raw, err := json.Marshal(struct {
		Proxy string `json:"proxy"`
	}{Proxy: cfg.Proxy})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.m.pg.SetSettingContext(r.Context(), updateSettingsKey, string(raw)); err != nil {
		writeErr(w, 500, "保存更新网络设置失败")
		return
	}
	if body.GitHubToken != nil {
		tok := strings.TrimSpace(*body.GitHubToken)
		if err := s.m.pg.SetSettingContext(r.Context(), updateGitHubTokenKey, tok); err != nil {
			writeErr(w, 500, "保存 GitHub Token 失败")
			return
		}
	}
	reloaded, err := s.loadUpdateSettings()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, reloaded)
}

// Capture one effective proxy for both release discovery and all asset downloads.
// A different proxy bypasses cached success/error results from the previous route.
func (s *Server) updateClient() (*http.Client, string, error) {
	cfg, err := s.loadUpdateSettings()
	if err != nil {
		return nil, "", err
	}
	client, err := selfupdate.NewClient(cfg.Proxy)
	return client, cfg.Proxy, err
}

func (s *Server) updateContext(ctx context.Context) (context.Context, string) {
	tok := s.loadUpdateGitHubToken()
	if tok == "" {
		return ctx, ""
	}
	sum := sha256.Sum256([]byte(tok))
	return selfupdate.WithGitHubToken(ctx, tok), "|tok:" + hex.EncodeToString(sum[:6])
}

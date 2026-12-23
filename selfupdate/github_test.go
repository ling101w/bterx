package selfupdate

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type releaseTransport func(*http.Request) (*http.Response, error)

func (f releaseTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFetchLatestUsesForkRelease(t *testing.T) {
	client := &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		if got := r.URL.String(); got != "https://api.github.com/repos/ling101w/bterx/releases/latest" {
			t.Fatalf("unexpected update source: %s", got)
		}
		if r.Method != http.MethodGet || r.Header.Get("Accept") != "application/vnd.github+json" {
			t.Fatalf("invalid GitHub request: %s %v", r.Method, r.Header)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{
			"tag_name":"v2.7.2",
			"assets":[
				{"name":"artex-2.7.2-linux-arm64.zip","browser_download_url":"https://github.com/ling101w/bterx/releases/download/v2.7.2/artex-2.7.2-linux-arm64.zip","url":"https://api.github.com/repos/ling101w/bterx/releases/assets/1"},
				{"name":"SHA256SUMS","browser_download_url":"https://github.com/ling101w/bterx/releases/download/v2.7.2/SHA256SUMS","url":"https://api.github.com/repos/ling101w/bterx/releases/assets/2"}
			]
		}`))}, nil
	})}
	rel, err := FetchLatest(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{AssetName(rel.TagName, "linux", "arm64"), sumsAsset} {
		asset, ok := rel.FindAsset(name)
		if !ok {
			t.Fatalf("missing release asset %s", name)
		}
		body, err := get(context.Background(), &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("asset"))}, nil
		})}, asset.URL)
		if err != nil {
			t.Fatalf("fork asset URL rejected: %v", err)
		}
		body.Close()
	}
}

func TestFetchLatestMissingRelease(t *testing.T) {
	client := &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})}
	_, err := FetchLatest(context.Background(), client)
	if err == nil || !strings.Contains(err.Error(), "ling101w/bterx") || !strings.Contains(err.Error(), "不可访问或尚未发布") {
		t.Fatalf("unexpected missing-release error: %v", err)
	}
}

func TestFetchLatestWithGitHubTokenHeader(t *testing.T) {
	var gotAuth string
	client := &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		gotAuth = r.Header.Get("Authorization")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"tag_name":"v2.7.3","assets":[]}`))}, nil
	})}
	ctx := WithGitHubToken(context.Background(), "ghp_test_token_123")
	rel, err := FetchLatest(ctx, client)
	if err != nil || rel.TagName != "v2.7.3" {
		t.Fatalf("FetchLatest with token failed: rel=%+v err=%v", rel, err)
	}
	if gotAuth != "Bearer ghp_test_token_123" {
		t.Fatalf("expected Bearer auth header, got %q", gotAuth)
	}
}

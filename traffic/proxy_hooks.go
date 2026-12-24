package traffic

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/vault"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// ProxyTransformHook enables transparent proxy-layer identity injection
// (X-Bterx-Identity), dynamic request signing (X-Bterx-Mutator), and passive
// Set-Cookie / credential harvesting without exposing plaintext secrets to LLMs.
type ProxyTransformHook struct {
	ResolveIdentity func(identityID string) (*vault.SessionJar, error)
	ResolveMutator  func(mutatorID string) (*vault.RequestMutator, error)
	SaveIdentity    func(identityID string, jar *vault.SessionJar)
	// PassiveHarvestIdentity, when non-empty, passively harvests Cookie / auth
	// headers observed on proxy requests (e.g., interactive human browser login)
	// into this sealed identity context.
	PassiveHarvestIdentity func() string
}

// SetProxyTransformHook installs or replaces the active proxy transform hook.
func (t *Traffic) SetProxyTransformHook(h *ProxyTransformHook) {
	if t == nil {
		return
	}
	t.proxyHook.Store(h)
}

type flowRedactionState struct {
	identityID string
	jar        *vault.SessionJar
	secrets    []string
}

func (t *Traffic) applyProxyRequestTransforms(f *mproxy.Flow) {
	if t == nil || f == nil || f.Request == nil || f.Request.Header == nil || f.Request.URL == nil {
		return
	}
	hdr := f.Request.Header
	idName := strings.TrimSpace(hdr.Get(vault.HeaderIdentity))
	mutName := strings.TrimSpace(hdr.Get(vault.HeaderMutator))

	// Always strip internal control headers before forwarding upstream.
	if idName != "" || mutName != "" {
		hdr = hdr.Clone()
		hdr.Del(vault.HeaderIdentity)
		hdr.Del(vault.HeaderMutator)
		f.Request.Header = hdr
	}

	hook := t.proxyHook.Load()
	if hook == nil {
		return
	}

	var state flowRedactionState

	// Passive browser/proxy harvesting when no explicit X-Bterx-Identity was sent.
	if idName == "" && hook.PassiveHarvestIdentity != nil && hook.ResolveIdentity != nil && hook.SaveIdentity != nil {
		if targetCtx := strings.TrimSpace(hook.PassiveHarvestIdentity()); targetCtx != "" {
			if jar, err := hook.ResolveIdentity(targetCtx); err == nil && jar != nil {
				if jar.HarvestFromRequestHeaders(f.Request.URL, f.Request.Header) {
					hook.SaveIdentity(targetCtx, jar)
				}
				state.identityID = targetCtx
				state.jar = jar
			}
		}
	}

	// Explicit sealed identity injection (X-Bterx-Identity).
	if idName != "" && !strings.EqualFold(idName, "anonymous") && !strings.EqualFold(idName, "default") && hook.ResolveIdentity != nil {
		if jar, err := hook.ResolveIdentity(idName); err == nil && jar != nil {
			inj := jar.ApplyToHeaders(f.Request.URL, f.Request.Header, idName, time.Now())
			state.identityID = idName
			state.jar = jar
			state.secrets = append(state.secrets, inj.Values...)
		}
	}

	// Explicit dynamic request signing (X-Bterx-Mutator).
	if mutName != "" && hook.ResolveMutator != nil {
		if mut, err := hook.ResolveMutator(mutName); err == nil && mut != nil {
			uCopy := *f.Request.URL
			mReq := &vault.MutableHTTPRequest{
				Method:  f.Request.Method,
				URL:     &uCopy,
				Headers: f.Request.Header,
				Body:    f.Request.Body,
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			res, merr := mut.Apply(ctx, mReq, time.Now())
			cancel()
			if merr == nil && res != nil {
				*f.Request.URL = uCopy
				f.Request.Body = mReq.Body
				if len(mReq.Body) > 0 || f.Request.Header.Get("Content-Length") != "" {
					f.Request.Header.Set("Content-Length", strconv.Itoa(len(mReq.Body)))
				}
				state.secrets = append(state.secrets, res.InjectedValues...)
			}
		}
	}

	if state.jar != nil || len(state.secrets) > 0 {
		t.flowRedactions.Store(f, &state)
	}
}

func (t *Traffic) finalizeProxyResponseTransforms(f *mproxy.Flow) []string {
	if t == nil || f == nil {
		return nil
	}
	raw, ok := t.flowRedactions.LoadAndDelete(f)
	if !ok {
		return nil
	}
	state, _ := raw.(*flowRedactionState)
	if state == nil {
		return nil
	}
	// Auto-ingest Set-Cookie responses into the active sealed identity jar.
	if state.jar != nil && state.identityID != "" && f.Response != nil && f.Response.Header != nil && f.Request != nil && f.Request.URL != nil {
		if setCookies := f.Response.Header.Values("Set-Cookie"); len(setCookies) > 0 {
			if state.jar.IngestSetCookies(f.Request.URL, setCookies, time.Now()) {
				if hook := t.proxyHook.Load(); hook != nil && hook.SaveIdentity != nil {
					hook.SaveIdentity(state.identityID, state.jar)
				}
			}
			for _, sc := range setCookies {
				if nv, _, ok := strings.Cut(sc, ";"); ok {
					if _, val, ok2 := strings.Cut(nv, "="); ok2 && len(strings.TrimSpace(val)) >= 4 {
						state.secrets = append(state.secrets, strings.TrimSpace(val))
					}
				}
			}
		}
	}
	return state.secrets
}

func (t *Traffic) clearFlowRedaction(f *mproxy.Flow) {
	if t == nil || f == nil {
		return
	}
	t.flowRedactions.Delete(f)
}

func redactHeaderLines(head string, secrets []string) string {
	if len(secrets) == 0 {
		return head
	}
	return vault.RedactSensitiveText(head, secrets)
}

func redactBodyBytes(body []byte, secrets []string) []byte {
	if len(body) == 0 || len(secrets) == 0 {
		return body
	}
	redacted := vault.RedactSensitiveText(string(body), secrets)
	if redacted == string(body) {
		return body
	}
	return []byte(redacted)
}

// Helper ensuring url.URL import stays clean if needed by callers.
var _ = (*url.URL)(nil)
var _ = http.Header(nil)

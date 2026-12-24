package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/oast"
	"github.com/Autumn-27/artex/vault"
)

func TestOpenAPISpecParsingExternalRefBlockAndShadowDiff(t *testing.T) {
	specYAML := `
openapi: 3.0.3
info:
  title: Demo Store API
  version: "1.0"
servers:
  - url: https://api.example.com/v1
paths:
  /orders/{id}:
    get:
      operationId: getOrder
      security:
        - bearerAuth: []
      parameters:
        - name: id
          in: path
        - name: fields
          in: query
      responses:
        "200":
          description: ok
  /external-ref:
    get:
      parameters:
        - $ref: "http://169.254.169.254/latest/meta-data/"
      responses:
        "200":
          description: ok
  /admin/audit:
    post:
      responses:
        "200":
          description: ok
`
	doc, err := ParseOpenAPISpec([]byte(specYAML))
	if err != nil {
		t.Fatalf("ParseOpenAPISpec: %v", err)
	}
	if doc.Status != "partial" || len(doc.UnresolvedRefs) != 1 || !strings.Contains(doc.UnresolvedRefs[0], "external $ref refused") {
		t.Fatalf("expected external $ref refusal, got status=%s refs=%v", doc.Status, doc.UnresolvedRefs)
	}

	diff := CompareOpenAPIWithTraffic(doc, []ObservedHTTPExchange{
		{ID: "ex-1", Method: "GET", URL: "https://api.example.com/v1/orders/42", StatusCode: 200, HasAuth: false, QueryKeys: []string{"fields", "isAdmin"}},
		{ID: "ex-2", Method: "POST", URL: "https://api.example.com/v1/shadow/debug-dump", StatusCode: 200, HasAuth: false},
	})
	if len(diff.ShadowAPIs) != 1 || diff.ShadowAPIs[0].ID != "ex-2" {
		t.Fatalf("expected 1 shadow API, got %+v", diff.ShadowAPIs)
	}
	if len(diff.UndocumentedParameters) != 1 || diff.UndocumentedParameters[0]["parameter"] != "isAdmin" {
		t.Fatalf("expected undocumented param isAdmin, got %+v", diff.UndocumentedParameters)
	}
	if len(diff.AuthDrifts) != 1 {
		t.Fatalf("expected 1 auth drift for unauth 200 on secured /orders/{id}, got %+v", diff.AuthDrifts)
	}
	if len(diff.UnprobedOperations) < 1 {
		t.Fatalf("expected unprobed /admin/audit operation, got %+v", diff.UnprobedOperations)
	}
}

func TestGraphQLIntrospectionProtoAndRealBodyBFLAMatrix(t *testing.T) {
	intro := `{
	  "data": {
	    "__schema": {
	      "queryType": {"name": "Query"},
	      "mutationType": {"name": "Mutation"},
	      "types": [
	        {"name": "Query", "fields": [{"name": "me", "args": []}]},
	        {"name": "Mutation", "fields": [
	          {"name": "deleteUser", "args": [{"name": "id"}]},
	          {"name": "updateRole", "args": [{"name": "role"}]}
	        ]}
	      ]
	    }
	  }
	}`
	ops, err := ParseGraphQLIntrospection([]byte(intro))
	if err != nil || len(ops) != 3 {
		t.Fatalf("ParseGraphQLIntrospection: err=%v ops=%+v", err, ops)
	}

	// Real POST /graphql where both calls hit /graphql (URL does NOT contain op name!).
	// deleteUser returns real data for both admin & low_priv -> BFLA candidate.
	// updateRole returns HTTP 200 {"data":{"updateRole":null},"errors":[{"message":"forbidden"}]} for low_priv -> NOT BFLA!
	calls := []GraphQLObservedCall{
		{
			IdentityID:   "admin",
			URL:          "https://api.example.com/graphql",
			RequestBody:  []byte(`{"operationName":"deleteUser","query":"mutation deleteUser { deleteUser(id: 1) { ok } }"}`),
			StatusCode:   200,
			ResponseBody: []byte(`{"data":{"deleteUser":{"ok":true}}}`),
		},
		{
			IdentityID:   "low_priv",
			URL:          "https://api.example.com/graphql",
			RequestBody:  []byte(`{"query":"mutation { deleteUser(id: 2) { ok } }"}`),
			StatusCode:   200,
			ResponseBody: []byte(`{"data":{"deleteUser":{"ok":true}}}`),
		},
		{
			IdentityID:   "admin",
			URL:          "https://api.example.com/graphql",
			RequestBody:  []byte(`{"operationName":"updateRole","query":"mutation updateRole { updateRole(role: \"admin\") }"}`),
			StatusCode:   200,
			ResponseBody: []byte(`{"data":{"updateRole":true}}`),
		},
		{
			IdentityID:   "low_priv",
			URL:          "https://api.example.com/graphql",
			RequestBody:  []byte(`{"operationName":"updateRole","query":"mutation updateRole { updateRole(role: \"admin\") }"}`),
			StatusCode:   200,
			ResponseBody: []byte(`{"data":{"updateRole":null},"errors":[{"message":"Permission denied"}]}`),
		},
	}

	matrix := BuildGraphQLGRPCBFLAMatrix(ops, calls)
	byName := map[string]BFLAMatrixRow{}
	for _, r := range matrix {
		byName[r.Operation.Name] = r
	}
	if !byName["deleteUser"].BFLACandidate {
		t.Fatalf("expected deleteUser to be flagged as BFLA candidate: %+v", byName["deleteUser"])
	}
	if byName["updateRole"].BFLACandidate || byName["updateRole"].Outcomes["low_priv"] != "denied_graphql_error" {
		t.Fatalf("expected updateRole HTTP-200 GraphQL error to be denied_graphql_error (not BFLA): %+v", byName["updateRole"])
	}

	protoOps := ParseProtoText("service BillingService {\n  rpc RefundOrder(RefundReq) returns (RefundResp);\n}\n")
	if len(protoOps) != 1 || protoOps[0].Service != "BillingService" || protoOps[0].Name != "RefundOrder" {
		t.Fatalf("ParseProtoText failed: %+v", protoOps)
	}
}

func TestManagedHTTPSendRedirectAuthStripAndOOBVerifier(t *testing.T) {
	// Cross-origin redirect target must NOT receive origin-A Authorization header.
	var targetBAuth string
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetBAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"from":"srvB"}`))
	}))
	defer srvB.Close()

	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srvB.URL+"/landed", http.StatusFound)
	}))
	defer srvA.Close()

	uA, _ := url.Parse(srvA.URL)
	jar := &vault.SessionJar{}
	jar.SetHeader("Authorization", "Bearer origin_a_secret_token", uA.Hostname())

	res, err := ExecuteManagedHTTPSend(context.Background(), HTTPSendDeps{
		ResolveIdentity: func(string) (*vault.SessionJar, error) { return jar, nil },
	}, "GET", srvA.URL+"/start", nil, nil, "user_a", "", true, 5000)
	if err != nil {
		t.Fatalf("ExecuteManagedHTTPSend: %v", err)
	}
	if res.StatusCode != 200 || targetBAuth != "" {
		t.Fatalf("cross-origin redirect leaked Authorization=%q (status=%d)", targetBAuth, res.StatusCode)
	}

	// Verifier 8th mode: oob_callback end-to-end with embedded OAST HTTP listener.
	mgr := oast.NewManager(oast.Config{})
	defer mgr.Close()
	if _, err := mgr.StartHTTP("127.0.0.1:0"); err != nil {
		t.Fatalf("StartHTTP: %v", err)
	}
	ssrfTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cb := r.URL.Query().Get("url")
		if cb != "" {
			go func() {
				resp, gerr := http.Get(cb)
				if gerr == nil {
					_ = resp.Body.Close()
				}
			}()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ssrfTarget.Close()

	ver := evidence.NewVerifier(nil, ssrfTarget.Client())
	ver.OAST = mgr
	verdict := ver.Verify(context.Background(), evidence.VerifySpec{
		Mode: evidence.VerifyModeOOBCallback,
		PositiveReq: &evidence.ReplayHTTPRequest{
			Method: http.MethodGet,
			URL:    ssrfTarget.URL + "/fetch?url={{OAST_URL}}",
		},
		OASTWaitSeconds: 3,
	})
	if verdict.Status != evidence.VerdictVerifiedByCode || !verdict.Passed {
		t.Fatalf("expected OOB callback verified_by_code, got %+v", verdict)
	}
	_ = time.Now()
}

func TestManagedHTTPSendAutoReauthAndRetry(t *testing.T) {
	var loginCalls int
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			loginCalls++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"FRESH_TOKEN_777"}`))
		case "/secret":
			if r.Header.Get("Authorization") == "Bearer FRESH_TOKEN_777" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"expired"}`))
		}
	}))
	defer apiSrv.Close()

	jar := &vault.SessionJar{
		Headers: map[string]string{"Authorization": "Bearer STALE_TOKEN"},
	}
	var saved bool
	tracker := vault.NewReauthTracker()
	recipe := &vault.LoginRecipe{
		ContextID:        "memberA",
		Method:           http.MethodPost,
		URL:              apiSrv.URL + "/login",
		ExtractFrom:      "json_body",
		ExtractKey:       "/token",
		InjectAs:         "header",
		InjectHeaderName: "Authorization",
		InjectFormat:     "bearer",
		FailureThreshold: 1,
	}
	res, err := ExecuteManagedHTTPSend(context.Background(), HTTPSendDeps{
		ResolveIdentity:    func(string) (*vault.SessionJar, error) { return jar, nil },
		SaveIdentity:       func(_ string, _ *vault.SessionJar) { saved = true },
		ReauthTracker:      tracker,
		ResolveLoginRecipe: func(string) (*vault.LoginRecipe, error) { return recipe, nil },
	}, http.MethodGet, apiSrv.URL+"/secret", nil, nil, "memberA", "", false, 5000)
	if err != nil {
		t.Fatalf("ExecuteManagedHTTPSend auto-reauth: %v", err)
	}
	if !res.ReauthRefreshed || res.StatusCode != http.StatusOK || loginCalls != 1 || !saved {
		t.Fatalf("expected single-flight reauth + GET retry -> 200, got res=%+v loginCalls=%d saved=%v", res, loginCalls, saved)
	}
}

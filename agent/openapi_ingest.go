package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// OpenAPIOperation is one normalized API operation parsed from OpenAPI 3.x or Swagger 2.0.
type OpenAPIOperation struct {
	Method          string   `json:"method"`
	PathTemplate    string   `json:"path_template"`
	OperationID     string   `json:"operation_id,omitempty"`
	Summary         string   `json:"summary,omitempty"`
	DeclaredParams  []string `json:"declared_params,omitempty"`
	BodyParams      []string `json:"body_params,omitempty"`
	RequiresAuth    bool     `json:"requires_auth"`
	SecuritySchemes []string `json:"security_schemes,omitempty"`
	ResponseCodes   []string `json:"response_codes,omitempty"`
}

// OpenAPIDocument holds a parsed OpenAPI / Swagger spec with external $ref warnings.
type OpenAPIDocument struct {
	Title          string             `json:"title,omitempty"`
	Version        string             `json:"version,omitempty"`
	ServerPrefixes []string           `json:"server_prefixes,omitempty"`
	Operations     []OpenAPIOperation `json:"operations"`
	UnresolvedRefs []string           `json:"unresolved_refs,omitempty"`
	Status         string             `json:"status"` // complete | partial
}

// ObservedHTTPExchange is a lightweight observed traffic snapshot for spec diffing.
type ObservedHTTPExchange struct {
	ID         string            `json:"id"`
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	StatusCode int               `json:"status_code"`
	HasAuth    bool              `json:"has_auth"`
	QueryKeys  []string          `json:"query_keys,omitempty"`
	BodyKeys   []string          `json:"body_keys,omitempty"`
	RespKeys   []string          `json:"resp_keys,omitempty"`
}

// OpenAPIComparisonReport surfaces shadow APIs, undocumented parameters, auth
// drift, and unprobed declared operations between spec and real traffic.
type OpenAPIComparisonReport struct {
	ShadowAPIs              []ObservedHTTPExchange `json:"shadow_apis,omitempty"`               // undocumented_exchange
	UndocumentedParameters  []map[string]any       `json:"undocumented_parameters,omitempty"`   // undocumented_parameter
	AuthDrifts              []map[string]any       `json:"auth_drifts,omitempty"`               // authentication_difference
	UndocumentedStatusCodes []map[string]any       `json:"undocumented_status_codes,omitempty"` // undocumented_response_status
	UnprobedOperations      []OpenAPIOperation     `json:"unprobed_operations,omitempty"`       // missing_declared_operations
	DifferenceIsNotVuln     bool                   `json:"difference_is_not_vulnerability"`
}

// ParseOpenAPISpec parses OpenAPI 3.x or Swagger 2.0 from JSON or YAML while
// strictly refusing external $ref URLs (SSRF prevention) and detecting cycles.
func ParseOpenAPISpec(raw []byte) (*OpenAPIDocument, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty OpenAPI document")
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		var yAny any
		if yerr := yaml.Unmarshal(raw, &yAny); yerr != nil {
			return nil, fmt.Errorf("parse OpenAPI JSON/YAML failed: %v", yerr)
		}
		conv := normalizeYAMLMap(yAny)
		m, ok := conv.(map[string]any)
		if !ok {
			return nil, errors.New("OpenAPI root must be an object")
		}
		root = m
	}

	doc := &OpenAPIDocument{Status: "complete"}
	if info, ok := root["info"].(map[string]any); ok {
		doc.Title = fmt.Sprint(info["title"])
		if doc.Title == "<nil>" {
			doc.Title = ""
		}
		if v, ok := info["version"].(string); ok {
			doc.Version = v
		}
	}

	// Collect server base path prefixes (OpenAPI 3 servers[].url or Swagger 2 basePath).
	prefixSeen := map[string]bool{}
	if bp, ok := root["basePath"].(string); ok && strings.TrimSpace(bp) != "" && bp != "/" {
		p := "/" + strings.Trim(strings.TrimSpace(bp), "/")
		prefixSeen[p] = true
		doc.ServerPrefixes = append(doc.ServerPrefixes, p)
	}
	if servers, ok := root["servers"].([]any); ok {
		for _, s := range servers {
			sm, _ := s.(map[string]any)
			rawU, _ := sm["url"].(string)
			if u, err := url.Parse(strings.TrimSpace(rawU)); err == nil && u.Path != "" && u.Path != "/" {
				p := "/" + strings.Trim(u.Path, "/")
				if !prefixSeen[p] {
					prefixSeen[p] = true
					doc.ServerPrefixes = append(doc.ServerPrefixes, p)
				}
			}
		}
	}

	globalSec := extractSecurityNames(root["security"])
	unresolved := map[string]bool{}
	resolveLocalRef := func(obj map[string]any) map[string]any {
		return resolveOpenAPIRef(root, obj, map[string]bool{}, unresolved)
	}

	pathsObj, _ := root["paths"].(map[string]any)
	pathKeys := make([]string, 0, len(pathsObj))
	for p := range pathsObj {
		pathKeys = append(pathKeys, p)
	}
	sort.Strings(pathKeys)

	httpMethods := []string{"get", "post", "put", "patch", "delete", "options", "head"}
	for _, pathTpl := range pathKeys {
		pathItem, ok := pathsObj[pathTpl].(map[string]any)
		if !ok {
			continue
		}
		pathItem = resolveLocalRef(pathItem)
		pathParams := collectOpenAPIParamNames(pathItem["parameters"], resolveLocalRef)

		for _, m := range httpMethods {
			opRaw, ok := pathItem[m].(map[string]any)
			if !ok {
				continue
			}
			op := resolveLocalRef(opRaw)
			paramSet := make(map[string]bool, len(pathParams))
			for _, p := range pathParams {
				paramSet[p] = true
			}
			for _, p := range collectOpenAPIParamNames(op["parameters"], resolveLocalRef) {
				paramSet[p] = true
			}
			bodySet := collectOpenAPIBodyParams(op, resolveLocalRef)

			secNames := globalSec
			if _, hasOpSec := op["security"]; hasOpSec {
				secNames = extractSecurityNames(op["security"])
			}

			var respCodes []string
			if resps, ok := op["responses"].(map[string]any); ok {
				for code := range resps {
					respCodes = append(respCodes, code)
				}
				sort.Strings(respCodes)
			}

			opID, _ := op["operationId"].(string)
			summary, _ := op["summary"].(string)
			doc.Operations = append(doc.Operations, OpenAPIOperation{
				Method:          strings.ToUpper(m),
				PathTemplate:    pathTpl,
				OperationID:     opID,
				Summary:         summary,
				DeclaredParams:  sortedKeysMap(paramSet),
				BodyParams:      sortedKeysMap(bodySet),
				RequiresAuth:    len(secNames) > 0,
				SecuritySchemes: secNames,
				ResponseCodes:   respCodes,
			})
		}
	}

	for r := range unresolved {
		doc.UnresolvedRefs = append(doc.UnresolvedRefs, r)
	}
	sort.Strings(doc.UnresolvedRefs)
	if len(doc.UnresolvedRefs) > 0 {
		doc.Status = "partial"
	}
	return doc, nil
}

// CompareOpenAPIWithTraffic compares a parsed OpenAPI document against observed
// HTTP exchanges to flag shadow APIs, hidden parameters, auth drift, and
// unexercised spec endpoints.
func CompareOpenAPIWithTraffic(doc *OpenAPIDocument, observed []ObservedHTTPExchange) *OpenAPIComparisonReport {
	rep := &OpenAPIComparisonReport{DifferenceIsNotVuln: true}
	if doc == nil {
		return rep
	}
	type compiledOp struct {
		op OpenAPIOperation
		re *regexp.Regexp
	}
	compiled := make([]compiledOp, 0, len(doc.Operations))
	for _, op := range doc.Operations {
		compiled = append(compiled, compiledOp{op: op, re: compilePathTemplateRegex(op.PathTemplate)})
	}
	matchedOps := make(map[int]bool)

	for _, ex := range observed {
		u, err := url.Parse(ex.URL)
		if err != nil {
			continue
		}
		pathCandidates := buildOpenAPIPathCandidates(u.Path, doc.ServerPrefixes)
		matchIdx := -1
		for i, c := range compiled {
			if !strings.EqualFold(c.op.Method, ex.Method) {
				continue
			}
			for _, cand := range pathCandidates {
				if c.re.MatchString(cand) {
					matchIdx = i
					break
				}
			}
			if matchIdx >= 0 {
				break
			}
		}

		if matchIdx < 0 {
			rep.ShadowAPIs = append(rep.ShadowAPIs, ex)
			continue
		}
		matchedOps[matchIdx] = true
		op := compiled[matchIdx].op

		// Check undocumented query/body parameters.
		declared := make(map[string]bool, len(op.DeclaredParams)+len(op.BodyParams))
		for _, p := range op.DeclaredParams {
			declared[strings.ToLower(p)] = true
		}
		for _, p := range op.BodyParams {
			declared[strings.ToLower(p)] = true
		}
		for _, k := range append(append([]string(nil), ex.QueryKeys...), ex.BodyKeys...) {
			if !declared[strings.ToLower(k)] {
				rep.UndocumentedParameters = append(rep.UndocumentedParameters, map[string]any{
					"exchange_id": ex.ID,
					"method":      ex.Method,
					"path":        op.PathTemplate,
					"parameter":   k,
				})
			}
		}

		// Check auth drift (spec demands auth, yet unauthenticated request got 2xx).
		if op.RequiresAuth && !ex.HasAuth && ex.StatusCode >= 200 && ex.StatusCode < 300 {
			rep.AuthDrifts = append(rep.AuthDrifts, map[string]any{
				"exchange_id": ex.ID,
				"method":      ex.Method,
				"path":        op.PathTemplate,
				"status_code": ex.StatusCode,
				"detail":      "OpenAPI 声明需要鉴权，但无凭据实测返回 2xx（需进一步核实是否缺失鉴权）",
			})
		}

		// Check undocumented response status code.
		if ex.StatusCode > 0 && len(op.ResponseCodes) > 0 {
			codeStr := fmt.Sprintf("%d", ex.StatusCode)
			found := false
			for _, rc := range op.ResponseCodes {
				if rc == codeStr || rc == "default" || (len(rc) == 3 && rc[0] == codeStr[0] && strings.EqualFold(rc[1:], "xx")) {
					found = true
					break
				}
			}
			if !found {
				rep.UndocumentedStatusCodes = append(rep.UndocumentedStatusCodes, map[string]any{
					"exchange_id": ex.ID,
					"method":      ex.Method,
					"path":        op.PathTemplate,
					"status_code": ex.StatusCode,
					"declared":    op.ResponseCodes,
				})
			}
		}
	}

	for i, c := range compiled {
		if !matchedOps[i] {
			rep.UnprobedOperations = append(rep.UnprobedOperations, c.op)
		}
	}
	return rep
}

func compilePathTemplateRegex(tpl string) *regexp.Regexp {
	parts := strings.Split(strings.TrimSpace(tpl), "/")
	var b strings.Builder
	b.WriteString("^")
	for i, seg := range parts {
		if i > 0 {
			b.WriteString("/")
		}
		if (strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}")) || strings.HasPrefix(seg, ":") {
			b.WriteString(`[^/]+`)
		} else {
			b.WriteString(regexp.QuoteMeta(seg))
		}
	}
	b.WriteString("/?$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return regexp.MustCompile("^" + regexp.QuoteMeta(tpl) + "$")
	}
	return re
}

func buildOpenAPIPathCandidates(obsPath string, prefixes []string) []string {
	if obsPath == "" {
		obsPath = "/"
	}
	out := []string{obsPath}
	for _, pre := range prefixes {
		if strings.HasPrefix(obsPath, pre+"/") {
			out = append(out, strings.TrimPrefix(obsPath, pre))
		} else if obsPath == pre {
			out = append(out, "/")
		}
	}
	return out
}

func resolveOpenAPIRef(root, obj map[string]any, visiting, unresolved map[string]bool) map[string]any {
	ref, ok := obj["$ref"].(string)
	if !ok || strings.TrimSpace(ref) == "" {
		return obj
	}
	ref = strings.TrimSpace(ref)
	// Strictly refuse external $ref URLs or files (SSRF prevention).
	if !strings.HasPrefix(ref, "#/") {
		unresolved[ref+" (external $ref refused)"] = true
		return obj
	}
	if visiting[ref] {
		unresolved[ref+" (cyclic $ref)"] = true
		return obj
	}
	visiting[ref] = true
	defer delete(visiting, ref)

	segs := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
	var cur any = root
	for _, s := range segs {
		s = strings.ReplaceAll(strings.ReplaceAll(s, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			unresolved[ref] = true
			return obj
		}
		cur = m[s]
	}
	resolved, ok := cur.(map[string]any)
	if !ok {
		unresolved[ref] = true
		return obj
	}
	return resolveOpenAPIRef(root, resolved, visiting, unresolved)
}

func collectOpenAPIParamNames(raw any, resolve func(map[string]any) map[string]any) []string {
	arr, ok := raw.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		m = resolve(m)
		inLoc, _ := m["in"].(string)
		if inLoc == "body" {
			// Swagger 2.0 body schema properties
			if schema, ok := m["schema"].(map[string]any); ok {
				for k := range extractSchemaProps(schema, resolve) {
					out = append(out, k)
				}
			}
			continue
		}
		if name, ok := m["name"].(string); ok && strings.TrimSpace(name) != "" {
			out = append(out, strings.TrimSpace(name))
		}
	}
	return out
}

func collectOpenAPIBodyParams(op map[string]any, resolve func(map[string]any) map[string]any) map[string]bool {
	out := map[string]bool{}
	rb, ok := op["requestBody"].(map[string]any)
	if !ok {
		return out
	}
	rb = resolve(rb)
	content, ok := rb["content"].(map[string]any)
	if !ok {
		return out
	}
	for _, mtRaw := range content {
		mt, ok := mtRaw.(map[string]any)
		if !ok {
			continue
		}
		if schema, ok := mt["schema"].(map[string]any); ok {
			for k := range extractSchemaProps(schema, resolve) {
				out[k] = true
			}
		}
	}
	return out
}

func extractSchemaProps(schema map[string]any, resolve func(map[string]any) map[string]any) map[string]bool {
	out := map[string]bool{}
	if schema == nil {
		return out
	}
	schema = resolve(schema)
	if props, ok := schema["properties"].(map[string]any); ok {
		for k := range props {
			out[k] = true
		}
	}
	for _, comb := range []string{"allOf", "oneOf", "anyOf"} {
		if arr, ok := schema[comb].([]any); ok {
			for _, sub := range arr {
				if sm, ok := sub.(map[string]any); ok {
					for k := range extractSchemaProps(sm, resolve) {
						out[k] = true
					}
				}
			}
		}
	}
	return out
}

func extractSecurityNames(raw any) []string {
	arr, ok := raw.([]any)
	if !ok || len(arr) == 0 {
		return nil
	}
	seen := map[string]bool{}
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for k := range m {
			seen[k] = true
		}
	}
	return sortedKeysMap(seen)
}

func normalizeYAMLMap(v any) any {
	switch node := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(node))
		for k, val := range node {
			out[k] = normalizeYAMLMap(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(node))
		for k, val := range node {
			out[fmt.Sprint(k)] = normalizeYAMLMap(val)
		}
		return out
	case []any:
		out := make([]any, len(node))
		for i, val := range node {
			out[i] = normalizeYAMLMap(val)
		}
		return out
	default:
		return v
	}
}

func sortedKeysMap(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

package agent

import (
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/traffic"
)

// GraphQLGRPCOperation describes one normalized GraphQL field or gRPC RPC method.
type GraphQLGRPCOperation struct {
	Protocol   string   `json:"protocol"` // graphql | grpc
	Kind       string   `json:"kind"`     // query | mutation | subscription | rpc
	Service    string   `json:"service,omitempty"`
	Name       string   `json:"name"`
	Arguments  []string `json:"arguments,omitempty"`
	ReturnType string   `json:"return_type,omitempty"`
}

// GraphQLObservedCall captures one captured HTTP POST/GET GraphQL or gRPC call
// for accurate JSON-body BFLA matrix correlation (fixing Muteki's URL-only bug).
type GraphQLObservedCall struct {
	ExchangeID   string
	IdentityID   string
	URL          string
	RequestBody  []byte
	StatusCode   int
	ContentType  string
	ResponseBody []byte
}

// BFLAMatrixRow reports multi-identity access outcomes for one GraphQL/gRPC op.
type BFLAMatrixRow struct {
	Operation     GraphQLGRPCOperation `json:"operation"`
	Outcomes      map[string]string    `json:"outcomes"` // identity_id -> allowed_data | denied_graphql_error | denied_http | not_observed
	AllowedCount  int                  `json:"allowed_count"`
	BFLACandidate bool                 `json:"bfla_candidate"`
}

// ParseGraphQLIntrospection extracts Query / Mutation / Subscription operations
// from a standard GraphQL introspection JSON response (__schema or data.__schema).
func ParseGraphQLIntrospection(raw []byte) ([]GraphQLGRPCOperation, error) {
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	schemaObj, _ := root["__schema"].(map[string]any)
	if schemaObj == nil {
		if dataObj, ok := root["data"].(map[string]any); ok {
			schemaObj, _ = dataObj["__schema"].(map[string]any)
		}
	}
	if schemaObj == nil {
		return nil, errors.New("missing __schema in GraphQL introspection payload")
	}

	rootKindByType := map[string]string{}
	for field, kind := range map[string]string{
		"queryType":        "query",
		"mutationType":     "mutation",
		"subscriptionType": "subscription",
	} {
		if tObj, ok := schemaObj[field].(map[string]any); ok {
			if name, ok := tObj["name"].(string); ok && name != "" {
				rootKindByType[name] = kind
			}
		}
	}

	typesArr, _ := schemaObj["types"].([]any)
	var ops []GraphQLGRPCOperation
	for _, item := range typesArr {
		tm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tname, _ := tm["name"].(string)
		opKind, isRoot := rootKindByType[tname]
		if !isRoot {
			continue
		}
		fields, _ := tm["fields"].([]any)
		for _, f := range fields {
			fm, ok := f.(map[string]any)
			if !ok {
				continue
			}
			fname, _ := fm["name"].(string)
			if fname == "" || strings.HasPrefix(fname, "__") {
				continue
			}
			var args []string
			if argArr, ok := fm["args"].([]any); ok {
				for _, a := range argArr {
					if am, ok := a.(map[string]any); ok {
						if aname, ok := am["name"].(string); ok && aname != "" {
							args = append(args, aname)
						}
					}
				}
			}
			sort.Strings(args)
			ops = append(ops, GraphQLGRPCOperation{
				Protocol: "graphql",
				Kind:     opKind,
				Service:  tname,
				Name:     fname,
				Arguments: args,
			})
		}
	}
	sort.Slice(ops, func(i, j int) bool {
		if ops[i].Kind != ops[j].Kind {
			return ops[i].Kind < ops[j].Kind
		}
		return ops[i].Name < ops[j].Name
	})
	return ops, nil
}

var (
	protoServiceRe = regexp.MustCompile(`(?m)^\s*service\s+([A-Za-z0-9_]+)\s*\{`)
	protoRPCRe     = regexp.MustCompile(`(?m)^\s*rpc\s+([A-Za-z0-9_]+)\s*\(\s*(?:stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*returns\s*\(\s*(?:stream\s+)?([A-Za-z0-9_.]+)\s*\)`)
	gqlOpFieldRe   = regexp.MustCompile(`\b(?:query|mutation|subscription)\s+[A-Za-z0-9_]*[^{]*\{\s*([A-Za-z0-9_]+)`)
	gqlAnonFieldRe = regexp.MustCompile(`^\s*\{\s*([A-Za-z0-9_]+)`)
)

// ParseProtoText parses gRPC service and RPC definitions from .proto source text.
func ParseProtoText(protoText string) []GraphQLGRPCOperation {
	lines := strings.Split(protoText, "\n")
	curService := ""
	var ops []GraphQLGRPCOperation
	for _, line := range lines {
		if sm := protoServiceRe.FindStringSubmatch(line); len(sm) >= 2 {
			curService = sm[1]
			continue
		}
		if rm := protoRPCRe.FindStringSubmatch(line); len(rm) >= 4 {
			ops = append(ops, GraphQLGRPCOperation{
				Protocol:   "grpc",
				Kind:       "rpc",
				Service:    curService,
				Name:       rm[1],
				Arguments:  []string{rm[2]},
				ReturnType: rm[3],
			})
		}
	}
	return ops
}

// BuildGraphQLGRPCBFLAMatrix matches observed calls by parsing real POST JSON
// bodies (`operationName` + root selection field) AND evaluating GraphQL
// `{"errors":[...]}` + non-null `data` semantics instead of relying on HTTP 2xx.
func BuildGraphQLGRPCBFLAMatrix(ops []GraphQLGRPCOperation, calls []GraphQLObservedCall) []BFLAMatrixRow {
	rows := make([]BFLAMatrixRow, 0, len(ops))
	for _, op := range ops {
		outcomes := map[string]string{}
		for _, c := range calls {
			if !callMatchesOperation(op, c) {
				continue
			}
			ctxID := strings.TrimSpace(c.IdentityID)
			if ctxID == "" {
				ctxID = "anonymous"
			}
			outcomes[ctxID] = classifyGraphQLGRPCOutcome(op.Protocol, c)
		}
		allowed := 0
		for _, st := range outcomes {
			if st == "allowed_data" {
				allowed++
			}
		}
		bfla := allowed >= 2 && (op.Kind != "query")
		rows = append(rows, BFLAMatrixRow{
			Operation:     op,
			Outcomes:      outcomes,
			AllowedCount:  allowed,
			BFLACandidate: bfla,
		})
	}
	return rows
}

func callMatchesOperation(op GraphQLGRPCOperation, c GraphQLObservedCall) bool {
	if op.Protocol == "grpc" {
		lowURL := strings.ToLower(c.URL)
		if op.Service != "" && strings.Contains(lowURL, strings.ToLower("/"+op.Service+"/"+op.Name)) {
			return true
		}
		return strings.Contains(lowURL, strings.ToLower("/"+op.Name))
	}
	// GraphQL: parse JSON request body (`operationName` or root field in `query`).
	var body struct {
		OperationName string `json:"operationName"`
		Query         string `json:"query"`
	}
	if len(c.RequestBody) > 0 && json.Unmarshal(c.RequestBody, &body) == nil {
		if strings.EqualFold(strings.TrimSpace(body.OperationName), op.Name) {
			return true
		}
		if m := gqlOpFieldRe.FindStringSubmatch(body.Query); len(m) >= 2 && strings.EqualFold(m[1], op.Name) {
			return true
		}
		if m := gqlAnonFieldRe.FindStringSubmatch(body.Query); len(m) >= 2 && strings.EqualFold(m[1], op.Name) {
			return true
		}
	}
	return strings.Contains(strings.ToLower(c.URL), strings.ToLower(op.Name))
}

func classifyGraphQLGRPCOutcome(protocol string, c GraphQLObservedCall) string {
	if c.StatusCode < 200 || c.StatusCode >= 300 {
		return "denied_http"
	}
	if traffic.LooksLikeLoginOrSPAShell(c.StatusCode, c.ContentType, nil, c.ResponseBody) {
		return "denied_http"
	}
	if protocol == "graphql" {
		var resp struct {
			Data   map[string]any `json:"data"`
			Errors []any          `json:"errors"`
		}
		if json.Unmarshal(c.ResponseBody, &resp) == nil {
			if len(resp.Errors) > 0 {
				// Check whether all data fields are null/empty.
				hasNonNullData := false
				for _, v := range resp.Data {
					if v != nil {
						hasNonNullData = true
						break
					}
				}
				if !hasNonNullData {
					return "denied_graphql_error"
				}
			}
		}
	}
	return "allowed_data"
}

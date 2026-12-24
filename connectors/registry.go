package connectors

import "sort"

// Manifest declares one supported file importer or online recon connector.
type Manifest struct {
	ID            string   `json:"connector_id"`
	Kind          string   `json:"kind"` // file | online
	SourceSchema  string   `json:"source_schema"`
	Capabilities  []string `json:"capabilities"`
	CredentialReq bool     `json:"credential_required"`
	RetryPolicy   string   `json:"retry_policy"` // committed_items_not_repeated | submitted_unknown_not_replayed
	DefaultBase   string   `json:"default_base_url,omitempty"`
}

// Registry lists all built-in manifest-driven connectors & file importers in
// one unified catalog (avoiding Muteki's duplicated ingestion/file-import stacks).
var Registry = map[string]Manifest{
	"har":             {ID: "har", Kind: "file", SourceSchema: "har.1.2+json", Capabilities: []string{"import_file", "preview"}, RetryPolicy: "committed_items_not_repeated"},
	"burp_xml":        {ID: "burp_xml", Kind: "file", SourceSchema: "burp.xml", Capabilities: []string{"import_file", "preview"}, RetryPolicy: "committed_items_not_repeated"},
	"caido":           {ID: "caido", Kind: "file", SourceSchema: "caido.har+jsonl", Capabilities: []string{"import_file", "preview"}, RetryPolicy: "committed_items_not_repeated"},
	"postman":         {ID: "postman", Kind: "file", SourceSchema: "postman.v2.1+json", Capabilities: []string{"import_file", "preview"}, RetryPolicy: "committed_items_not_repeated"},
	"bbot":            {ID: "bbot", Kind: "file", SourceSchema: "bbot.events+jsonl", Capabilities: []string{"import_file", "preview"}, RetryPolicy: "committed_items_not_repeated"},
	"bbrf":            {ID: "bbrf", Kind: "file", SourceSchema: "bbrf.export+jsonl", Capabilities: []string{"import_file", "preview"}, RetryPolicy: "committed_items_not_repeated"},
	"reconftw":        {ID: "reconftw", Kind: "file", SourceSchema: "reconftw.assets+jsonl", Capabilities: []string{"import_file", "preview"}, RetryPolicy: "committed_items_not_repeated"},
	"cloud_inventory": {ID: "cloud_inventory", Kind: "file", SourceSchema: "cloud.inventory+json", Capabilities: []string{"import_file", "preview"}, RetryPolicy: "committed_items_not_repeated"},
	"fofa":            {ID: "fofa", Kind: "online", SourceSchema: "fofa.search-all+json", Capabilities: []string{"query", "verify"}, CredentialReq: true, RetryPolicy: "submitted_unknown_not_replayed", DefaultBase: "https://fofa.info"},
	"quake":           {ID: "quake", Kind: "online", SourceSchema: "quake.service+json", Capabilities: []string{"query", "verify"}, CredentialReq: true, RetryPolicy: "submitted_unknown_not_replayed", DefaultBase: "https://quake.360.net"},
	"shodan":          {ID: "shodan", Kind: "online", SourceSchema: "shodan.host-search+json", Capabilities: []string{"query", "verify"}, CredentialReq: true, RetryPolicy: "submitted_unknown_not_replayed", DefaultBase: "https://api.shodan.io"},
	"zoomeye":         {ID: "zoomeye", Kind: "online", SourceSchema: "zoomeye.host-search+json", Capabilities: []string{"query", "verify"}, CredentialReq: true, RetryPolicy: "submitted_unknown_not_replayed", DefaultBase: "https://api.zoomeye.org"},
	"github":          {ID: "github", Kind: "online", SourceSchema: "github.repo+commit", Capabilities: []string{"read_repository", "verify"}, CredentialReq: false, RetryPolicy: "submitted_unknown_not_replayed", DefaultBase: "https://api.github.com"},
	"gitlab":          {ID: "gitlab", Kind: "online", SourceSchema: "gitlab.repo+commit", Capabilities: []string{"read_repository", "verify"}, CredentialReq: false, RetryPolicy: "submitted_unknown_not_replayed", DefaultBase: "https://gitlab.com"},
}

// ListManifests returns all registered manifests sorted by ID.
func ListManifests() []Manifest {
	out := make([]Manifest, 0, len(Registry))
	for _, m := range Registry {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

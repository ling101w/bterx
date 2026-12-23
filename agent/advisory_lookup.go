package agent

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	actool "github.com/Autumn-27/norma/tool"
	_ "modernc.org/sqlite"
)

const (
	CVELookupToolName     = "cve_lookup"
	cveLookupDefaultLimit = 8
	cveLookupMaxLimit     = 20
)

// AdvisoryRecord represents one read-only component vulnerability metadata item
// stored in a local SQLite FTS5 index or local JSONL advisory catalog.
type AdvisoryRecord struct {
	ID               string   `json:"cve_id"`
	Product          string   `json:"product"`
	Vendor           string   `json:"vendor,omitempty"`
	AffectedVersions string   `json:"affected_versions"` // e.g. ">=10.0.0, <10.4.1"
	Severity         string   `json:"severity"`
	KEV              bool     `json:"kev,omitempty"`
	Summary          string   `json:"summary"`
	ReferencePaths   []string `json:"check_paths,omitempty"`
	MatchHints       []string `json:"match_hints,omitempty"`
	References       []string `json:"references,omitempty"`
	Source           string   `json:"source,omitempty"`
}

// hostAdvisoryCache keeps one shared read-only SQLite handle per resolved DB
// path in the host Go process so containerized workers incur zero per-container
// index memory overhead.
var hostAdvisoryCache struct {
	mu  sync.Mutex
	dbs map[string]*sql.DB
}

func openSharedAdvisoryDB(dbPath string) (*sql.DB, error) {
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		abs = filepath.Clean(dbPath)
	}
	hostAdvisoryCache.mu.Lock()
	defer hostAdvisoryCache.mu.Unlock()
	if hostAdvisoryCache.dbs == nil {
		hostAdvisoryCache.dbs = make(map[string]*sql.DB)
	}
	if dbh := hostAdvisoryCache.dbs[abs]; dbh != nil {
		return dbh, nil
	}
	dsn := "file:" + filepath.ToSlash(abs) + "?mode=ro&_pragma=busy_timeout(3000)"
	dbh, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	dbh.SetMaxOpenConns(2)
	dbh.SetMaxIdleConns(1)
	if err := dbh.Ping(); err != nil {
		if closeErr := dbh.Close(); closeErr != nil {
			log.Printf("[cve_lookup] close failed sqlite handle: %v", closeErr)
		}
		return nil, err
	}
	hostAdvisoryCache.dbs[abs] = dbh
	return dbh, nil
}

// BuildAdvisoryIndex builds a compact read-only SQLite FTS5 advisory index from
// a slice of AdvisoryRecord entries. Callers can periodically regenerate the
// index from offline NVD/OSV/CISA KEV metadata without restarting workers.
func BuildAdvisoryIndex(records []AdvisoryRecord, dbPath string) error {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return err
	}
	tmpPath := dbPath + ".tmp"
	if err := os.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	dbh, err := sql.Open("sqlite", tmpPath)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			if closeErr := dbh.Close(); closeErr != nil {
				log.Printf("[cve_lookup] close builder sqlite: %v", closeErr)
			}
		}
	}()

	schema := `
CREATE TABLE advisories (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	cve_id TEXT NOT NULL UNIQUE,
	product TEXT NOT NULL,
	vendor TEXT NOT NULL DEFAULT '',
	affected_versions TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT '',
	kev INTEGER NOT NULL DEFAULT 0,
	summary TEXT NOT NULL DEFAULT '',
	check_paths_json TEXT NOT NULL DEFAULT '[]',
	match_hints_json TEXT NOT NULL DEFAULT '[]',
	references_json TEXT NOT NULL DEFAULT '[]',
	source TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_advisories_product ON advisories(LOWER(product));
CREATE INDEX idx_advisories_vendor ON advisories(LOWER(vendor));
CREATE INDEX idx_advisories_cve_id ON advisories(UPPER(cve_id));
CREATE VIRTUAL TABLE advisories_fts USING fts5(
	cve_id, product, vendor, summary,
	content='advisories', content_rowid='id'
);
`
	if _, err := dbh.Exec(schema); err != nil {
		return fmt.Errorf("create advisory schema: %w", err)
	}
	tx, err := dbh.Begin()
	if err != nil {
		return err
	}
	ins, err := tx.Prepare(`INSERT OR REPLACE INTO advisories(
		cve_id, product, vendor, affected_versions, severity, kev, summary, check_paths_json, match_hints_json, references_json, source
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			log.Printf("[cve_lookup] rollback prepare: %v", rbErr)
		}
		return err
	}
	for _, r := range records {
		if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Product) == "" {
			continue
		}
		cpJSON, err := json.Marshal(r.ReferencePaths)
		if err != nil {
			cpJSON = []byte("[]")
		}
		mhJSON, err := json.Marshal(r.MatchHints)
		if err != nil {
			mhJSON = []byte("[]")
		}
		refJSON, err := json.Marshal(r.References)
		if err != nil {
			refJSON = []byte("[]")
		}
		kevInt := 0
		if r.KEV {
			kevInt = 1
		}
		if _, err := ins.Exec(
			strings.ToUpper(strings.TrimSpace(r.ID)),
			strings.TrimSpace(r.Product),
			strings.TrimSpace(r.Vendor),
			strings.TrimSpace(r.AffectedVersions),
			strings.ToLower(strings.TrimSpace(r.Severity)),
			kevInt,
			strings.TrimSpace(r.Summary),
			string(cpJSON),
			string(mhJSON),
			string(refJSON),
			strings.TrimSpace(r.Source),
		); err != nil {
			if closeErr := ins.Close(); closeErr != nil {
				log.Printf("[cve_lookup] close stmt: %v", closeErr)
			}
			if rbErr := tx.Rollback(); rbErr != nil {
				log.Printf("[cve_lookup] rollback insert: %v", rbErr)
			}
			return err
		}
	}
	if err := ins.Close(); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			log.Printf("[cve_lookup] rollback close: %v", rbErr)
		}
		return err
	}
	if _, err := tx.Exec(`INSERT INTO advisories_fts(advisories_fts) VALUES('rebuild')`); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			log.Printf("[cve_lookup] rollback fts rebuild: %v", rbErr)
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if err := dbh.Close(); err != nil {
		return err
	}
	closed = true
	// Evict cached handle for dbPath before atomic rename replacement.
	abs, err := filepath.Abs(dbPath)
	if err == nil {
		hostAdvisoryCache.mu.Lock()
		if old := hostAdvisoryCache.dbs[abs]; old != nil {
			if closeErr := old.Close(); closeErr != nil {
				log.Printf("[cve_lookup] close evicted sqlite: %v", closeErr)
			}
			delete(hostAdvisoryCache.dbs, abs)
		}
		hostAdvisoryCache.mu.Unlock()
	}
	return os.Rename(tmpPath, dbPath)
}

// AdvisoryDBPathOverride optionally supplies a persisted UI override path for
// the SQLite FTS5 CVE index (empty falls back to ARTEX_CVE_DB and auto-discovery).
var AdvisoryDBPathOverride func() string

func resolveAdvisoryDBPath(workDir string) string {
	if AdvisoryDBPathOverride != nil {
		if custom := strings.TrimSpace(AdvisoryDBPathOverride()); custom != "" {
			if st, err := os.Stat(custom); err == nil && !st.IsDir() {
				return custom
			}
		}
	}
	if env := strings.TrimSpace(os.Getenv("ARTEX_CVE_DB")); env != "" {
		if st, err := os.Stat(env); err == nil && !st.IsDir() {
			return env
		}
	}
	if wd := strings.TrimSpace(workDir); wd != "" {
		for _, cand := range []string{
			filepath.Join(wd, "cve-index.db"),
			filepath.Join(filepath.Dir(wd), "knowledge", "cve-index.db"),
			filepath.Join(wd, "knowledge", "cve-index.db"),
		} {
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand
			}
		}
	}
	return ""
}

func resolveAdvisoryJSONLFiles(workDir string) []string {
	var dirs []string
	if env := strings.TrimSpace(os.Getenv("ARTEX_CVE_DIR")); env != "" {
		dirs = append(dirs, env)
	}
	for _, kb := range resolveKBDirs(workDir) {
		dirs = append(dirs, filepath.Join(kb, "cves"))
	}
	seen := make(map[string]bool)
	var files []string
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(e.Name()))
			if ext != ".jsonl" && ext != ".json" {
				continue
			}
			full := filepath.Join(d, e.Name())
			if !seen[full] {
				seen[full] = true
				files = append(files, full)
			}
		}
	}
	sort.Strings(files)
	return files
}

// AdvisoryIndexInfo describes the currently mounted host-shared offline CVE index.
type AdvisoryIndexInfo struct {
	Ready         bool   `json:"ready"`
	Mode          string `json:"mode"` // "sqlite" | "jsonl" | "none"
	DBPath        string `json:"db_path,omitempty"`
	JSONLCount    int    `json:"jsonl_count,omitempty"`
	RecordCount   int    `json:"record_count,omitempty"`
	FileSizeBytes int64  `json:"file_size_bytes,omitempty"`
}

// ResolveAdvisoryIndexInfo inspects whether a host-shared SQLite FTS5 or JSONL
// offline advisory catalog is currently available for cve_lookup.
func ResolveAdvisoryIndexInfo(workDir string) AdvisoryIndexInfo {
	if dbPath := resolveAdvisoryDBPath(workDir); dbPath != "" {
		info := AdvisoryIndexInfo{
			Ready:  true,
			Mode:   "sqlite",
			DBPath: dbPath,
		}
		if st, err := os.Stat(dbPath); err == nil {
			info.FileSizeBytes = st.Size()
		}
		if dbh, err := openSharedAdvisoryDB(dbPath); err == nil {
			var cnt int
			if qerr := dbh.QueryRow(`SELECT COUNT(*) FROM advisories`).Scan(&cnt); qerr == nil {
				info.RecordCount = cnt
			}
		}
		return info
	}
	if files := resolveAdvisoryJSONLFiles(workDir); len(files) > 0 {
		return AdvisoryIndexInfo{
			Ready:      true,
			Mode:       "jsonl",
			JSONLCount: len(files),
		}
	}
	return AdvisoryIndexInfo{
		Ready: false,
		Mode:  "none",
	}
}

// productAliasGroups maps canonical product identifiers and common naming
// variants (Wappalyzer / Fingers / CISA KEV / OSV package names) so queries
// like "nextjs" or "spring-boot" or "httpd" match consistently across sources.
var productAliasGroups = [][]string{
	{"next.js", "nextjs"},
	{"spring boot", "spring-boot", "springboot", "springframework"},
	{"spring framework", "spring-framework", "springframework"},
	{"apache http server", "apache_http_server", "httpd"},
	{"apache tomcat", "tomcat"},
	{"apache shiro", "shiro"},
	{"apache struts", "struts2", "struts"},
	{"apache log4j", "log4j"},
	{"nginx", "openresty"},
	{"kubernetes", "k8s"},
	{"gitlab", "gitlab-ce", "gitlab-ee"},
	{"wordpress", "wp"},
	{"alibaba nacos", "nacos"},
	{"alibaba fastjson", "fastjson"},
	{"oracle weblogic", "weblogic"},
	{"atlassian confluence", "confluence"},
	{"atlassian jira", "jira"},
	{"microsoft exchange", "exchange server"},
	{"microsoft iis", "iis", "internet information services"},
	{"ruby on rails", "rails"},
	{"node.js", "nodejs"},
	{"postgresql", "postgres"},
	{"f5 big-ip", "big-ip", "bigip"},
	{"fortios", "fortigate"},
	{"pan-os", "panos"},
	{"citrix netscaler", "netscaler"},
	{"vmware vcenter", "vcenter"},
	{"jeecg-boot", "jeecgboot", "jeecg"},
	{"thinkphp", "topthink"},
	{"grafana", "grafana/grafana"},
	{"minio", "minio/minio"},
	{"keycloak", "org.keycloak"},
	{"jenkins", "jenkins-core"},
	{"argo cd", "argocd", "argo-cd"},
	{"harbor", "goharbor/harbor"},
}

type productSearchTerm struct {
	term      string
	exactOnly bool // short ambiguous tokens (e.g. "wp", "k8s") match exact product only
}

func expandProductAliases(raw string) []productSearchTerm {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" {
		return nil
	}
	seen := make(map[string]bool)
	var out []productSearchTerm
	add := func(t string, exactOnly bool) {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || seen[t] {
			return
		}
		seen[t] = true
		out = append(out, productSearchTerm{term: t, exactOnly: exactOnly})
	}

	// Primary query term always matches substring (or exact if very short).
	add(norm, false)

	// Normalize separators (e.g. "spring_boot" -> "spring-boot", "spring boot").
	compact := strings.NewReplacer("-", "", "_", "", " ", "", ".", "").Replace(norm)
	for _, group := range productAliasGroups {
		matched := false
		for _, member := range group {
			mCompact := strings.NewReplacer("-", "", "_", "", " ", "", ".", "").Replace(member)
			if member == norm || mCompact == compact {
				matched = true
				break
			}
		}
		if matched {
			for _, member := range group {
				add(member, len(member) <= 3)
			}
		}
	}
	return out
}

func productMatchesRecord(terms []productSearchTerm, product, vendor string) bool {
	if len(terms) == 0 {
		return true
	}
	lowProd := strings.ToLower(strings.TrimSpace(product))
	lowVend := strings.ToLower(strings.TrimSpace(vendor))
	combined := strings.TrimSpace(lowVend + " " + lowProd)
	for _, t := range terms {
		if t.exactOnly {
			if lowProd == t.term || lowVend == t.term {
				return true
			}
			continue
		}
		if strings.Contains(lowProd, t.term) || strings.Contains(lowVend, t.term) || strings.Contains(combined, t.term) {
			return true
		}
	}
	return false
}

type advisoryQueryParams struct {
	Product string
	Version string
	Keyword string
	CVEID   string
	KEVOnly bool
	Limit   int
}

func queryLocalAdvisories(ctx context.Context, workDir string, q advisoryQueryParams) ([]AdvisoryRecord, string, error) {
	if q.Limit <= 0 {
		q.Limit = cveLookupDefaultLimit
	}
	if q.Limit > cveLookupMaxLimit {
		q.Limit = cveLookupMaxLimit
	}
	if dbPath := resolveAdvisoryDBPath(workDir); dbPath != "" {
		recs, err := queryAdvisorySQLite(ctx, dbPath, q)
		if err == nil {
			return recs, "sqlite:" + filepath.Base(dbPath), nil
		}
		log.Printf("[cve_lookup] sqlite query failed (%s), falling back to jsonl: %v", dbPath, err)
	}
	files := resolveAdvisoryJSONLFiles(workDir)
	if len(files) == 0 {
		return nil, "none", nil
	}
	recs := queryAdvisoryJSONLFiles(files, q)
	return recs, fmt.Sprintf("jsonl(%d files)", len(files)), nil
}

func sqliteTableHasColumn(ctx context.Context, dbh *sql.DB, table, col string) bool {
	rows, err := dbh.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return false
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			log.Printf("[cve_lookup] close pragma rows: %v", closeErr)
		}
	}()
	for rows.Next() {
		var (
			cid     int
			name    string
			ctype   string
			notNull int
			dflt    sql.NullString
			pk      int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err == nil {
			if strings.EqualFold(name, col) {
				return true
			}
		}
	}
	return false
}

func queryAdvisorySQLite(ctx context.Context, dbPath string, q advisoryQueryParams) ([]AdvisoryRecord, error) {
	dbh, err := openSharedAdvisoryDB(dbPath)
	if err != nil {
		return nil, err
	}
	hasRefsCol := sqliteTableHasColumn(ctx, dbh, "advisories", "references_json")

	var (
		where []string
		args  []any
	)
	if id := strings.ToUpper(strings.TrimSpace(q.CVEID)); id != "" {
		where = append(where, "UPPER(a.cve_id) = ?")
		args = append(args, id)
	}
	if terms := expandProductAliases(q.Product); len(terms) > 0 {
		var orParts []string
		for _, t := range terms {
			if t.exactOnly {
				orParts = append(orParts, "(LOWER(a.product) = ? OR LOWER(a.vendor) = ?)")
				args = append(args, t.term, t.term)
			} else {
				orParts = append(orParts, "(LOWER(a.product) LIKE ? OR LOWER(a.vendor) LIKE ? OR LOWER(a.vendor || ' ' || a.product) LIKE ?)")
				like := "%" + t.term + "%"
				args = append(args, like, like, like)
			}
		}
		where = append(where, "("+strings.Join(orParts, " OR ")+")")
	}
	if q.KEVOnly {
		where = append(where, "a.kev = 1")
	}

	cols := "a.cve_id, a.product, a.vendor, a.affected_versions, a.severity, a.kev, a.summary, a.check_paths_json, a.match_hints_json, a.source"
	if hasRefsCol {
		cols = "a.cve_id, a.product, a.vendor, a.affected_versions, a.severity, a.kev, a.summary, a.check_paths_json, a.match_hints_json, a.references_json, a.source"
	}

	var query string
	if kw := sanitizeFTSQuery(q.Keyword); kw != "" {
		where = append(where, "advisories_fts MATCH ?")
		args = append(args, kw)
		query = "SELECT " + cols + `
			FROM advisories a
			JOIN advisories_fts ON advisories_fts.rowid = a.id`
	} else {
		query = "SELECT " + cols + `
			FROM advisories a`
	}
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	// Pull ample candidates when version filtering is requested so post-filtering
	// across large product histories still fills q.Limit accurately.
	fetchCap := q.Limit * 4
	if q.Version != "" && fetchCap < 250 {
		fetchCap = 250
	} else if fetchCap < 40 {
		fetchCap = 40
	}
	query += fmt.Sprintf(" ORDER BY a.kev DESC, CASE a.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, a.cve_id DESC LIMIT %d", fetchCap)

	rows, err := dbh.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			log.Printf("[cve_lookup] close rows: %v", closeErr)
		}
	}()

	var out []AdvisoryRecord
	for rows.Next() {
		var (
			r                           AdvisoryRecord
			kevInt                      int
			pathsRaw, hintsRaw, refsRaw string
		)
		if hasRefsCol {
			if err := rows.Scan(&r.ID, &r.Product, &r.Vendor, &r.AffectedVersions, &r.Severity, &kevInt, &r.Summary, &pathsRaw, &hintsRaw, &refsRaw, &r.Source); err != nil {
				return nil, err
			}
		} else {
			if err := rows.Scan(&r.ID, &r.Product, &r.Vendor, &r.AffectedVersions, &r.Severity, &kevInt, &r.Summary, &pathsRaw, &hintsRaw, &r.Source); err != nil {
				return nil, err
			}
		}
		r.KEV = kevInt != 0
		if err := json.Unmarshal([]byte(pathsRaw), &r.ReferencePaths); err != nil {
			r.ReferencePaths = nil
		}
		if err := json.Unmarshal([]byte(hintsRaw), &r.MatchHints); err != nil {
			r.MatchHints = nil
		}
		if refsRaw != "" {
			if err := json.Unmarshal([]byte(refsRaw), &r.References); err != nil {
				r.References = nil
			}
		}
		if q.Version != "" && r.AffectedVersions != "" && !VersionMatchesRange(q.Version, r.AffectedVersions) {
			continue
		}
		out = append(out, r)
		if len(out) >= q.Limit {
			break
		}
	}
	return out, rows.Err()
}

func sanitizeFTSQuery(raw string) string {
	tokens := strings.FieldsFunc(strings.TrimSpace(raw), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.')
	})
	if len(tokens) == 0 {
		return ""
	}
	quoted := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		quoted = append(quoted, `"`+tok+`"`)
	}
	return strings.Join(quoted, " ")
}

func queryAdvisoryJSONLFiles(files []string, q advisoryQueryParams) []AdvisoryRecord {
	wantID := strings.ToUpper(strings.TrimSpace(q.CVEID))
	prodTerms := expandProductAliases(q.Product)
	wantKW := strings.ToLower(strings.TrimSpace(q.Keyword))
	var out []AdvisoryRecord
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			var r AdvisoryRecord
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				continue
			}
			if wantID != "" && !strings.EqualFold(r.ID, wantID) {
				continue
			}
			if !productMatchesRecord(prodTerms, r.Product, r.Vendor) {
				continue
			}
			if q.KEVOnly && !r.KEV {
				continue
			}
			if wantKW != "" {
				hay := strings.ToLower(r.ID + " " + r.Product + " " + r.Vendor + " " + r.Summary)
				if !strings.Contains(hay, wantKW) {
					continue
				}
			}
			if q.Version != "" && r.AffectedVersions != "" && !VersionMatchesRange(q.Version, r.AffectedVersions) {
				continue
			}
			out = append(out, r)
			if len(out) >= q.Limit {
				break
			}
		}
		if closeErr := f.Close(); closeErr != nil {
			log.Printf("[cve_lookup] close jsonl %s: %v", path, closeErr)
		}
		if len(out) >= q.Limit {
			break
		}
	}
	return out
}

// VersionMatchesRange evaluates whether version satisfies an advisory range
// expression such as ">=10.0.0, <10.4.1" or "<=2.4.58 || >=3.0.0, <3.0.4".
// Supports SemVer 2.0 prerelease ordering (e.g. 10.4.1-rc1 < 10.4.1).
// Unparseable expressions return true (fail-open to advisory hint) so valid
// advisories with vendor-specific version strings are not silently dropped.
func VersionMatchesRange(version, expr string) bool {
	ver, ok := parseComparableVersion(version)
	if !ok {
		return true
	}
	expr = strings.TrimSpace(expr)
	if expr == "" || expr == "*" {
		return true
	}
	// Support OR-separated clauses ("||" or ";").
	orClauses := strings.FieldsFunc(expr, func(r rune) bool { return r == ';' })
	var expanded []string
	for _, c := range orClauses {
		expanded = append(expanded, strings.Split(c, "||")...)
	}
	for _, clause := range expanded {
		clause = strings.TrimSpace(clause)
		if clause == "" {
			continue
		}
		if matchAndClause(ver, clause) {
			return true
		}
	}
	return false
}

type comparableVersion struct {
	core       []int
	prerelease string
}

func matchAndClause(ver comparableVersion, clause string) bool {
	parts := strings.Split(clause, ",")
	for _, part := range parts {
		cond := strings.TrimSpace(part)
		if cond == "" {
			continue
		}
		op := "="
		rhs := cond
		for _, candidate := range []string{">=", "<=", "!=", ">", "<", "=="} {
			if strings.HasPrefix(cond, candidate) {
				op = candidate
				rhs = strings.TrimSpace(strings.TrimPrefix(cond, candidate))
				break
			}
		}
		if strings.HasPrefix(rhs, "=") {
			rhs = strings.TrimSpace(strings.TrimPrefix(rhs, "="))
		}
		bound, ok := parseComparableVersion(rhs)
		if !ok {
			return true
		}
		cmp := compareVersions(ver, bound)
		switch op {
		case ">=":
			if cmp < 0 {
				return false
			}
		case ">":
			if cmp <= 0 {
				return false
			}
		case "<=":
			if cmp > 0 {
				return false
			}
		case "<":
			if cmp >= 0 {
				return false
			}
		case "!=":
			if cmp == 0 {
				return false
			}
		default:
			if cmp != 0 {
				return false
			}
		}
	}
	return true
}

func parseComparableVersion(raw string) (comparableVersion, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if s == "" {
		return comparableVersion{}, false
	}
	// Strip build metadata (+...) and trailing whitespace annotations.
	if idx := strings.IndexAny(s, "+ "); idx > 0 {
		s = s[:idx]
	}
	prerelease := ""
	if idx := strings.IndexByte(s, '-'); idx > 0 {
		prerelease = strings.ToLower(strings.TrimSpace(s[idx+1:]))
		s = s[:idx]
	}
	// Normalize Maven/Spring/Jakarta dot-separated release/prerelease suffixes
	// (e.g. "5.2.20.RELEASE", "2.1.0.Final", "3.0.0.RC1").
	segs := strings.Split(s, ".")
	core := make([]int, 0, len(segs))
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		if n, err := strconv.Atoi(seg); err == nil && n >= 0 {
			core = append(core, n)
			continue
		}
		lowSeg := strings.ToLower(seg)
		// Known final/GA qualifiers carry no prerelease penalty.
		if lowSeg == "release" || lowSeg == "final" || lowSeg == "ga" {
			break
		}
		// Handle PEP 440 / shorthand prerelease attached to last numeric segment (e.g. "0a1", "1b2", "2rc1").
		numEnd := 0
		for numEnd < len(lowSeg) && lowSeg[numEnd] >= '0' && lowSeg[numEnd] <= '9' {
			numEnd++
		}
		if numEnd > 0 {
			if n, err := strconv.Atoi(lowSeg[:numEnd]); err == nil && n >= 0 {
				core = append(core, n)
				rem := lowSeg[numEnd:]
				if prerelease == "" {
					prerelease = rem
				}
				break
			}
		}
		// Dot-separated prerelease qualifier after at least one numeric core segment (e.g. "3.0.0.RC1", "6.0.dev1").
		if len(core) > 0 && i == len(segs)-1 {
			if prerelease == "" {
				prerelease = lowSeg
			}
			break
		}
		return comparableVersion{}, false
	}
	if len(core) == 0 {
		return comparableVersion{}, false
	}
	return comparableVersion{core: core, prerelease: prerelease}, true
}

func compareVersions(a, b comparableVersion) int {
	n := len(a.core)
	if len(b.core) > n {
		n = len(b.core)
	}
	for i := 0; i < n; i++ {
		var av, bv int
		if i < len(a.core) {
			av = a.core[i]
		}
		if i < len(b.core) {
			bv = b.core[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	// Per SemVer 2.0.0: a normal release has higher precedence than a prerelease.
	if a.prerelease == b.prerelease {
		return 0
	}
	if a.prerelease == "" {
		return 1
	}
	if b.prerelease == "" {
		return -1
	}
	aParts := strings.Split(a.prerelease, ".")
	bParts := strings.Split(b.prerelease, ".")
	m := len(aParts)
	if len(bParts) < m {
		m = len(bParts)
	}
	for i := 0; i < m; i++ {
		if aParts[i] == bParts[i] {
			continue
		}
		ai, aErr := strconv.Atoi(aParts[i])
		bi, bErr := strconv.Atoi(bParts[i])
		if aErr == nil && bErr == nil {
			if ai < bi {
				return -1
			}
			return 1
		}
		if aParts[i] < bParts[i] {
			return -1
		}
		return 1
	}
	if len(aParts) < len(bParts) {
		return -1
	}
	if len(aParts) > len(bParts) {
		return 1
	}
	return 0
}

// NewCVELookupTool builds the host-shared offline component advisory lookup tool.
// Results are strictly framed as verification hints (INV-008): Workers must
// verify against the live target and never report findings solely by version match.
func NewCVELookupTool(workDir string) actool.CoreTool {
	return readTool(CVELookupToolName,
		"离线组件漏洞与版本区间检索工具（宿主共享只读 SQLite FTS5 / JSONL 索引，零容器内存开销）：输入组件名（支持常见别名如 nextjs/springboot/httpd/shiro/nacos）、精确版本号、关键字或 CVE 编号，自动按 SemVer 2.0 版本区间过滤已修复版本，返回精简公告摘要、参考链接与排查线索。结果仅作验证参考，必须对目标实测复现，严禁仅凭版本号直接报洞。",
		obj(map[string]any{
			"product":  str("组件/产品名称（如 grafana、nextjs、spring-boot、nginx、gitlab、shiro、nacos）"),
			"version":  str("可选：观测到的精确版本号（如 10.4.1），自动做 SemVer 版本区间过滤排除已修复条目"),
			"keyword":  str("可选：全文检索关键字"),
			"cve_id":   str("可选：精确 CVE 编号（如 CVE-2024-12345）"),
			"kev_only": map[string]any{"type": "boolean", "description": "可选：仅返回 CISA KEV 高置信条目"},
			"limit":    intp("可选：最多返回条数（默认 8，上限 20）"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Product string `json:"product"`
				Version string `json:"version"`
				Keyword string `json:"keyword"`
				CVEID   string `json:"cve_id"`
				KEVOnly bool   `json:"kev_only"`
				Limit   int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid cve_lookup input: %v", err)), nil
			}
			if strings.TrimSpace(a.Product) == "" && strings.TrimSpace(a.Keyword) == "" && strings.TrimSpace(a.CVEID) == "" {
				return actool.Errorf("product、keyword、cve_id 至少填写一项"), nil
			}
			recs, source, err := queryLocalAdvisories(ctx, workDir, advisoryQueryParams{
				Product: a.Product,
				Version: a.Version,
				Keyword: a.Keyword,
				CVEID:   a.CVEID,
				KEVOnly: a.KEVOnly,
				Limit:   a.Limit,
			})
			if err != nil {
				return actool.Errorf(fmt.Sprintf("cve_lookup query failed: %v", err)), nil
			}
			resp := map[string]any{
				"source":  source,
				"count":   len(recs),
				"results": recs,
				"notice":  "仅作验证线索（INV-008），必须针对目标实测确认，严禁仅凭版本号或条目匹配直接调用 report_finding。",
			}
			if source == "none" {
				resp["hint"] = "本地尚未配置离线 CVE 索引（可运行 cmd/cve-sync 生成 knowledge/cve-index.db 或设置 ARTEX_CVE_DB）。"
			}
			return jsonResult(resp)
		})
}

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
	CVELookupToolName      = "cve_lookup"
	cveLookupDefaultLimit  = 8
	cveLookupMaxLimit      = 20
	cveLookupMaxOutputSize = 4096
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
// index from offline NVD/OSV/CISA KEV/template metadata without restarting workers.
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
	defer func() {
		if err := dbh.Close(); err != nil {
			log.Printf("[cve_lookup] close builder sqlite: %v", err)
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
	source TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_advisories_product ON advisories(LOWER(product));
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
		cve_id, product, vendor, affected_versions, severity, kev, summary, check_paths_json, match_hints_json, source
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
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

func resolveAdvisoryDBPath(workDir string) string {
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
	Ready      bool   `json:"ready"`
	Mode       string `json:"mode"` // "sqlite" | "jsonl" | "none"
	DBPath     string `json:"db_path,omitempty"`
	JSONLCount int    `json:"jsonl_count,omitempty"`
}

// ResolveAdvisoryIndexInfo inspects whether a host-shared SQLite FTS5 or JSONL
// offline advisory catalog is currently available for cve_lookup.
func ResolveAdvisoryIndexInfo(workDir string) AdvisoryIndexInfo {
	if dbPath := resolveAdvisoryDBPath(workDir); dbPath != "" {
		return AdvisoryIndexInfo{
			Ready:  true,
			Mode:   "sqlite",
			DBPath: dbPath,
		}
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

func queryAdvisorySQLite(ctx context.Context, dbPath string, q advisoryQueryParams) ([]AdvisoryRecord, error) {
	dbh, err := openSharedAdvisoryDB(dbPath)
	if err != nil {
		return nil, err
	}
	var (
		where []string
		args  []any
	)
	if id := strings.ToUpper(strings.TrimSpace(q.CVEID)); id != "" {
		where = append(where, "UPPER(a.cve_id) = ?")
		args = append(args, id)
	}
	if prod := strings.ToLower(strings.TrimSpace(q.Product)); prod != "" {
		where = append(where, "(LOWER(a.product) LIKE ? OR LOWER(a.vendor) LIKE ?)")
		args = append(args, "%"+prod+"%", "%"+prod+"%")
	}
	if q.KEVOnly {
		where = append(where, "a.kev = 1")
	}

	var query string
	if kw := sanitizeFTSQuery(q.Keyword); kw != "" {
		where = append(where, "advisories_fts MATCH ?")
		args = append(args, kw)
		query = `SELECT a.cve_id, a.product, a.vendor, a.affected_versions, a.severity, a.kev, a.summary, a.check_paths_json, a.match_hints_json, a.source
			FROM advisories a
			JOIN advisories_fts ON advisories_fts.rowid = a.id`
	} else {
		query = `SELECT a.cve_id, a.product, a.vendor, a.affected_versions, a.severity, a.kev, a.summary, a.check_paths_json, a.match_hints_json, a.source
			FROM advisories a`
	}
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	// Pull extra candidates when version filtering is requested so post-filtering can still fill q.Limit.
	fetchCap := q.Limit * 4
	if fetchCap < 40 {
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
			r                   AdvisoryRecord
			kevInt              int
			pathsRaw, hintsRaw  string
		)
		if err := rows.Scan(&r.ID, &r.Product, &r.Vendor, &r.AffectedVersions, &r.Severity, &kevInt, &r.Summary, &pathsRaw, &hintsRaw, &r.Source); err != nil {
			return nil, err
		}
		r.KEV = kevInt != 0
		if err := json.Unmarshal([]byte(pathsRaw), &r.ReferencePaths); err != nil {
			r.ReferencePaths = nil
		}
		if err := json.Unmarshal([]byte(hintsRaw), &r.MatchHints); err != nil {
			r.MatchHints = nil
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
	wantProd := strings.ToLower(strings.TrimSpace(q.Product))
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
			if wantProd != "" && !strings.Contains(strings.ToLower(r.Product), wantProd) && !strings.Contains(strings.ToLower(r.Vendor), wantProd) {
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
// Unparseable expressions return true (fail-open to advisory hint) so valid
// advisories with vendor-specific version strings are not silently dropped.
func VersionMatchesRange(version, expr string) bool {
	ver, ok := parseNumericVersion(version)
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

func matchAndClause(ver []int, clause string) bool {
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
		bound, ok := parseNumericVersion(rhs)
		if !ok {
			return true
		}
		cmp := compareNumericVersions(ver, bound)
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

func parseNumericVersion(raw string) ([]int, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if s == "" {
		return nil, false
	}
	// Strip build metadata / prerelease suffix for numeric core comparison.
	if idx := strings.IndexAny(s, "-+ "); idx > 0 {
		s = s[:idx]
	}
	segs := strings.Split(s, ".")
	out := make([]int, 0, len(segs))
	for _, seg := range segs {
		if seg == "" {
			continue
		}
		n, err := strconv.Atoi(seg)
		if err != nil || n < 0 {
			return nil, false
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

func compareNumericVersions(a, b []int) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		var av, bv int
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

// NewCVELookupTool builds the host-shared offline component advisory lookup tool.
// Results are strictly framed as verification hints (INV-008): Workers must
// verify against the live target and never report findings solely by version match.
func NewCVELookupTool(workDir string) actool.CoreTool {
	return readTool(CVELookupToolName,
		"离线组件漏洞与版本区间检索工具（宿主共享只读 SQLite FTS5 / JSONL 索引，零容器内存开销）：输入组件名、精确版本号、关键字或 CVE 编号，自动按 SemVer 版本区间过滤已修复版本，返回精简参考路径与特征线索。结果仅作验证参考，必须对目标实测复现，严禁仅凭版本号直接报洞。",
		obj(map[string]any{
			"product":  str("组件/产品名称（如 grafana、nextjs、spring、nginx、gitlab）"),
			"version":  str("可选：观测到的精确版本号（如 10.4.1），自动做版本区间过滤排除已修复条目"),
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
				resp["hint"] = "本地尚未配置离线 CVE 索引（可设置 ARTEX_CVE_DB 指向 SQLite FTS5 索引或在 knowledge/cves/ 放置 JSONL 文件）。"
			}
			return jsonResult(resp)
		})
}

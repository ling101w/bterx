package report

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	HandoffSchemaVersion     = "bterx.src.handoff.v1"
	handoffMaxDecompressed   = 64 * 1024 * 1024 // 64 MiB bomb limit
	handoffMaxEntries        = 2048
)

// HandoffManifest is stored at handoff/manifest.json inside the .tar.zst archive.
type HandoffManifest struct {
	Schema          string         `json:"schema"`
	CreatedAt       time.Time      `json:"created_at"`
	TaskID          int64          `json:"task_id"`
	SecretsStripped bool           `json:"secrets_stripped"`
	RecordOrder     []string       `json:"record_order"`
	RecordCounts    map[string]int `json:"record_counts"`
}

// HandoffBundle is the in-memory representation exported to / imported from .tar.zst.
type HandoffBundle struct {
	Manifest HandoffManifest          `json:"manifest"`
	TaskMeta map[string]any           `json:"task"`
	Records  map[string][]any         `json:"records"` // kind -> slice of records
	SHA256   string                   `json:"sha256,omitempty"`
}

// Canonical topological import order (parents before children).
var handoffTopoOrder = []string{
	"assets", "project_memories", "coverage_items", "target_blockers",
	"findings", "finding_report_versions", "finding_submissions", "finding_platform_feedback",
	"object_experiments", "workbench_suggestions", "workbench_todos",
}

// ExportHandoffArchive creates a zstd-compressed, secret-stripped, topologically
// ordered .tar.zst team handoff archive and hashes the raw archive bytes directly
// with SHA-256 (avoiding Muteki's JSON-integer-array byte-hashing bloat).
func ExportHandoffArchive(taskID int64, taskMeta map[string]any, records map[string][]any) (archiveBytes []byte, archiveSHA256 string, err error) {
	strippedMeta := stripSecretsRecursive(taskMeta).(map[string]any)
	counts := make(map[string]int)
	var order []string

	var tarBuf bytes.Buffer
	zw, err := zstd.NewWriter(&tarBuf, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, "", err
	}
	tw := tar.NewWriter(zw)

	writeEntry := func(name string, data []byte) error {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(data)),
			Typeflag: tar.TypeReg,
			ModTime:  time.Now().UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	// Write records in deterministic topological order.
	seenKind := map[string]bool{}
	emitKind := func(kind string) error {
		items := records[kind]
		if len(items) == 0 {
			return nil
		}
		seenKind[kind] = true
		order = append(order, kind)
		counts[kind] = len(items)
		var jsonl bytes.Buffer
		for _, it := range items {
			clean := stripSecretsRecursive(it)
			line, merr := json.Marshal(clean)
			if merr != nil {
				return merr
			}
			jsonl.Write(line)
			jsonl.WriteByte('\n')
		}
		return writeEntry("handoff/records/"+kind+".jsonl", jsonl.Bytes())
	}

	for _, k := range handoffTopoOrder {
		if err := emitKind(k); err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return nil, "", err
		}
	}
	for k := range records {
		if !seenKind[k] {
			if err := emitKind(k); err != nil {
				_ = tw.Close()
				_ = zw.Close()
				return nil, "", err
			}
		}
	}

	taskJSON, err := json.MarshalIndent(strippedMeta, "", "  ")
	if err != nil {
		_ = tw.Close()
		_ = zw.Close()
		return nil, "", err
	}
	if err := writeEntry("handoff/task.json", taskJSON); err != nil {
		_ = tw.Close()
		_ = zw.Close()
		return nil, "", err
	}

	manifest := HandoffManifest{
		Schema:          HandoffSchemaVersion,
		CreatedAt:       time.Now().UTC(),
		TaskID:          taskID,
		SecretsStripped: true,
		RecordOrder:     order,
		RecordCounts:    counts,
	}
	manJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		_ = tw.Close()
		_ = zw.Close()
		return nil, "", err
	}
	if err := writeEntry("handoff/manifest.json", manJSON); err != nil {
		_ = tw.Close()
		_ = zw.Close()
		return nil, "", err
	}

	if err := tw.Close(); err != nil {
		_ = zw.Close()
		return nil, "", err
	}
	if err := zw.Close(); err != nil {
		return nil, "", err
	}
	raw := tarBuf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

// ImportHandoffArchive validates and unpacks a .tar.zst team handoff archive
// with bomb guards (64 MiB decompressed cap, 2048 entry cap), non-regular /
// symlink rejection, path-traversal rejection, manifest/count verification,
// and defensive re-stripping of secrets on import.
func ImportHandoffArchive(archiveBytes []byte) (*HandoffBundle, error) {
	if len(archiveBytes) < 4 || archiveBytes[0] != 0x28 || archiveBytes[1] != 0xB5 || archiveBytes[2] != 0x2F || archiveBytes[3] != 0xFD {
		return nil, errors.New("invalid zstd magic header on handoff archive")
	}
	sum := sha256.Sum256(archiveBytes)

	zr, err := zstd.NewReader(bytes.NewReader(archiveBytes))
	if err != nil {
		return nil, fmt.Errorf("open zstd archive: %w", err)
	}
	defer zr.Close()

	limited := io.LimitReader(zr, handoffMaxDecompressed+1)
	tr := tar.NewReader(limited)

	entries := make(map[string][]byte)
	var totalBytes int64
	entryCount := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar header: %w", err)
		}
		entryCount++
		if entryCount > handoffMaxEntries {
			return nil, errors.New("archive_too_many_entries: exceeds 2048 entries")
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("archive_forbidden_entry_type: non-regular tar entry %q (type=%c)", hdr.Name, hdr.Typeflag)
		}
		if strings.HasPrefix(hdr.Name, "/") || strings.Contains(hdr.Name, "..") || strings.Contains(hdr.Name, `\`) {
			return nil, fmt.Errorf("archive_path_traversal: unsafe path %q", hdr.Name)
		}
		if _, dup := entries[hdr.Name]; dup {
			return nil, fmt.Errorf("archive_duplicate_entry: %q", hdr.Name)
		}
		data, rerr := io.ReadAll(tr)
		if rerr != nil {
			return nil, rerr
		}
		totalBytes += int64(len(data))
		if totalBytes > handoffMaxDecompressed {
			return nil, errors.New("archive_size_exceeded: decompressed size exceeds 64 MiB")
		}
		entries[hdr.Name] = data
	}

	manRaw, ok := entries["handoff/manifest.json"]
	if !ok {
		return nil, errors.New("missing handoff/manifest.json")
	}
	var man HandoffManifest
	if err := json.Unmarshal(manRaw, &man); err != nil {
		return nil, fmt.Errorf("decode manifest: %w", err)
	}
	if man.Schema != HandoffSchemaVersion {
		return nil, fmt.Errorf("unsupported handoff schema %q", man.Schema)
	}
	if !man.SecretsStripped {
		return nil, errors.New("handoff manifest does not certify secrets_stripped=true")
	}

	var taskMeta map[string]any
	if raw, ok := entries["handoff/task.json"]; ok {
		if err := json.Unmarshal(raw, &taskMeta); err != nil {
			return nil, fmt.Errorf("decode task.json: %w", err)
		}
		taskMeta, _ = stripSecretsRecursive(taskMeta).(map[string]any)
	}

	records := make(map[string][]any, len(man.RecordOrder))
	for _, kind := range man.RecordOrder {
		raw, ok := entries["handoff/records/"+kind+".jsonl"]
		if !ok {
			return nil, fmt.Errorf("missing expected record file handoff/records/%s.jsonl", kind)
		}
		var list []any
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var obj any
			if err := json.Unmarshal([]byte(line), &obj); err != nil {
				return nil, fmt.Errorf("decode %s jsonl: %w", kind, err)
			}
			list = append(list, stripSecretsRecursive(obj))
		}
		if want := man.RecordCounts[kind]; len(list) != want {
			return nil, fmt.Errorf("record count mismatch for %s: got %d, manifest=%d", kind, len(list), want)
		}
		records[kind] = list
	}

	return &HandoffBundle{
		Manifest: man,
		TaskMeta: taskMeta,
		Records:  records,
		SHA256:   hex.EncodeToString(sum[:]),
	}, nil
}

func stripSecretsRecursive(v any) any {
	switch node := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(node))
		for k, val := range node {
			if isSecretHandoffKey(k) {
				out[k] = "[stripped_on_handoff]"
			} else {
				out[k] = stripSecretsRecursive(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(node))
		for i, val := range node {
			out[i] = stripSecretsRecursive(val)
		}
		return out
	default:
		return v
	}
}

func isSecretHandoffKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "password", "secret",
		"totp_seed", "totp_secret", "proxy_password", "api_key", "sealed_jar", "sealed_secrets",
		"x-api-key", "x-auth-token", "satoken":
		return true
	default:
		return false
	}
}

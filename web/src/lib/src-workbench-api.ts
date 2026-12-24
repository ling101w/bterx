import { downloadFilename, http } from "@/lib/api";

function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("artex_token");
}

async function downloadBinary(path: string, init: RequestInit | undefined, fallbackName: string): Promise<{ filename: string; sha256?: string }> {
  const token = getToken();
  const r = await fetch(`/api${path}`, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (!r.ok) {
    const txt = await r.text().catch(() => "");
    let msg = txt || `HTTP ${r.status}`;
    try {
      const parsed = JSON.parse(txt) as { error?: string };
      if (parsed.error) msg = parsed.error;
    } catch {
      // keep raw text
    }
    throw new Error(msg);
  }
  const blob = await r.blob();
  const disp = r.headers.get("Content-Disposition") ?? "";
  const filename = downloadFilename(disp, fallbackName);
  const sha256 = r.headers.get("X-Bterx-Archive-SHA256") ?? undefined;
  const objUrl = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = objUrl;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(objUrl), 2000);
  return { filename, sha256 };
}

export interface TaskIdentityRow {
  id: number;
  task_id: number;
  context_id: string;
  role: string;
  tenant: string;
  account_label: string;
  header_domain: string;
  cookie_count: number;
  expired_cookie_count: number;
  totp_configured: boolean;
  probe_status: string;
  updated_at: string;
}

export interface TaskMutatorRow {
  id: number;
  task_id: number;
  mutator_id: string;
  name: string;
  mode: string;
  config: Record<string, unknown>;
  updated_at: string;
}

export interface ActiveIdentityDiffReport {
  method: string;
  url: string;
  baseline_context: string;
  note: string;
  results: Array<{
    identity_id: string;
    status_code: number;
    body_length: number;
    body_sha256: string;
    looks_like_shell: boolean;
    status_changed?: boolean;
    body_changed?: boolean;
    body_length_delta?: number;
    error?: string;
    structural_json_diff?: {
      identical: boolean;
      added_paths?: string[];
      removed_paths?: string[];
      changed_paths?: string[];
      ignored_noise_paths?: string[];
    };
  }>;
}

export interface OASTAllocation {
  allocation_id: string;
  token: string;
  hmac_sig: string;
  http_url: string;
  dns_host: string;
  expires_at: string;
}

export interface OASTEvent {
  seq: number;
  token: string;
  protocol: string;
  remote_addr: string;
  summary: string;
  raw_preview: string;
  received_at: string;
  late_callback?: boolean;
}

export interface RaceProbeResult {
  sync_mode: string;
  concurrency: number;
  elapsed_ms: number;
  status_counts: Record<string, number>;
  unique_body_hashes: number;
  clusters: Array<{
    body_sha256: string;
    count: number;
    status_codes: number[];
    sample_preview: string;
  }>;
  slots: Array<{
    slot: number;
    status_code: number;
    body_bytes: number;
    body_sha256?: string;
    elapsed_ms: number;
    error?: string;
  }>;
}

export interface HTTPSendResult {
  final_url: string;
  status_code: number;
  redirects?: string[];
  headers: Record<string, string[]>;
  body_bytes: number;
  body_sha256: string;
  body_text?: string;
  body_preview_omitted?: boolean;
  identity_applied?: string;
  mutator_applied?: string;
}

export interface StreamProbeResult {
  protocol: string;
  url: string;
  connected: boolean;
  status_code?: number;
  last_event_id?: string;
  replay_detected?: boolean;
  gap_detected?: boolean;
  frames: Array<{
    seq: number;
    direction: string;
    event_type?: string;
    event_id?: string;
    payload: string;
  }>;
  error?: string;
}

export interface CoverageItem {
  id: number;
  task_id: number;
  item_key: string;
  method: string;
  route_template: string;
  priority: string;
  state: string;
  source_kind: string;
  evidence_refs?: string[];
  notes: string;
  updated_at: string;
}

export interface TargetBlocker {
  id: number;
  task_id: number;
  blocker_key: string;
  category: string;
  summary: string;
  affected_surface: string;
  state: string;
  updated_at: string;
}

export interface CoverageAuditReport {
  task_id: number;
  status: string;
  total: number;
  applicable: number;
  verified: number;
  claimed: number;
  pending: number;
  blocked: number;
  failed: number;
  not_applicable: number;
  verified_coverage_ratio: number;
  low_denominator_warning: boolean;
  verified_means: string;
  open_blockers?: TargetBlocker[];
  critical_unresolved_items?: CoverageItem[];
}

export interface ObjectExperiment {
  id: number;
  task_id: number;
  object_type: string;
  object_id: string;
  owner_worker: string;
  fencing_token: number;
  lease_expires_at?: string;
  restoration_status: string;
  restoration_note: string;
  waiver_reason: string;
  updated_at: string;
}

export interface ProjectMemory {
  id: number;
  scope_key: string;
  preferences: string;
  notes: string;
  revision: number;
  updated_by: string;
  updated_at: string;
  reference_only: boolean;
}

export interface WorkbenchSuggestion {
  id: number;
  task_id: number;
  kind: string;
  title: string;
  rationale?: string;
  state: string;
  applied_ref: string;
  revision: number;
  updated_at: string;
}

export interface WorkbenchTodo {
  id: number;
  task_id: number;
  title: string;
  status: string;
  priority: string;
  owner: string;
  updated_at: string;
}

export interface ConnectorManifest {
  id: string;
  name: string;
  kind: string;
  category: string;
  supports_online: boolean;
  supports_import: boolean;
  description: string;
}

export interface AssetMonitorRow {
  id: number;
  name: string;
  connector_id: string;
  definition_version: number;
  interval_minutes: number;
  state: string;
  last_run_at?: string;
  next_run_at?: string;
}

export interface ReportTemplateMeta {
  id: string;
  name: string;
  locale: string;
  description: string;
}

export interface LintResult {
  passed: boolean;
  blocking_count: number;
  warning_count: number;
  violations: Array<{
    code: string;
    severity: string;
    message: string;
  }>;
}

export interface FindingReportVersion {
  id: number;
  finding_id: number;
  version_no: number;
  template_id: string;
  state: string;
  content_md: string;
  evidence_version: number;
  cvss_vector: string;
  cvss_score: number;
  created_at: string;
}

export interface FindingFeedbackRow {
  id: number;
  finding_id: number;
  platform: string;
  category: string;
  summary: string;
  action_taken: string;
  created_at: string;
}

export interface CanonicalFindingDocPayload {
  finding_id: number;
  title: string;
  vulnclass: string;
  severity: string;
  status: string;
  target_url: string;
  asset_label?: string;
  summary: string;
  impact?: string;
  remediation?: string;
  reproduction_steps?: string[];
  cvss_vector?: string;
  cvss_score?: number;
  cwe_id?: string;
  evidence_version?: number;
  identities_tested?: string[];
  has_runtime_dom_proof?: boolean;
  uncleaned_object_count?: number;
  unreviewed_image_count?: number;
  exchanges?: Array<{
    role?: string;
    method: string;
    url: string;
    status_code?: number;
    request_raw: string;
    response_raw: string;
  }>;
}

export const srcWorkbenchApi = {
  // Identities & Mutators
  listIdentities: (taskId: string) => http<{ identities: TaskIdentityRow[] }>(`/tasks/${taskId}/identities`),
  saveIdentity: (taskId: string, body: Record<string, unknown>) =>
    http<{ identity: Record<string, unknown> }>(`/tasks/${taskId}/identities`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  activeIdentityDiff: (taskId: string, body: Record<string, unknown>) =>
    http<ActiveIdentityDiffReport>(`/tasks/${taskId}/identities/diff`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  replayLoginRecipe: (taskId: string, contextId: string) =>
    http<Record<string, unknown>>(`/tasks/${taskId}/identities/${encodeURIComponent(contextId)}/reauth`, {
      method: "POST",
      body: JSON.stringify({}),
    }),
  listMutators: (taskId: string) => http<{ mutators: TaskMutatorRow[] }>(`/tasks/${taskId}/mutators`),
  saveMutator: (taskId: string, body: Record<string, unknown>) =>
    http<{ mutator: TaskMutatorRow }>(`/tasks/${taskId}/mutators`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  testMutator: (taskId: string, mutatorId: string, body: Record<string, unknown>) =>
    http<Record<string, unknown>>(`/tasks/${taskId}/mutators/${encodeURIComponent(mutatorId)}/test`, {
      method: "POST",
      body: JSON.stringify(body),
    }),

  // OAST, Race Probe, Managed HTTP Send & WS/SSE
  allocateOAST: (taskId: string, body?: Record<string, unknown>) =>
    http<OASTAllocation>(`/tasks/${taskId}/oast/allocate`, {
      method: "POST",
      body: JSON.stringify(body ?? {}),
    }),
  pollOAST: (taskId: string, token: string, waitSeconds = 2) =>
    http<{ token: string; events: OASTEvent[] }>(
      `/tasks/${taskId}/oast/events/${encodeURIComponent(token)}?wait_seconds=${waitSeconds}`,
    ),
  runRaceProbe: (taskId: string, body: Record<string, unknown>) =>
    http<RaceProbeResult>(`/tasks/${taskId}/race-probe`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  httpSend: (taskId: string, body: Record<string, unknown>) =>
    http<HTTPSendResult>(`/tasks/${taskId}/http-send`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  streamProbe: (taskId: string, body: Record<string, unknown>) =>
    http<StreamProbeResult>(`/tasks/${taskId}/stream/probe`, {
      method: "POST",
      body: JSON.stringify(body),
    }),

  // OpenAPI, GraphQL/gRPC & Connectors
  ingestOpenAPI: (taskId: string, body: Record<string, unknown>) =>
    http<Record<string, unknown>>(`/tasks/${taskId}/ingest/openapi`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  ingestGraphQLGRPC: (taskId: string, body: Record<string, unknown>) =>
    http<Record<string, unknown>>(`/tasks/${taskId}/ingest/graphql-grpc`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  connectorManifests: () => http<{ manifests: ConnectorManifest[] }>(`/connectors/manifests`),
  connectorImport: (taskId: string, body: Record<string, unknown>) =>
    http<Record<string, unknown>>(`/tasks/${taskId}/connectors/import`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  connectorVerify: (taskId: string, body: Record<string, unknown>) =>
    http<Record<string, unknown>>(`/tasks/${taskId}/connectors/verify`, {
      method: "POST",
      body: JSON.stringify(body),
    }),

  // Coverage, Objects, Memory, Suggestions, Todos, Monitors
  coverageAudit: (taskId: string) => http<CoverageAuditReport>(`/tasks/${taskId}/coverage/audit`),
  saveCoverageItem: (taskId: string, body: Record<string, unknown>) =>
    http<CoverageItem>(`/tasks/${taskId}/coverage/items`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  saveTargetBlocker: (taskId: string, body: Record<string, unknown>) =>
    http<TargetBlocker>(`/tasks/${taskId}/coverage/blockers`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listObjectExperiments: (taskId: string) =>
    http<{ uncleaned: ObjectExperiment[]; uncleaned_count: number }>(`/tasks/${taskId}/object-experiments`),
  acquireObjectLease: (taskId: string, body: Record<string, unknown>) =>
    http<ObjectExperiment>(`/tasks/${taskId}/object-experiments/acquire`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  restoreObjectExperiment: (taskId: string, body: Record<string, unknown>) =>
    http<{ ok: boolean }>(`/tasks/${taskId}/object-experiments/restore`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  getProjectMemory: (scopeKey: string) =>
    http<{ memory: ProjectMemory | null; reference_only: boolean }>(
      `/project-memory?scope_key=${encodeURIComponent(scopeKey)}`,
    ),
  saveProjectMemory: (body: Record<string, unknown>) =>
    http<ProjectMemory>(`/project-memory`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listSuggestions: (taskId: string) => http<{ suggestions: WorkbenchSuggestion[] }>(`/tasks/${taskId}/suggestions`),
  createSuggestion: (taskId: string, body: Record<string, unknown>) =>
    http<WorkbenchSuggestion>(`/tasks/${taskId}/suggestions`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  resolveSuggestion: (taskId: string, sid: number, body: Record<string, unknown>) =>
    http<WorkbenchSuggestion>(`/tasks/${taskId}/suggestions/${sid}/resolve`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listTodos: (taskId: string) => http<{ todos: WorkbenchTodo[] }>(`/tasks/${taskId}/todos`),
  saveTodo: (taskId: string, body: Record<string, unknown>) =>
    http<WorkbenchTodo>(`/tasks/${taskId}/todos`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listMonitors: (taskId: string) => http<{ monitors: AssetMonitorRow[] }>(`/tasks/${taskId}/monitors`),
  createMonitor: (taskId: string, body: Record<string, unknown>) =>
    http<{ id: number; definition_sig: string }>(`/tasks/${taskId}/monitors`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  runMonitor: (taskId: string, mid: number, body?: Record<string, unknown>) =>
    http<Record<string, unknown>>(`/tasks/${taskId}/monitors/${mid}/run`, {
      method: "POST",
      body: JSON.stringify(body ?? {}),
    }),
  syncWorkbenchFocus: (taskId: string, focus: { tab: string; ref_kind?: string; ref_id?: string; maximize?: boolean }) =>
    http<{ ok: boolean }>(`/tasks/${taskId}/workbench/focus`, {
      method: "POST",
      body: JSON.stringify(focus),
    }),
  downloadDebugLogs: (taskId: string) =>
    downloadBinary(`/tasks/${taskId}/debug-logs`, { method: "GET" }, `bterx-task-${taskId}-debug.tar.gz`),
  downloadHandoffArchive: (taskId: string) =>
    downloadBinary(`/tasks/${taskId}/handoff-archive`, { method: "GET" }, `task-${taskId}-handoff.tar.zst`),

  // Finding SRC Reporting & CVSS
  listReportTemplates: () => http<{ templates: ReportTemplateMeta[] }>(`/report/templates`),
  evaluateFindingCVSS: (findingId: string, body: Record<string, unknown>) =>
    http<{
      cvss: {
        vector: string;
        base_score: number;
        base_severity: string;
        temporal_score: number;
        environmental_score: number;
        metric_reasons?: Record<string, string>;
      };
      effective_severity: {
        assessed_score: number;
        assessed_severity: string;
        effective_score: number;
        effective_severity: string;
        confidence: string;
        capped: boolean;
      };
      strong_signature: string;
      cross_task_dups?: Array<{ finding_id: number; task_id: number; name: string; status: string }>;
    }>(`/findings/${findingId}/cvss`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  lintFinding: (findingId: string, body: { doc: CanonicalFindingDocPayload; profile: string }) =>
    http<LintResult>(`/findings/${findingId}/lint`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listFindingVersions: (findingId: string) =>
    http<{ versions: FindingReportVersion[] }>(`/findings/${findingId}/versions`),
  createFindingVersion: (
    findingId: string,
    body: { template_id: string; state: "draft" | "frozen"; profile: string; doc: CanonicalFindingDocPayload },
  ) =>
    http<FindingReportVersion>(`/findings/${findingId}/versions`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  addFindingSubmission: (findingId: string, body: Record<string, unknown>) =>
    http<Record<string, unknown>>(`/findings/${findingId}/submissions`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listFindingFeedback: (findingId: string) =>
    http<{ feedback: FindingFeedbackRow[] }>(`/findings/${findingId}/feedback`),
  addFindingFeedback: (findingId: string, body: Record<string, unknown>) =>
    http<FindingFeedbackRow>(`/findings/${findingId}/feedback`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  exportFindingMarkdown: (findingId: string, body: Record<string, unknown>) =>
    http<{ content: string; replacements: number; auth_redacted: number }>(`/findings/${findingId}/export-src`, {
      method: "POST",
      body: JSON.stringify({ ...body, format: "md" }),
    }),
  downloadFindingSRC: (
    findingId: string,
    format: "docx" | "docx_zip" | "har" | "raw",
    body: Record<string, unknown>,
  ) => {
    const ext = format === "docx_zip" ? "docx.zip" : format === "raw" ? "http" : format;
    return downloadBinary(
      `/findings/${findingId}/export-src`,
      { method: "POST", body: JSON.stringify({ ...body, format }) },
      `finding-${findingId}.${ext}`,
    );
  },

  // Read-only Offline Knowledge Base Browser
  browseKnowledge: (params: { q?: string; bucket?: string; offset?: number; limit?: number }) => {
    const sp = new URLSearchParams();
    if (params.q) sp.set("q", params.q);
    if (params.bucket) sp.set("bucket", params.bucket);
    if (params.offset) sp.set("offset", String(params.offset));
    if (params.limit) sp.set("limit", String(params.limit));
    return http<KBBrowseResponse>(`/knowledge/browse?${sp.toString()}`);
  },
  readKnowledgeDoc: (root: string, path: string) =>
    http<KBDocResponse>(`/knowledge/doc?root=${encodeURIComponent(root)}&path=${encodeURIComponent(path)}`),
  reindexKnowledge: () =>
    http<{ rebuilt?: Array<{ dir: string; doc_count: number }>; kb_index?: { doc_count?: number } }>(
      `/settings/kb-reindex`,
      { method: "POST" },
    ),
};

export interface KBBrowseItem {
  root: string;
  bucket: string;
  rel_path: string;
  title: string;
  snippet?: string;
  score?: number;
  size?: number;
}

export interface KBBrowseResponse {
  info: {
    ready: boolean;
    dirs?: string[];
    doc_count: number;
    bucket_count: number;
    index_files?: string[];
    wordlists_dir?: string;
  };
  buckets: Array<{ name: string; count: number }>;
  query?: string;
  bucket?: string;
  total: number;
  offset: number;
  limit: number;
  items: KBBrowseItem[];
}

export interface KBDocResponse {
  root: string;
  bucket: string;
  rel_path: string;
  title: string;
  content: string;
  truncated: boolean;
  size: number;
  ext: string;
}

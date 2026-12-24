"use client";

import * as React from "react";

import {
  ActivityIcon,
  AlertTriangleIcon,
  BookOpenIcon,
  CheckIcon,
  DatabaseIcon,
  DownloadIcon,
  FlameIcon,
  KeyRoundIcon,
  LayersIcon,
  PlugIcon,
  RadioIcon,
  RefreshCwIcon,
  SendIcon,
  ShieldCheckIcon,
  SparklesIcon,
  WrenchIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import {
  type ActiveIdentityDiffReport,
  type AssetMonitorRow,
  type ConnectorManifest,
  type CoverageAuditReport,
  type HTTPSendResult,
  type OASTAllocation,
  type OASTEvent,
  type ObjectExperiment,
  type ProjectMemory,
  type RaceProbeResult,
  type StreamProbeResult,
  type TaskIdentityRow,
  type TaskMutatorRow,
  type WorkbenchSuggestion,
  type WorkbenchTodo,
  srcWorkbenchApi,
} from "@/lib/src-workbench-api";

export function SrcWorkbenchTab({
  taskId,
  refreshSignal = 0,
  onFocusChange,
}: {
  taskId: string;
  refreshSignal?: number;
  onFocusChange?: (subTab: string) => void;
}) {
  const [subTab, setSubTab] = React.useState("collab");
  const [loading, setLoading] = React.useState(false);

  // 1. Collaboration, Memory, Suggestions, Todos, Monitors
  const [suggestions, setSuggestions] = React.useState<WorkbenchSuggestion[]>([]);
  const [todos, setTodos] = React.useState<WorkbenchTodo[]>([]);
  const [memory, setMemory] = React.useState<ProjectMemory | null>(null);
  const [monitors, setMonitors] = React.useState<AssetMonitorRow[]>([]);
  const [memPref, setMemPref] = React.useState("");
  const [memNotes, setMemNotes] = React.useState("");
  const [memMode, setMemMode] = React.useState<"append" | "replace">("append");
  const [newTodoTitle, setNewTodoTitle] = React.useState("");
  const [newSugTitle, setNewSugTitle] = React.useState("");
  const [newSugSummary, setNewSugSummary] = React.useState("");
  const [monName, setMonName] = React.useState("");
  const [monConnector, setMonConnector] = React.useState("fofa");
  const [monQuery, setMonQuery] = React.useState("");

  // 2. Coverage & Dirty Object Ledger
  const [coverage, setCoverage] = React.useState<CoverageAuditReport | null>(null);
  const [uncleaned, setUncleaned] = React.useState<ObjectExperiment[]>([]);
  const [covMethod, setCovMethod] = React.useState("GET");
  const [covRoute, setCovRoute] = React.useState("");
  const [covState, setCovState] = React.useState("pending");
  const [blockerKey, setBlockerKey] = React.useState("");
  const [blockerSummary, setBlockerSummary] = React.useState("");
  const [objType, setObjType] = React.useState("order");
  const [objId, setObjId] = React.useState("");

  // 3. Identities & Mutators
  const [identities, setIdentities] = React.useState<TaskIdentityRow[]>([]);
  const [mutators, setMutators] = React.useState<TaskMutatorRow[]>([]);
  const [idCtx, setIdCtx] = React.useState("userA");
  const [idRole, setIdRole] = React.useState("member");
  const [idTenant, setIdTenant] = React.useState("");
  const [idTargetUrl, setIdTargetUrl] = React.useState("");
  const [idCookie, setIdCookie] = React.useState("");
  const [idAuthHeader, setIdAuthHeader] = React.useState("");
  const [idTotp, setIdTotp] = React.useState("");
  const [diffUrl, setDiffUrl] = React.useState("");
  const [diffIds, setDiffIds] = React.useState("anonymous,userA");
  const [diffReport, setDiffReport] = React.useState<ActiveIdentityDiffReport | null>(null);
  const [mutId, setMutId] = React.useState("api-hmac");
  const [mutName, setMutName] = React.useState("HMAC-SHA256 签名");
  const [mutMode, setMutMode] = React.useState<"declarative" | "sandbox_js">("declarative");
  const [mutTemplate, setMutTemplate] = React.useState("hmac_sha256");
  const [mutHeader, setMutHeader] = React.useState("X-Signature");
  const [mutSecret, setMutSecret] = React.useState("");
  const [mutScript, setMutScript] = React.useState(
    `function mutate(req, secrets, crypto) {\n  req.headers["X-Sig"] = crypto.hmacSha256(secrets.primary, req.method + "\\n" + req.path + "\\n" + req.body);\n  return req;\n}`,
  );
  const [mutTestOut, setMutTestOut] = React.useState<string>("");

  // 4. Protocol Probe Lab (HTTP Send, Race Probe, OAST, WS/SSE)
  const [probeUrl, setProbeUrl] = React.useState("");
  const [probeMethod, setProbeMethod] = React.useState("POST");
  const [probeBody, setProbeBody] = React.useState("");
  const [probeIdentity, setProbeIdentity] = React.useState("");
  const [probeMutator, setProbeMutator] = React.useState("");
  const [probeConcurrency, setProbeConcurrency] = React.useState("5");
  const [probePreferH2, setProbePreferH2] = React.useState(false);
  const [httpSendOut, setHttpSendOut] = React.useState<HTTPSendResult | null>(null);
  const [raceOut, setRaceOut] = React.useState<RaceProbeResult | null>(null);
  const [oastAlloc, setOastAlloc] = React.useState<OASTAllocation | null>(null);
  const [oastEvents, setOastEvents] = React.useState<OASTEvent[]>([]);
  const [streamProto, setStreamProto] = React.useState<"ws" | "sse">("ws");
  const [streamUrl, setStreamUrl] = React.useState("");
  const [streamMsg, setStreamMsg] = React.useState(`{"action":"ping"}`);
  const [streamOut, setStreamOut] = React.useState<StreamProbeResult | null>(null);

  // 5. Surface Ingest & Connectors
  const [openApiText, setOpenApiText] = React.useState("");
  const [openApiSeed, setOpenApiSeed] = React.useState(true);
  const [openApiOut, setOpenApiOut] = React.useState("");
  const [gqlProto, setGqlProto] = React.useState<"graphql" | "grpc">("graphql");
  const [gqlPayload, setGqlPayload] = React.useState("");
  const [gqlOut, setGqlOut] = React.useState("");
  const [manifests, setManifests] = React.useState<ConnectorManifest[]>([]);
  const [importConn, setImportConn] = React.useState("har");
  const [importContent, setImportContent] = React.useState("");
  const [importPreviewOnly, setImportPreviewOnly] = React.useState(true);
  const [importOut, setImportOut] = React.useState("");

  const scopeKey = `task:${taskId}`;

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [sugs, tds, mem, mons, cov, objs, ids, muts, mans] = await Promise.all([
        srcWorkbenchApi.listSuggestions(taskId).catch(() => ({ suggestions: [] })),
        srcWorkbenchApi.listTodos(taskId).catch(() => ({ todos: [] })),
        srcWorkbenchApi.getProjectMemory(scopeKey).catch(() => ({ memory: null, reference_only: true })),
        srcWorkbenchApi.listMonitors(taskId).catch(() => ({ monitors: [] })),
        srcWorkbenchApi.coverageAudit(taskId).catch(() => null),
        srcWorkbenchApi.listObjectExperiments(taskId).catch(() => ({ uncleaned: [], uncleaned_count: 0 })),
        srcWorkbenchApi.listIdentities(taskId).catch(() => ({ identities: [] })),
        srcWorkbenchApi.listMutators(taskId).catch(() => ({ mutators: [] })),
        srcWorkbenchApi.connectorManifests().catch(() => ({ manifests: [] })),
      ]);
      setSuggestions(sugs.suggestions ?? []);
      setTodos(tds.todos ?? []);
      setMemory(mem.memory ?? null);
      if (mem.memory) {
        setMemPref(mem.memory.preferences ?? "");
        setMemNotes(mem.memory.notes ?? "");
      }
      setMonitors(mons.monitors ?? []);
      setCoverage(cov);
      setUncleaned(objs.uncleaned ?? []);
      setIdentities(ids.identities ?? []);
      setMutators(muts.mutators ?? []);
      setManifests(mans.manifests ?? []);
    } finally {
      setLoading(false);
    }
  }, [scopeKey, taskId]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll, refreshSignal]);

  const handleSubTabChange = (next: string) => {
    setSubTab(next);
    onFocusChange?.(next);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <SparklesIcon className="size-4 text-primary" />
          <h2 className="text-sm font-semibold">Co-Pilot SRC 协同工作台</h2>
          <Badge variant="outline" className="text-[11px]">
            服务端权威 · SSE 增量刷新
          </Badge>
          {uncleaned.length > 0 && (
            <Badge variant="destructive" className="text-[11px]">
              未清理脏对象 {uncleaned.length}
            </Badge>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            onClick={() =>
              void srcWorkbenchApi
                .downloadHandoffArchive(taskId)
                .then((r) => toast.success(`已导出团队交接包 ${r.filename}${r.sha256 ? ` (SHA256: ${r.sha256.slice(0, 12)}…)` : ""}`))
                .catch((e) => toast.error(`导出失败：${(e as Error).message}`))
            }
          >
            <DownloadIcon data-icon="inline-start" />
            导出交接包 (.tar.zst)
          </Button>
          <Button size="sm" variant="outline" onClick={() => void loadAll()} disabled={loading}>
            <RefreshCwIcon data-icon="inline-start" className={loading ? "animate-spin" : ""} />
            刷新
          </Button>
        </div>
      </div>

      <Tabs value={subTab} onValueChange={handleSubTabChange} className="space-y-4">
        <div className="no-scrollbar overflow-x-auto">
          <TabsList className="min-w-max">
            <TabsTrigger value="collab">
              <BookOpenIcon className="mr-1.5 size-3.5" />
              协作与记忆
              {suggestions.filter((s) => s.state === "pending").length > 0 && (
                <Badge variant="secondary" className="ml-1.5 h-4 px-1 text-[10px]">
                  {suggestions.filter((s) => s.state === "pending").length}
                </Badge>
              )}
            </TabsTrigger>
            <TabsTrigger value="coverage">
              <LayersIcon className="mr-1.5 size-3.5" />
              覆盖率与脏对象
            </TabsTrigger>
            <TabsTrigger value="identity">
              <KeyRoundIcon className="mr-1.5 size-3.5" />
              身份与加签器 ({identities.length}/{mutators.length})
            </TabsTrigger>
            <TabsTrigger value="lab">
              <FlameIcon className="mr-1.5 size-3.5" />
              协议探测实验室
            </TabsTrigger>
            <TabsTrigger value="ingest">
              <PlugIcon className="mr-1.5 size-3.5" />
              面摄取与连接器
            </TabsTrigger>
          </TabsList>
        </div>

        {/* 1. Collaboration, Suggestions, Todos, Long-Term Memory, Continuous Monitors */}
        <TabsContent value="collab" className="mt-0 space-y-4">
          <div className="grid gap-4 lg:grid-cols-2">
            {/* Suggestions Inbox */}
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">回合内建议收件箱 ({suggestions.length})</CardTitle>
                <CardDescription>采纳或忽略 Agent / 协作者提出的低噪声结构化建议（乐观锁防并发覆盖）。</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <div className="flex gap-2">
                  <Input
                    value={newSugTitle}
                    onChange={(e) => setNewSugTitle(e.target.value)}
                    placeholder="建议标题（如：核查导出接口租户越权）"
                    className="h-8 text-xs"
                  />
                  <Input
                    value={newSugSummary}
                    onChange={(e) => setNewSugSummary(e.target.value)}
                    placeholder="简要依据"
                    className="h-8 text-xs"
                  />
                  <Button
                    size="sm"
                    onClick={async () => {
                      if (!newSugTitle.trim()) return;
                      try {
                        await srcWorkbenchApi.createSuggestion(taskId, {
                          kind: "next_probe",
                          title: newSugTitle.trim(),
                          rationale: newSugSummary.trim(),
                        });
                        setNewSugTitle("");
                        setNewSugSummary("");
                        toast.success("已提交建议");
                        void loadAll();
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    添加
                  </Button>
                </div>
                {suggestions.length === 0 ? (
                  <p className="text-muted-foreground">暂无待处理建议。</p>
                ) : (
                  <div className="space-y-2">
                    {suggestions.map((s) => (
                      <div key={s.id} className="flex items-start justify-between gap-2 rounded-md border p-2.5">
                        <div className="min-w-0 space-y-0.5">
                          <div className="flex items-center gap-1.5 font-medium">
                            <span>{s.title}</span>
                            <Badge variant={s.state === "pending" ? "default" : "secondary"} className="text-[10px]">
                              {s.state}
                            </Badge>
                          </div>
                          {s.rationale && <p className="text-muted-foreground">{s.rationale}</p>}
                        </div>
                        {s.state === "pending" && (
                          <div className="flex shrink-0 gap-1">
                            <Button
                              size="sm"
                              variant="outline"
                              className="h-7 px-2 text-xs"
                              onClick={() =>
                                void srcWorkbenchApi
                                  .resolveSuggestion(taskId, s.id, { decision: "accepted", base_revision: s.revision })
                                  .then(() => {
                                    toast.success("已采纳建议");
                                    void loadAll();
                                  })
                                  .catch((e) => toast.error((e as Error).message))
                              }
                            >
                              <CheckIcon className="mr-1 size-3" /> 采纳
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-7 px-2 text-xs"
                              onClick={() =>
                                void srcWorkbenchApi
                                  .resolveSuggestion(taskId, s.id, { decision: "dismissed", base_revision: s.revision })
                                  .then(() => {
                                    toast.info("已忽略");
                                    void loadAll();
                                  })
                                  .catch((e) => toast.error((e as Error).message))
                              }
                            >
                              <XIcon className="size-3" />
                            </Button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Workbench Todos */}
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">任务协同待办清单 ({todos.length})</CardTitle>
                <CardDescription>与 Co-Pilot 共享的结构化跟进事项。</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <div className="flex gap-2">
                  <Input
                    value={newTodoTitle}
                    onChange={(e) => setNewTodoTitle(e.target.value)}
                    placeholder="新增待办（如：复核 GraphQL mutation 权限矩阵）"
                    className="h-8 text-xs"
                  />
                  <Button
                    size="sm"
                    onClick={async () => {
                      if (!newTodoTitle.trim()) return;
                      try {
                        await srcWorkbenchApi.saveTodo(taskId, {
                          title: newTodoTitle.trim(),
                          status: "pending",
                          priority: "medium",
                          owner: "operator",
                        });
                        setNewTodoTitle("");
                        void loadAll();
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    添加
                  </Button>
                </div>
                <div className="space-y-1.5">
                  {todos.map((td) => (
                    <div key={td.id} className="flex items-center justify-between gap-2 rounded-md border px-2.5 py-1.5">
                      <span className={td.status === "done" ? "line-through text-muted-foreground" : ""}>{td.title}</span>
                      <Select
                        value={td.status}
                        onValueChange={(next) =>
                          void srcWorkbenchApi
                            .saveTodo(taskId, { ...td, status: next })
                            .then(() => void loadAll())
                            .catch((e) => toast.error((e as Error).message))
                        }
                      >
                        <SelectTrigger className="h-7 w-28 text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="pending">待处理</SelectItem>
                          <SelectItem value="in_progress">进行中</SelectItem>
                          <SelectItem value="done">已完成</SelectItem>
                          <SelectItem value="blocked">已阻塞</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  ))}
                  {todos.length === 0 && <p className="text-muted-foreground">暂无待办项。</p>}
                </div>
              </CardContent>
            </Card>

            {/* Long-term Project Memory */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-sm">
                  <DatabaseIcon className="size-4" />
                  持久化项目长期记忆
                  <Badge variant="outline" className="text-[10px]">
                    INV-008 reference_only · rev {memory?.revision ?? 0}
                  </Badge>
                </CardTitle>
                <CardDescription>仅作背景线索与偏好参考，严禁写入明文凭据，不替代当轮实测证据。</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2.5 text-xs">
                <div className="space-y-1">
                  <Label className="text-xs">评估偏好 / 测试约定</Label>
                  <Textarea
                    rows={2}
                    value={memPref}
                    onChange={(e) => setMemPref(e.target.value)}
                    placeholder="如：优先测试 B 端多租户 API；单主机并发 ≤5"
                    className="text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">长期技术备注（去重追加）</Label>
                  <Textarea
                    rows={3}
                    value={memNotes}
                    onChange={(e) => setMemNotes(e.target.value)}
                    placeholder="如：网关统一校验 X-Signature；SSO 回调在 /oauth/cb"
                    className="text-xs"
                  />
                </div>
                <div className="flex items-center justify-between gap-2">
                  <Select value={memMode} onValueChange={(v) => setMemMode(v as "append" | "replace")}>
                    <SelectTrigger className="h-8 w-36 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="append">按行去重追加</SelectItem>
                      <SelectItem value="replace">整体覆盖</SelectItem>
                    </SelectContent>
                  </Select>
                  <Button
                    size="sm"
                    onClick={async () => {
                      try {
                        const saved = await srcWorkbenchApi.saveProjectMemory({
                          scope_key: scopeKey,
                          task_id: Number(taskId),
                          mode: memMode,
                          preferences: memPref,
                          notes: memNotes,
                          updated_by: "operator",
                          base_revision: memory?.revision ?? 0,
                        });
                        setMemory(saved);
                        toast.success(`长期记忆已保存 (rev ${saved.revision})`);
                      } catch (e) {
                        toast.error(`保存失败：${(e as Error).message}`);
                      }
                    }}
                  >
                    保存记忆
                  </Button>
                </div>
              </CardContent>
            </Card>

            {/* Continuous ASM Monitors */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-sm">
                  <ActivityIcon className="size-4" />
                  持续资产变化监控 ({monitors.length})
                </CardTitle>
                <CardDescription>基线去噪差分对比；监控定义变更时自动防跨代不可比误报。</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <div className="grid gap-2 sm:grid-cols-3">
                  <Input
                    value={monName}
                    onChange={(e) => setMonName(e.target.value)}
                    placeholder="监控名称"
                    className="h-8 text-xs"
                  />
                  <Select value={monConnector} onValueChange={setMonConnector}>
                    <SelectTrigger className="h-8 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="fofa">FOFA</SelectItem>
                      <SelectItem value="quake">Quake</SelectItem>
                      <SelectItem value="shodan">Shodan</SelectItem>
                      <SelectItem value="zoomeye">ZoomEye</SelectItem>
                      <SelectItem value="github">GitHub</SelectItem>
                    </SelectContent>
                  </Select>
                  <Input
                    value={monQuery}
                    onChange={(e) => setMonQuery(e.target.value)}
                    placeholder='查询表达式，如 domain="example.com"'
                    className="h-8 text-xs"
                  />
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={async () => {
                    if (!monName.trim() || !monQuery.trim()) return;
                    try {
                      await srcWorkbenchApi.createMonitor(taskId, {
                        name: monName.trim(),
                        connector_id: monConnector,
                        config: { query: monQuery.trim() },
                        interval_minutes: 60,
                      });
                      setMonName("");
                      setMonQuery("");
                      toast.success("已创建监控策略");
                      void loadAll();
                    } catch (e) {
                      toast.error((e as Error).message);
                    }
                  }}
                >
                  新建监控
                </Button>
                <div className="space-y-1.5">
                  {monitors.map((m) => (
                    <div key={m.id} className="flex items-center justify-between rounded-md border px-2.5 py-1.5">
                      <div>
                        <span className="font-medium">{m.name}</span>
                        <span className="ml-2 text-muted-foreground">
                          {m.connector_id} · 每 {m.interval_minutes}m · {m.state}
                        </span>
                      </div>
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-7 text-xs"
                        onClick={() =>
                          void srcWorkbenchApi
                            .runMonitor(taskId, m.id)
                            .then((res) => {
                              toast.success(`监控执行完成：${JSON.stringify(res).slice(0, 100)}`);
                              void loadAll();
                            })
                            .catch((e) => toast.error((e as Error).message))
                        }
                      >
                        立即执行
                      </Button>
                    </div>
                  ))}
                  {monitors.length === 0 && <p className="text-muted-foreground">暂无持续监控规则。</p>}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* 2. Coverage Audit & Object Lease Ledger */}
        <TabsContent value="coverage" className="mt-0 space-y-4">
          {coverage?.low_denominator_warning && (
            <Alert>
              <AlertTriangleIcon className="size-4" />
              <AlertTitle>低分母覆盖率预警</AlertTitle>
              <AlertDescription>
                当前总覆盖项仅 {coverage.total} 条，高比例可能失真；请先通过 OpenAPI / 流量 / JS 补全攻击面。
              </AlertDescription>
            </Alert>
          )}
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-sm">
                  <ShieldCheckIcon className="size-4" />
                  细粒度攻击面覆盖率审计
                </CardTitle>
                <CardDescription>
                  {coverage?.verified_means ?? "严格区分导入流量(claimed)与实测证据(verified)，杜绝虚假覆盖率。"}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                {coverage && (
                  <div className="grid grid-cols-3 gap-2 sm:grid-cols-6">
                    <div className="rounded-md bg-muted/60 p-2 text-center">
                      <div className="text-base font-semibold">{coverage.total}</div>
                      <div className="text-[11px] text-muted-foreground">总面</div>
                    </div>
                    <div className="rounded-md bg-emerald-500/10 p-2 text-center">
                      <div className="text-base font-semibold text-emerald-700 dark:text-emerald-400">
                        {coverage.verified}
                      </div>
                      <div className="text-[11px] text-muted-foreground">已实测</div>
                    </div>
                    <div className="rounded-md bg-blue-500/10 p-2 text-center">
                      <div className="text-base font-semibold">{coverage.claimed}</div>
                      <div className="text-[11px] text-muted-foreground">已认领/导入</div>
                    </div>
                    <div className="rounded-md bg-muted/60 p-2 text-center">
                      <div className="text-base font-semibold">{coverage.pending}</div>
                      <div className="text-[11px] text-muted-foreground">待测</div>
                    </div>
                    <div className="rounded-md bg-amber-500/10 p-2 text-center">
                      <div className="text-base font-semibold">{coverage.blocked}</div>
                      <div className="text-[11px] text-muted-foreground">阻塞</div>
                    </div>
                    <div className="rounded-md bg-muted/60 p-2 text-center">
                      <div className="text-base font-semibold">
                        {(coverage.verified_coverage_ratio * 100).toFixed(0)}%
                      </div>
                      <div className="text-[11px] text-muted-foreground">实测比</div>
                    </div>
                  </div>
                )}

                <div className="flex flex-wrap gap-2">
                  <Select value={covMethod} onValueChange={setCovMethod}>
                    <SelectTrigger className="h-8 w-24 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => (
                        <SelectItem key={m} value={m}>
                          {m}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Input
                    value={covRoute}
                    onChange={(e) => setCovRoute(e.target.value)}
                    placeholder="/api/v1/orders/{id}"
                    className="h-8 flex-1 text-xs"
                  />
                  <Select value={covState} onValueChange={setCovState}>
                    <SelectTrigger className="h-8 w-28 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="pending">pending</SelectItem>
                      <SelectItem value="claimed">claimed</SelectItem>
                      <SelectItem value="verified">verified</SelectItem>
                      <SelectItem value="blocked">blocked</SelectItem>
                    </SelectContent>
                  </Select>
                  <Button
                    size="sm"
                    onClick={async () => {
                      if (!covRoute.trim()) return;
                      try {
                        await srcWorkbenchApi.saveCoverageItem(taskId, {
                          method: covMethod,
                          route_template: covRoute.trim(),
                          state: covState,
                          source_kind: "live",
                          evidence_refs: covState === "verified" ? ["manual-ui-verified"] : [],
                        });
                        setCovRoute("");
                        toast.success("覆盖项已登记");
                        void loadAll();
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    登记
                  </Button>
                </div>

                <div className="flex gap-2 border-t pt-2">
                  <Input
                    value={blockerKey}
                    onChange={(e) => setBlockerKey(e.target.value)}
                    placeholder="阻塞键（如 sms-otp-gate）"
                    className="h-8 w-44 text-xs"
                  />
                  <Input
                    value={blockerSummary}
                    onChange={(e) => setBlockerSummary(e.target.value)}
                    placeholder="环境阻塞说明（如：需要第二租户测试账号）"
                    className="h-8 flex-1 text-xs"
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={async () => {
                      if (!blockerKey.trim() || !blockerSummary.trim()) return;
                      try {
                        await srcWorkbenchApi.saveTargetBlocker(taskId, {
                          blocker_key: blockerKey.trim(),
                          category: "auth_env",
                          summary: blockerSummary.trim(),
                          state: "open",
                        });
                        setBlockerKey("");
                        setBlockerSummary("");
                        toast.success("已记录环境阻塞项");
                        void loadAll();
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    记阻塞
                  </Button>
                </div>

                {coverage?.critical_unresolved_items && coverage.critical_unresolved_items.length > 0 && (
                  <div className="max-h-60 space-y-1 overflow-auto">
                    {coverage.critical_unresolved_items.map((it) => (
                      <div key={it.id} className="flex items-center justify-between rounded border px-2 py-1">
                        <div className="min-w-0 truncate font-mono">
                          <Badge variant="outline" className="mr-1.5 text-[10px]">
                            {it.priority}
                          </Badge>
                          {it.item_key}
                        </div>
                        <Badge variant={it.state === "verified" ? "default" : "secondary"} className="text-[10px]">
                          {it.state}
                        </Badge>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Dirty Test Objects Ledger */}
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">活体测试对象互斥租约与清理账本 ({uncleaned.length} 未清理)</CardTitle>
                <CardDescription>修改共享业务对象前申请 fencing_token 租约，冻结报告前须全部恢复或显式豁免。</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <div className="flex gap-2">
                  <Input value={objType} onChange={(e) => setObjType(e.target.value)} placeholder="对象类型" className="h-8 w-28 text-xs" />
                  <Input value={objId} onChange={(e) => setObjId(e.target.value)} placeholder="对象主键 ID" className="h-8 flex-1 text-xs" />
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={async () => {
                      if (!objType.trim() || !objId.trim()) return;
                      try {
                        await srcWorkbenchApi.acquireObjectLease(taskId, {
                          object_type: objType.trim(),
                          object_id: objId.trim(),
                          owner_worker: "operator",
                          ttl_seconds: 900,
                        });
                        setObjId("");
                        toast.success("已申请对象互斥租约");
                        void loadAll();
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    申请租约
                  </Button>
                </div>
                {uncleaned.length === 0 ? (
                  <p className="text-muted-foreground">当前无未恢复的脏测试对象。</p>
                ) : (
                  <div className="space-y-2">
                    {uncleaned.map((o) => (
                      <div key={o.id} className="flex items-center justify-between gap-2 rounded-md border p-2.5">
                        <div className="space-y-0.5">
                          <div className="font-mono font-medium">
                            {o.object_type}:{o.object_id}
                            <Badge variant="outline" className="ml-1.5 text-[10px]">
                              fence #{o.fencing_token}
                            </Badge>
                          </div>
                          <p className="text-muted-foreground">
                            持有人 {o.owner_worker} · 状态 {o.restoration_status}
                          </p>
                        </div>
                        <div className="flex gap-1">
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-7 text-xs"
                            onClick={() =>
                              void srcWorkbenchApi
                                .restoreObjectExperiment(taskId, {
                                  object_type: o.object_type,
                                  object_id: o.object_id,
                                  fencing_token: o.fencing_token,
                                  status: "restored",
                                  note: "已在工作台确认恢复",
                                })
                                .then(() => {
                                  toast.success("已标记恢复并释放租约");
                                  void loadAll();
                                })
                                .catch((e) => toast.error((e as Error).message))
                            }
                          >
                            已恢复
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 text-xs"
                            onClick={() =>
                              void srcWorkbenchApi
                                .restoreObjectExperiment(taskId, {
                                  object_type: o.object_type,
                                  object_id: o.object_id,
                                  fencing_token: o.fencing_token,
                                  status: "waived",
                                  waiver_reason: "只读或一次性沙箱测试对象无需回滚",
                                })
                                .then(() => {
                                  toast.info("已显式豁免");
                                  void loadAll();
                                })
                                .catch((e) => toast.error((e as Error).message))
                            }
                          >
                            豁免
                          </Button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* 3. Sealed Identities & Dynamic Request Mutators */}
        <TabsContent value="identity" className="mt-0 space-y-4">
          <div className="grid gap-4 lg:grid-cols-2">
            {/* Sealed Identity Vault */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-sm">
                  <KeyRoundIcon className="size-4" />
                  密封多身份保险箱 (AES-256-GCM · 零明文出镜)
                </CardTitle>
                <CardDescription>导入后仅向 Agent 与界面暴露元数据，代理层透明注入与归档前自动脱敏。</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <div className="grid gap-2 sm:grid-cols-3">
                  <Input value={idCtx} onChange={(e) => setIdCtx(e.target.value)} placeholder="上下文 ID (userA)" className="h-8 text-xs" />
                  <Input value={idRole} onChange={(e) => setIdRole(e.target.value)} placeholder="角色 (admin/member)" className="h-8 text-xs" />
                  <Input value={idTenant} onChange={(e) => setIdTenant(e.target.value)} placeholder="租户 (tenant-1)" className="h-8 text-xs" />
                </div>
                <Input
                  value={idTargetUrl}
                  onChange={(e) => setIdTargetUrl(e.target.value)}
                  placeholder="目标域名或 URL（如 https://api.example.com，用于绑定 Cookie/Header 域边界）"
                  className="h-8 text-xs"
                />
                <Textarea
                  rows={2}
                  value={idCookie}
                  onChange={(e) => setIdCookie(e.target.value)}
                  placeholder="Cookie 串（如 session=xxx; csrf=yyy）"
                  className="font-mono text-xs"
                />
                <div className="grid gap-2 sm:grid-cols-2">
                  <Input
                    value={idAuthHeader}
                    onChange={(e) => setIdAuthHeader(e.target.value)}
                    placeholder="Authorization 值（如 Bearer eyJ...）"
                    className="h-8 font-mono text-xs"
                  />
                  <Input
                    value={idTotp}
                    onChange={(e) => setIdTotp(e.target.value)}
                    placeholder="TOTP Base32 密钥（可选）"
                    className="h-8 font-mono text-xs"
                  />
                </div>
                <Button
                  size="sm"
                  onClick={async () => {
                    if (!idCtx.trim()) return;
                    try {
                      let headerDomain = "";
                      try {
                        if (idTargetUrl.trim()) headerDomain = new URL(idTargetUrl.trim()).hostname;
                      } catch {
                        headerDomain = idTargetUrl.trim();
                      }
                      await srcWorkbenchApi.saveIdentity(taskId, {
                        context_id: idCtx.trim(),
                        role: idRole.trim(),
                        tenant: idTenant.trim(),
                        target_url: idTargetUrl.trim(),
                        header_domain: headerDomain,
                        cookie_string: idCookie.trim(),
                        headers: idAuthHeader.trim() ? { Authorization: idAuthHeader.trim() } : {},
                        totp_secret: idTotp.trim(),
                      });
                      setIdCookie("");
                      setIdAuthHeader("");
                      setIdTotp("");
                      toast.success(`身份 ${idCtx} 已加密密封入库`);
                      void loadAll();
                    } catch (e) {
                      toast.error(`保存身份失败：${(e as Error).message}`);
                    }
                  }}
                >
                  密封保存身份
                </Button>

                <div className="space-y-1.5 border-t pt-2">
                  {identities.map((idRow) => (
                    <div key={idRow.id} className="flex items-center justify-between rounded border px-2.5 py-1.5">
                      <div>
                        <span className="font-mono font-medium">{idRow.context_id}</span>
                        <span className="ml-2 text-muted-foreground">
                          {idRow.role || "—"} {idRow.tenant ? `· ${idRow.tenant}` : ""} · Cookies {idRow.cookie_count}
                          {idRow.totp_configured ? " · TOTP" : ""}
                        </span>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <Badge variant="outline" className="text-[10px]">
                          {idRow.probe_status || "unverified"}
                        </Badge>
                        <Button
                          size="sm"
                          variant="ghost"
                          className="h-6 px-2 text-[11px]"
                          onClick={() =>
                            void srcWorkbenchApi
                              .replayLoginRecipe(taskId, idRow.context_id)
                              .then(() => {
                                toast.success("登录配方重放完成");
                                void loadAll();
                              })
                              .catch((e) => toast.error((e as Error).message))
                          }
                        >
                          重登
                        </Button>
                      </div>
                    </div>
                  ))}
                  {identities.length === 0 && <p className="text-muted-foreground">暂未配置密封身份。</p>}
                </div>

                {/* Active Multi-Identity Diff */}
                <div className="space-y-2 border-t pt-3">
                  <Label className="text-xs font-medium">主动多身份权限对比（去噪 JSON 结构差分）</Label>
                  <div className="flex gap-2">
                    <Input
                      value={diffUrl}
                      onChange={(e) => setDiffUrl(e.target.value)}
                      placeholder="https://target/api/v1/orders/1001"
                      className="h-8 flex-1 text-xs"
                    />
                    <Input
                      value={diffIds}
                      onChange={(e) => setDiffIds(e.target.value)}
                      placeholder="anonymous,userA,userB"
                      className="h-8 w-44 text-xs"
                    />
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={async () => {
                        if (!diffUrl.trim()) return;
                        try {
                          const rep = await srcWorkbenchApi.activeIdentityDiff(taskId, {
                            method: "GET",
                            url: diffUrl.trim(),
                            identities: diffIds
                              .split(",")
                              .map((s) => s.trim())
                              .filter(Boolean),
                          });
                          setDiffReport(rep);
                          toast.success("多身份对比完成");
                        } catch (e) {
                          toast.error((e as Error).message);
                        }
                      }}
                    >
                      对比
                    </Button>
                  </div>
                  {diffReport && (
                    <pre className="max-h-48 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">
                      {JSON.stringify(diffReport, null, 2)}
                    </pre>
                  )}
                </div>
              </CardContent>
            </Card>

            {/* Dynamic Request Mutators */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-sm">
                  <WrenchIcon className="size-4" />
                  动态加签器 (Declarative / goja JS 沙箱)
                </CardTitle>
                <CardDescription>支持 HMAC/MD5/SHA256 模板或纯 Go goja 沙箱脚本（1s 超时，零 fs/net 权限），支持脱敏干跑。</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2.5 text-xs">
                <div className="grid gap-2 sm:grid-cols-3">
                  <Input value={mutId} onChange={(e) => setMutId(e.target.value)} placeholder="加签器 ID" className="h-8 text-xs" />
                  <Input value={mutName} onChange={(e) => setMutName(e.target.value)} placeholder="名称" className="h-8 text-xs" />
                  <Select value={mutMode} onValueChange={(v) => setMutMode(v as "declarative" | "sandbox_js")}>
                    <SelectTrigger className="h-8 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="declarative">声明式模板</SelectItem>
                      <SelectItem value="sandbox_js">goja JS 沙箱</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                {mutMode === "declarative" ? (
                  <div className="grid gap-2 sm:grid-cols-2">
                    <Select value={mutTemplate} onValueChange={setMutTemplate}>
                      <SelectTrigger className="h-8 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="hmac_sha256">hmac_sha256</SelectItem>
                        <SelectItem value="hmac_sha1">hmac_sha1</SelectItem>
                        <SelectItem value="sha256_kv_sorted">sha256_kv_sorted</SelectItem>
                        <SelectItem value="md5_kv_join">md5_kv_join</SelectItem>
                        <SelectItem value="timestamp_nonce">timestamp_nonce</SelectItem>
                        <SelectItem value="bearer_from_jar">bearer_from_jar</SelectItem>
                      </SelectContent>
                    </Select>
                    <Input
                      value={mutHeader}
                      onChange={(e) => setMutHeader(e.target.value)}
                      placeholder="目标签名 Header (X-Signature)"
                      className="h-8 text-xs"
                    />
                  </div>
                ) : (
                  <Textarea
                    rows={5}
                    value={mutScript}
                    onChange={(e) => setMutScript(e.target.value)}
                    className="font-mono text-xs"
                  />
                )}

                <Input
                  value={mutSecret}
                  onChange={(e) => setMutSecret(e.target.value)}
                  placeholder="主签名密钥（AES-256-GCM 密封入库，干跑自动打码）"
                  className="h-8 font-mono text-xs"
                />

                <div className="flex gap-2">
                  <Button
                    size="sm"
                    onClick={async () => {
                      try {
                        await srcWorkbenchApi.saveMutator(taskId, {
                          mutator: {
                            id: mutId.trim(),
                            name: mutName.trim(),
                            mode: mutMode,
                            template: mutMode === "declarative" ? mutTemplate : undefined,
                            target_header: mutHeader.trim(),
                            script: mutMode === "sandbox_js" ? mutScript : undefined,
                          },
                          primary_secret: mutSecret,
                        });
                        setMutSecret("");
                        toast.success(`加签器 ${mutId} 已保存`);
                        void loadAll();
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    保存加签器
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={async () => {
                      try {
                        const res = await srcWorkbenchApi.testMutator(taskId, mutId.trim(), {
                          method: "POST",
                          url: "https://example.com/api/v1/order",
                          headers: { "Content-Type": "application/json" },
                          body: '{"id":1}',
                        });
                        setMutTestOut(JSON.stringify(res, null, 2));
                        toast.success("脱敏干跑通过");
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    脱敏干跑测试
                  </Button>
                </div>

                {mutators.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 border-t pt-2">
                    {mutators.map((m) => (
                      <Badge key={m.id} variant="secondary" className="font-mono text-[11px]">
                        {m.mutator_id} ({m.mode})
                      </Badge>
                    ))}
                  </div>
                )}

                {mutTestOut && (
                  <pre className="max-h-44 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">{mutTestOut}</pre>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* 4. Protocol Probe Lab: HTTP Send, Race Probe, OAST, WS/SSE */}
        <TabsContent value="lab" className="mt-0 space-y-4">
          <div className="grid gap-4 lg:grid-cols-2">
            {/* Managed HTTP Send & True Synchronized Race Probe */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-sm">
                  <SendIcon className="size-4" />
                  托管单步发包 & 真并发竞态窗口探测
                </CardTitle>
                <CardDescription>跨源重定向自动剥离凭据；竞态探测采用末字节同步屏障 + 去噪 Body SHA-256 聚类。</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2.5 text-xs">
                <div className="flex gap-2">
                  <Select value={probeMethod} onValueChange={setProbeMethod}>
                    <SelectTrigger className="h-8 w-24 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => (
                        <SelectItem key={m} value={m}>
                          {m}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Input
                    value={probeUrl}
                    onChange={(e) => setProbeUrl(e.target.value)}
                    placeholder="https://target/api/v1/redeem"
                    className="h-8 flex-1 text-xs"
                  />
                </div>
                <div className="grid gap-2 sm:grid-cols-3">
                  <Input
                    value={probeIdentity}
                    onChange={(e) => setProbeIdentity(e.target.value)}
                    placeholder="身份 ID（可选）"
                    className="h-8 text-xs"
                  />
                  <Input
                    value={probeMutator}
                    onChange={(e) => setProbeMutator(e.target.value)}
                    placeholder="加签器 ID（可选）"
                    className="h-8 text-xs"
                  />
                  <Input
                    type="number"
                    min={2}
                    max={20}
                    value={probeConcurrency}
                    onChange={(e) => setProbeConcurrency(e.target.value)}
                    placeholder="并发数 (2..20)"
                    className="h-8 text-xs"
                  />
                </div>
                <Textarea
                  rows={3}
                  value={probeBody}
                  onChange={(e) => setProbeBody(e.target.value)}
                  placeholder='请求体 JSON（如 {"coupon":"VIP2026"}）'
                  className="font-mono text-xs"
                />
                <div className="flex flex-wrap items-center gap-2">
                  <label className="flex items-center gap-1.5">
                    <Checkbox checked={probePreferH2} onCheckedChange={(c) => setProbePreferH2(c === true)} />
                    竞态优先 HTTP/2 单连接屏障
                  </label>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={async () => {
                      if (!probeUrl.trim()) return;
                      try {
                        const res = await srcWorkbenchApi.httpSend(taskId, {
                          method: probeMethod,
                          url: probeUrl.trim(),
                          body: probeBody,
                          identity_id: probeIdentity.trim(),
                          mutator_id: probeMutator.trim(),
                          follow_redirects: true,
                        });
                        setHttpSendOut(res);
                        toast.success(`HTTP ${res.status_code} (${res.body_bytes} B)`);
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    单步发包
                  </Button>
                  <Button
                    size="sm"
                    onClick={async () => {
                      if (!probeUrl.trim()) return;
                      try {
                        const res = await srcWorkbenchApi.runRaceProbe(taskId, {
                          method: probeMethod,
                          url: probeUrl.trim(),
                          body: probeBody,
                          concurrency: Number(probeConcurrency) || 5,
                          prefer_http2: probePreferH2,
                          identity_id: probeIdentity.trim(),
                          mutator_id: probeMutator.trim(),
                        });
                        setRaceOut(res);
                        toast.success(`竞态探测完成 (${res.sync_mode} · ${res.unique_body_hashes} 种响应簇)`);
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    <FlameIcon data-icon="inline-start" />
                    发射并发竞态探测
                  </Button>
                </div>
                {httpSendOut && (
                  <pre className="max-h-40 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">
                    {JSON.stringify(httpSendOut, null, 2)}
                  </pre>
                )}
                {raceOut && (
                  <pre className="max-h-48 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">
                    {JSON.stringify(raceOut, null, 2)}
                  </pre>
                )}
              </CardContent>
            </Card>

            {/* Native OAST & WS/SSE Stream Probe */}
            <div className="space-y-4">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-sm">
                    <RadioIcon className="size-4" />
                    原生 OAST 外带回调控制台
                  </CardTitle>
                  <CardDescription>HMAC-SHA256 关联令牌，支持 HTTP / DNS 回调实时轮询与迟到标记。</CardDescription>
                </CardHeader>
                <CardContent className="space-y-2.5 text-xs">
                  <div className="flex flex-wrap gap-2">
                    <Button
                      size="sm"
                      onClick={async () => {
                        try {
                          const alloc = await srcWorkbenchApi.allocateOAST(taskId, { ttl_seconds: 1800 });
                          setOastAlloc(alloc);
                          setOastEvents([]);
                          toast.success("已签发 OAST 关联令牌");
                        } catch (e) {
                          toast.error((e as Error).message);
                        }
                      }}
                    >
                      签发 OAST 令牌
                    </Button>
                    {oastAlloc && (
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={async () => {
                          try {
                            const r = await srcWorkbenchApi.pollOAST(taskId, oastAlloc.token, 2);
                            setOastEvents(r.events ?? []);
                            toast.info(`收到 ${r.events?.length ?? 0} 条回调事件`);
                          } catch (e) {
                            toast.error((e as Error).message);
                          }
                        }}
                      >
                        轮询回调
                      </Button>
                    )}
                  </div>
                  {oastAlloc && (
                    <div className="space-y-1 rounded border bg-muted/40 p-2 font-mono text-[11px]">
                      <div>Token: {oastAlloc.token}</div>
                      {oastAlloc.http_url && <div>HTTP: {oastAlloc.http_url}</div>}
                      {oastAlloc.dns_host && <div>DNS: {oastAlloc.dns_host}</div>}
                    </div>
                  )}
                  {oastEvents.length > 0 && (
                    <pre className="max-h-36 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">
                      {JSON.stringify(oastEvents, null, 2)}
                    </pre>
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">WebSocket / SSE 交互帧与断线重放探测</CardTitle>
                </CardHeader>
                <CardContent className="space-y-2 text-xs">
                  <div className="flex gap-2">
                    <Select value={streamProto} onValueChange={(v) => setStreamProto(v as "ws" | "sse")}>
                      <SelectTrigger className="h-8 w-24 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="ws">WS</SelectItem>
                        <SelectItem value="sse">SSE</SelectItem>
                      </SelectContent>
                    </Select>
                    <Input
                      value={streamUrl}
                      onChange={(e) => setStreamUrl(e.target.value)}
                      placeholder="wss://target/ws 或 https://target/events"
                      className="h-8 flex-1 text-xs"
                    />
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={async () => {
                        if (!streamUrl.trim()) return;
                        try {
                          const res = await srcWorkbenchApi.streamProbe(taskId, {
                            protocol: streamProto,
                            url: streamUrl.trim(),
                            identity_id: probeIdentity.trim(),
                            send_messages: streamProto === "ws" && streamMsg.trim() ? [streamMsg.trim()] : [],
                            test_reconnect_replay: streamProto === "sse",
                          });
                          setStreamOut(res);
                          toast.success(`协议探测完成（收到 ${res.frames?.length ?? 0} 帧）`);
                        } catch (e) {
                          toast.error((e as Error).message);
                        }
                      }}
                    >
                      探测
                    </Button>
                  </div>
                  {streamProto === "ws" && (
                    <Input
                      value={streamMsg}
                      onChange={(e) => setStreamMsg(e.target.value)}
                      placeholder="发送 WS 首帧负载"
                      className="h-8 font-mono text-xs"
                    />
                  )}
                  {streamOut && (
                    <pre className="max-h-40 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">
                      {JSON.stringify(streamOut, null, 2)}
                    </pre>
                  )}
                </CardContent>
              </Card>
            </div>
          </div>
        </TabsContent>

        {/* 5. OpenAPI, GraphQL/gRPC & Unified Multi-Source Connectors */}
        <TabsContent value="ingest" className="mt-0 space-y-4">
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">OpenAPI 3.x / Swagger 2.0 影子 API 差分与播种</CardTitle>
                <CardDescription>拒绝外部 $ref 防 SSRF，可选自动将未测操作播种至覆盖率账本。</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2.5 text-xs">
                <Textarea
                  rows={6}
                  value={openApiText}
                  onChange={(e) => setOpenApiText(e.target.value)}
                  placeholder="粘贴 OpenAPI YAML 或 JSON 契约内容…"
                  className="font-mono text-xs"
                />
                <div className="flex items-center justify-between">
                  <label className="flex items-center gap-1.5">
                    <Checkbox checked={openApiSeed} onCheckedChange={(c) => setOpenApiSeed(c === true)} />
                    自动播种到覆盖率待测清单
                  </label>
                  <Button
                    size="sm"
                    onClick={async () => {
                      if (!openApiText.trim()) return;
                      try {
                        const res = await srcWorkbenchApi.ingestOpenAPI(taskId, {
                          spec_text: openApiText,
                          seed_coverage: openApiSeed,
                        });
                        setOpenApiOut(JSON.stringify(res, null, 2));
                        toast.success("OpenAPI 解析完成");
                        void loadAll();
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    解析契约
                  </Button>
                </div>
                {openApiOut && (
                  <pre className="max-h-48 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">{openApiOut}</pre>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-sm">GraphQL Introspection / gRPC .proto 契约解析</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2.5 text-xs">
                <div className="flex gap-2">
                  <Select value={gqlProto} onValueChange={(v) => setGqlProto(v as "graphql" | "grpc")}>
                    <SelectTrigger className="h-8 w-32 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="graphql">GraphQL</SelectItem>
                      <SelectItem value="grpc">gRPC (.proto)</SelectItem>
                    </SelectContent>
                  </Select>
                  <Button
                    size="sm"
                    onClick={async () => {
                      if (!gqlPayload.trim()) return;
                      try {
                        const res = await srcWorkbenchApi.ingestGraphQLGRPC(taskId, {
                          protocol: gqlProto,
                          payload: gqlPayload,
                        });
                        setGqlOut(JSON.stringify(res, null, 2));
                        toast.success("契约操作提取完成");
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    提取操作
                  </Button>
                </div>
                <Textarea
                  rows={6}
                  value={gqlPayload}
                  onChange={(e) => setGqlPayload(e.target.value)}
                  placeholder="粘贴 GraphQL Introspection JSON 或 .proto 定义…"
                  className="font-mono text-xs"
                />
                {gqlOut && (
                  <pre className="max-h-48 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">{gqlOut}</pre>
                )}
              </CardContent>
            </Card>

            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-sm">
                  <PlugIcon className="size-4" />
                  统一多源连接器 ({manifests.length} 个已注册)
                </CardTitle>
                <CardDescription>
                  支持 HAR / Burp XML / Caido / Postman / BBOT / BBRF / ReconFTW / 云资产清单导入（先预览再入库；导入流量仅计入 claimed，不冒充实测 verified）。
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <div className="flex flex-wrap gap-1.5">
                  {manifests.map((m) => (
                    <Badge key={m.id} variant="outline" className="text-[11px]" title={m.description}>
                      {m.name} ({m.kind})
                    </Badge>
                  ))}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Select value={importConn} onValueChange={setImportConn}>
                    <SelectTrigger className="h-8 w-44 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="har">HAR 1.2</SelectItem>
                      <SelectItem value="burp_xml">Burp XML</SelectItem>
                      <SelectItem value="caido">Caido Export</SelectItem>
                      <SelectItem value="postman">Postman v2.1</SelectItem>
                      <SelectItem value="bbot">BBOT JSONL</SelectItem>
                      <SelectItem value="bbrf">BBRF JSON</SelectItem>
                      <SelectItem value="reconftw">ReconFTW</SelectItem>
                      <SelectItem value="cloud_inventory">云资产清单</SelectItem>
                    </SelectContent>
                  </Select>
                  <label className="flex items-center gap-1.5">
                    <Checkbox checked={importPreviewOnly} onCheckedChange={(c) => setImportPreviewOnly(c === true)} />
                    仅预览解析结果（不写入覆盖率账本）
                  </label>
                  <Button
                    size="sm"
                    onClick={async () => {
                      if (!importContent.trim()) return;
                      try {
                        const res = await srcWorkbenchApi.connectorImport(taskId, {
                          connector_id: importConn,
                          content: importContent,
                          preview_only: importPreviewOnly,
                        });
                        setImportOut(JSON.stringify(res, null, 2));
                        toast.success(importPreviewOnly ? "导入预览完成" : "导入并入账完成");
                        if (!importPreviewOnly) void loadAll();
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    {importPreviewOnly ? "预览导入" : "确认入库"}
                  </Button>
                </div>
                <Textarea
                  rows={5}
                  value={importContent}
                  onChange={(e) => setImportContent(e.target.value)}
                  placeholder="粘贴 HAR / Burp XML / Postman / BBOT 等导入文本内容…"
                  className="font-mono text-xs"
                />
                {importOut && (
                  <pre className="max-h-56 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">{importOut}</pre>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}

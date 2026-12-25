"use client";

import * as React from "react";

import {
  ChevronDownIcon,
  ChevronRightIcon,
  KeyRoundIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  WrenchIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import {
  type ActiveIdentityDiffReport,
  type TaskIdentityRow,
  type TaskMutatorRow,
  srcWorkbenchApi,
} from "@/lib/src-workbench-api";

const DEFAULT_MUTATOR_SCRIPT = `function mutate(req, secrets, crypto) {
  req.headers["X-Sig"] = crypto.hmacSha256(secrets.primary, req.method + "\\n" + req.path + "\\n" + req.body);
  return req;
}`;

export function IdentitiesTab({
  taskId,
  refreshSignal = 0,
}: {
  taskId: string;
  refreshSignal?: number;
}) {
  const [loading, setLoading] = React.useState(false);
  const [identities, setIdentities] = React.useState<TaskIdentityRow[]>([]);
  const [mutators, setMutators] = React.useState<TaskMutatorRow[]>([]);

  // Sealed identity form
  const [idCtx, setIdCtx] = React.useState("userA");
  const [idRole, setIdRole] = React.useState("member");
  const [idTenant, setIdTenant] = React.useState("");
  const [idTargetUrl, setIdTargetUrl] = React.useState("");
  const [idCookie, setIdCookie] = React.useState("");
  const [idAuthHeader, setIdAuthHeader] = React.useState("");
  const [idTotp, setIdTotp] = React.useState("");
  const [savingId, setSavingId] = React.useState(false);
  const [reauthingCtx, setReauthingCtx] = React.useState<string | null>(null);

  // Active multi-identity diff
  const [diffMethod, setDiffMethod] = React.useState("GET");
  const [diffUrl, setDiffUrl] = React.useState("");
  const [diffIds, setDiffIds] = React.useState("anonymous,userA");
  const [diffBusy, setDiffBusy] = React.useState(false);
  const [diffReport, setDiffReport] = React.useState<ActiveIdentityDiffReport | null>(null);
  const [diffRawOpen, setDiffRawOpen] = React.useState(false);

  // Dynamic request mutator form
  const [mutId, setMutId] = React.useState("api-hmac");
  const [mutName, setMutName] = React.useState("HMAC-SHA256 签名");
  const [mutMode, setMutMode] = React.useState<"declarative" | "sandbox_js">("declarative");
  const [mutTemplate, setMutTemplate] = React.useState("hmac_sha256");
  const [mutHeader, setMutHeader] = React.useState("X-Signature");
  const [mutSecret, setMutSecret] = React.useState("");
  const [mutScript, setMutScript] = React.useState(DEFAULT_MUTATOR_SCRIPT);
  const [savingMut, setSavingMut] = React.useState(false);
  const [testingMut, setTestingMut] = React.useState(false);
  const [mutTestOut, setMutTestOut] = React.useState("");

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [ids, muts] = await Promise.all([
        srcWorkbenchApi.listIdentities(taskId).catch(() => ({ identities: [] })),
        srcWorkbenchApi.listMutators(taskId).catch(() => ({ mutators: [] })),
      ]);
      const nextIds = ids.identities ?? [];
      setIdentities(nextIds);
      setMutators(muts.mutators ?? []);
      setDiffIds((prev) => {
        if (prev !== "anonymous,userA" || nextIds.length === 0) return prev;
        return ["anonymous", ...nextIds.slice(0, 3).map((r) => r.context_id)].join(",");
      });
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll, refreshSignal]);

  const handleSaveIdentity = async () => {
    if (!idCtx.trim() || savingId) return;
    setSavingId(true);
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
      toast.success(`身份 ${idCtx.trim()} 已加密密封入库`);
      await loadAll();
    } catch (e) {
      toast.error(`保存身份失败：${(e as Error).message}`);
    } finally {
      setSavingId(false);
    }
  };

  const handleRunDiff = async () => {
    if (!diffUrl.trim() || diffBusy) return;
    setDiffBusy(true);
    try {
      const rep = await srcWorkbenchApi.activeIdentityDiff(taskId, {
        method: diffMethod,
        url: diffUrl.trim(),
        identities: diffIds
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
      });
      setDiffReport(rep);
      setDiffRawOpen(false);
      toast.success("多身份越权对比完成");
    } catch (e) {
      toast.error(`对比失败：${(e as Error).message}`);
    } finally {
      setDiffBusy(false);
    }
  };

  const handleSaveMutator = async () => {
    if (!mutId.trim() || savingMut) return;
    setSavingMut(true);
    try {
      await srcWorkbenchApi.saveMutator(taskId, {
        mutator: {
          id: mutId.trim(),
          name: mutName.trim() || mutId.trim(),
          mode: mutMode,
          template: mutMode === "declarative" ? mutTemplate : undefined,
          target_header: mutHeader.trim(),
          script: mutMode === "sandbox_js" ? mutScript : undefined,
        },
        primary_secret: mutSecret,
      });
      setMutSecret("");
      toast.success(`加签器 ${mutId.trim()} 已保存`);
      await loadAll();
    } catch (e) {
      toast.error(`保存加签器失败：${(e as Error).message}`);
    } finally {
      setSavingMut(false);
    }
  };

  const handleTestMutator = async () => {
    if (!mutId.trim() || testingMut) return;
    setTestingMut(true);
    try {
      const res = await srcWorkbenchApi.testMutator(taskId, mutId.trim(), {
        method: "POST",
        url: "https://example.com/api/v1/order",
        headers: { "Content-Type": "application/json" },
        body: '{"id":1}',
      });
      setMutTestOut(JSON.stringify(res, null, 2));
      toast.success("脱敏试跑通过");
    } catch (e) {
      toast.error(`试跑失败：${(e as Error).message}`);
    } finally {
      setTestingMut(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <KeyRoundIcon className="size-4 text-primary" />
          <h2 className="text-sm font-semibold">身份与加签</h2>
          <Badge variant="secondary" className="text-[11px] font-normal">
            {identities.length} 个身份 · {mutators.length} 个加签器
          </Badge>
          <Badge variant="outline" className="hidden items-center gap-1 text-[11px] font-normal sm:inline-flex">
            <ShieldCheckIcon className="size-3 text-emerald-500" />
            AES-256-GCM 密封 · 零明文出镜
          </Badge>
        </div>
        <Button size="sm" variant="outline" onClick={() => void loadAll()} disabled={loading}>
          <RefreshCwIcon data-icon="inline-start" className={loading ? "animate-spin" : ""} />
          刷新
        </Button>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        {/* Left: Sealed Identity Vault + Active Multi-Identity Diff */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <KeyRoundIcon className="size-4" />
              密封多身份保险箱
            </CardTitle>
            <CardDescription>
              账号 Cookie / Token / TOTP 入库即加密，仅向 Agent 和界面暴露元数据；Worker 发包时按身份标识自动注入并按域名隔离防泄漏。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="grid gap-2 sm:grid-cols-3">
              <Input
                value={idCtx}
                onChange={(e) => setIdCtx(e.target.value)}
                placeholder="身份标识 (如 userA)"
                className="h-8 text-xs"
              />
              <Input
                value={idRole}
                onChange={(e) => setIdRole(e.target.value)}
                placeholder="角色 (admin/member)"
                className="h-8 text-xs"
              />
              <Input
                value={idTenant}
                onChange={(e) => setIdTenant(e.target.value)}
                placeholder="租户 / 组织 (可选)"
                className="h-8 text-xs"
              />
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
            <Button size="sm" disabled={savingId || !idCtx.trim()} onClick={() => void handleSaveIdentity()}>
              {savingId ? "加密保存中…" : "密封保存身份"}
            </Button>

            {/* Saved identities list */}
            <div className="space-y-1.5 border-t pt-3">
              <div className="flex items-center justify-between">
                <span className="font-medium text-muted-foreground">已配置身份 ({identities.length})</span>
              </div>
              {identities.map((idRow) => (
                <div key={idRow.id} className="flex flex-wrap items-center justify-between gap-2 rounded border px-2.5 py-1.5">
                  <div className="min-w-0">
                    <span className="font-mono font-medium">{idRow.context_id}</span>
                    <span className="ml-2 text-muted-foreground">
                      {idRow.role || "未设角色"}
                      {idRow.tenant ? ` · ${idRow.tenant}` : ""}
                      {idRow.header_domain ? ` · ${idRow.header_domain}` : ""} · Cookies {idRow.cookie_count}
                      {idRow.expired_cookie_count > 0 ? ` (${idRow.expired_cookie_count} 过期)` : ""}
                      {idRow.totp_configured ? " · TOTP" : ""}
                    </span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Badge variant="outline" className="text-[10px]">
                      {idRow.probe_status || "未验证"}
                    </Badge>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 px-2 text-[11px]"
                      disabled={reauthingCtx === idRow.context_id}
                      onClick={() => {
                        setReauthingCtx(idRow.context_id);
                        void srcWorkbenchApi
                          .replayLoginRecipe(taskId, idRow.context_id)
                          .then(() => {
                            toast.success(`身份 ${idRow.context_id} 重登完成`);
                            void loadAll();
                          })
                          .catch((e) => toast.error((e as Error).message))
                          .finally(() => setReauthingCtx(null));
                      }}
                    >
                      {reauthingCtx === idRow.context_id ? "重登中…" : "重登"}
                    </Button>
                  </div>
                </div>
              ))}
              {identities.length === 0 && (
                <p className="text-muted-foreground">
                  暂未配置密封身份。配置多角色账号后，Worker 可直接做跨账号越权测试，无需在提示词里贴 Cookie。
                </p>
              )}
            </div>

            {/* Active Multi-Identity Diff */}
            <div className="space-y-2 border-t pt-3">
              <Label className="text-xs font-medium">多身份越权对比（去噪 JSON 差分）</Label>
              <div className="flex flex-wrap gap-2">
                <Select value={diffMethod} onValueChange={setDiffMethod}>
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
                  value={diffUrl}
                  onChange={(e) => setDiffUrl(e.target.value)}
                  placeholder="https://target/api/v1/orders/1001"
                  className="h-8 min-w-44 flex-1 text-xs"
                />
                <Input
                  value={diffIds}
                  onChange={(e) => setDiffIds(e.target.value)}
                  placeholder="anonymous,userA,userB"
                  className="h-8 w-44 text-xs"
                />
                <Button size="sm" variant="secondary" disabled={diffBusy || !diffUrl.trim()} onClick={() => void handleRunDiff()}>
                  {diffBusy ? "对比中…" : "对比"}
                </Button>
              </div>

              {diffReport && (
                <div className="space-y-2 rounded-md border bg-muted/20 p-2.5">
                  <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                    <span>
                      基线：<code className="font-mono">{diffReport.baseline_context}</code>
                      {diffReport.note ? ` · ${diffReport.note}` : ""}
                    </span>
                    <button
                      type="button"
                      className="inline-flex items-center gap-0.5 text-foreground/80 hover:text-foreground"
                      onClick={() => setDiffRawOpen((v) => !v)}
                    >
                      {diffRawOpen ? <ChevronDownIcon className="size-3.5" /> : <ChevronRightIcon className="size-3.5" />}
                      原始 JSON
                    </button>
                  </div>
                  <div className="space-y-1">
                    {diffReport.results.map((r) => (
                      <div key={r.identity_id} className="flex flex-wrap items-center justify-between gap-2 rounded bg-background px-2 py-1.5">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-medium">{r.identity_id}</span>
                          <Badge variant={r.status_code >= 200 && r.status_code < 300 ? "default" : "outline"} className="font-mono text-[10px]">
                            {r.status_code || "ERR"}
                          </Badge>
                          <span className="text-muted-foreground tabular-nums">{r.body_length} B</span>
                          {r.looks_like_shell && (
                            <Badge variant="secondary" className="text-[10px]">
                              空壳/SPA
                            </Badge>
                          )}
                        </div>
                        <div className="text-[11px] text-muted-foreground">
                          {r.error ? (
                            <span className="text-red-500">{r.error}</span>
                          ) : r.structural_json_diff ? (
                            r.structural_json_diff.identical ? (
                              <span className="text-amber-600 dark:text-amber-400">JSON 结构与基线一致</span>
                            ) : (
                              <span>
                                变更字段 {(r.structural_json_diff.changed_paths?.length ?? 0) + (r.structural_json_diff.added_paths?.length ?? 0) + (r.structural_json_diff.removed_paths?.length ?? 0)} 处
                              </span>
                            )
                          ) : r.body_changed ? (
                            <span>响应体与基线不同</span>
                          ) : (
                            <span>与基线一致</span>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                  {diffRawOpen && (
                    <pre className="max-h-52 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">
                      {JSON.stringify(diffReport, null, 2)}
                    </pre>
                  )}
                </div>
              )}
            </div>
          </CardContent>
        </Card>

        {/* Right: Dynamic Request Mutators */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <WrenchIcon className="size-4" />
              动态请求加签器
            </CardTitle>
            <CardDescription>
              应对带签名/防重放校验的 API：支持内置 HMAC/MD5/SHA256 模板或隔离 JS 沙箱脚本（1 秒超时、无文件/网络权限），支持脱敏试跑。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="grid gap-2 sm:grid-cols-3">
              <Input
                value={mutId}
                onChange={(e) => setMutId(e.target.value)}
                placeholder="加签器 ID (如 api-hmac)"
                className="h-8 text-xs"
              />
              <Input
                value={mutName}
                onChange={(e) => setMutName(e.target.value)}
                placeholder="显示名称"
                className="h-8 text-xs"
              />
              <Select value={mutMode} onValueChange={(v) => setMutMode(v as "declarative" | "sandbox_js")}>
                <SelectTrigger className="h-8 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="declarative">声明式模板</SelectItem>
                  <SelectItem value="sandbox_js">JS 沙箱脚本</SelectItem>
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
                  placeholder="目标签名 Header (如 X-Signature)"
                  className="h-8 text-xs"
                />
              </div>
            ) : (
              <Textarea
                rows={6}
                value={mutScript}
                onChange={(e) => setMutScript(e.target.value)}
                className="font-mono text-xs"
              />
            )}

            <Input
              value={mutSecret}
              onChange={(e) => setMutSecret(e.target.value)}
              placeholder="主签名密钥（AES-256-GCM 密封入库，试跑输出自动打码）"
              className="h-8 font-mono text-xs"
            />

            <div className="flex flex-wrap gap-2">
              <Button size="sm" disabled={savingMut || !mutId.trim()} onClick={() => void handleSaveMutator()}>
                {savingMut ? "保存中…" : "保存加签器"}
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={testingMut || !mutId.trim()}
                onClick={() => void handleTestMutator()}
              >
                {testingMut ? "试跑中…" : "脱敏试跑"}
              </Button>
            </div>

            <div className="space-y-1.5 border-t pt-3">
              <span className="font-medium text-muted-foreground">已配置加签器 ({mutators.length})</span>
              {mutators.length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {mutators.map((m) => (
                    <button
                      key={m.id}
                      type="button"
                      onClick={() => {
                        setMutId(m.mutator_id);
                        setMutName(m.name || m.mutator_id);
                        if (m.mode === "sandbox_js" || m.mode === "declarative") {
                          setMutMode(m.mode);
                        }
                      }}
                      className="inline-flex items-center gap-1 rounded-md border bg-secondary/60 px-2 py-1 font-mono text-[11px] hover:bg-secondary"
                      title="点击填充到表单进行修改或试跑"
                    >
                      <span>{m.mutator_id}</span>
                      <span className="text-muted-foreground">({m.mode === "sandbox_js" ? "JS" : "模板"})</span>
                    </button>
                  ))}
                </div>
              ) : (
                <p className="text-muted-foreground">
                  暂未配置动态加签器。遇到强制签名校验的 API 时配置即可，Worker 调发包工具时会自动套用。
                </p>
              )}
            </div>

            {mutTestOut && (
              <pre className="max-h-52 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">{mutTestOut}</pre>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  CalculatorIcon,
  CheckCircle2Icon,
  DownloadIcon,
  FileArchiveIcon,
  FileCheck2Icon,
  FileCode2Icon,
  FileTextIcon,
  LockIcon,
  SendIcon,
  ShieldCheckIcon,
} from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import {
  type CanonicalFindingDocPayload,
  type FindingFeedbackRow,
  type FindingReportVersion,
  type LintResult,
  type ReportTemplateMeta,
  srcWorkbenchApi,
} from "@/lib/src-workbench-api";
import type { Finding, FindingTrafficDetail } from "@/lib/types";

const CVSS_OPTIONS: Record<string, Array<{ val: string; label: string }>> = {
  AV: [
    { val: "N", label: "N (网络)" },
    { val: "A", label: "A (邻接)" },
    { val: "L", label: "L (本地)" },
    { val: "P", label: "P (物理)" },
  ],
  AC: [
    { val: "L", label: "L (低)" },
    { val: "H", label: "H (高)" },
  ],
  PR: [
    { val: "N", label: "N (无权限)" },
    { val: "L", label: "L (低权限)" },
    { val: "H", label: "H (高权限)" },
  ],
  UI: [
    { val: "N", label: "N (无需交互)" },
    { val: "R", label: "R (需交互)" },
  ],
  S: [
    { val: "U", label: "U (未变更)" },
    { val: "C", label: "C (已变更)" },
  ],
  C: [
    { val: "H", label: "H (高)" },
    { val: "L", label: "L (低)" },
    { val: "N", label: "N (无)" },
  ],
  I: [
    { val: "H", label: "H (高)" },
    { val: "L", label: "L (低)" },
    { val: "N", label: "N (无)" },
  ],
  A: [
    { val: "H", label: "H (高)" },
    { val: "L", label: "L (低)" },
    { val: "N", label: "N (无)" },
  ],
};

export function FindingSrcDeliveryPanel({
  finding,
  trafficDetails,
  onUpdated,
}: {
  finding: Finding;
  trafficDetails: FindingTrafficDetail[];
  onUpdated?: () => void;
}) {
  const [metrics, setMetrics] = React.useState<Record<string, string>>({
    AV: "N",
    AC: "L",
    PR: "L",
    UI: "N",
    S: "U",
    C: "H",
    I: "L",
    A: "N",
  });
  const [reasons, setReasons] = React.useState<Record<string, string>>({
    AV: "可通过公网 HTTP API 直接访问",
    AC: "无额外竞态或特殊前置条件",
    PR: "仅需普通注册用户身份",
    UI: "无需受害者点击或交互",
    S: "影响范围限于同一应用权限域",
    C: "可读取其他用户敏感业务数据",
    I: "可修改受限业务字段",
    A: "未造成服务可用性中断",
  });
  const [cweId, setCweId] = React.useState("CWE-639");
  const [routeOrUrl, setRouteOrUrl] = React.useState(finding.assets?.[0]?.label ?? "");
  const [paramName, setParamName] = React.useState("");
  const [cvssOut, setCvssOut] = React.useState<Awaited<ReturnType<typeof srcWorkbenchApi.evaluateFindingCVSS>> | null>(
    null,
  );
  const [cvssBusy, setCvssBusy] = React.useState(false);

  const [templates, setTemplates] = React.useState<ReportTemplateMeta[]>([]);
  const [templateId, setTemplateId] = React.useState("enterprise-src-v1");
  const [profile, setProfile] = React.useState<"domestic" | "overseas">("domestic");
  const [redactAuth, setRedactAuth] = React.useState(true);
  const [customSecret, setCustomSecret] = React.useState("");
  const [identitiesTested, setIdentitiesTested] = React.useState("userA,userB");
  const [lintRes, setLintRes] = React.useState<LintResult | null>(null);
  const [versions, setVersions] = React.useState<FindingReportVersion[]>([]);
  const [feedback, setFeedback] = React.useState<FindingFeedbackRow[]>([]);
  const [exportedMd, setExportedMd] = React.useState("");
  const [busyAction, setBusyAction] = React.useState<string | null>(null);

  const [subPlatform, setSubPlatform] = React.useState("企业 SRC");
  const [subTicket, setSubTicket] = React.useState("");
  const [subStatus, setSubStatus] = React.useState("submitted");
  const [fbCategory, setFbCategory] = React.useState("need_more_info");
  const [fbSummary, setFbSummary] = React.useState("");

  const cvssVector = `CVSS:3.1/AV:${metrics.AV}/AC:${metrics.AC}/PR:${metrics.PR}/UI:${metrics.UI}/S:${metrics.S}/C:${metrics.C}/I:${metrics.I}/A:${metrics.A}`;

  const refreshMeta = React.useCallback(() => {
    void srcWorkbenchApi
      .listReportTemplates()
      .then((r) => setTemplates(r.templates ?? []))
      .catch(() => {});
    void srcWorkbenchApi
      .listFindingVersions(finding.id)
      .then((r) => setVersions(r.versions ?? []))
      .catch(() => {});
    void srcWorkbenchApi
      .listFindingFeedback(finding.id)
      .then((r) => setFeedback(r.feedback ?? []))
      .catch(() => {});
  }, [finding.id]);

  React.useEffect(() => {
    refreshMeta();
  }, [refreshMeta]);

  const buildCanonicalDoc = React.useCallback((): CanonicalFindingDocPayload => {
    const idList = identitiesTested
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const exchanges = trafficDetails.map((d) => ({
      role: d.binding.role || "evidence",
      method: d.binding.snapshot?.method ?? "GET",
      url: d.binding.snapshot?.url ?? routeOrUrl,
      status_code: d.binding.snapshot?.status ?? 200,
      request_raw: [d.binding.snapshot?.req_head ?? "", d.request?.content ?? ""].filter(Boolean).join("\r\n\r\n"),
      response_raw: [d.binding.snapshot?.resp_head ?? "", d.response?.content ?? ""].filter(Boolean).join("\r\n\r\n"),
    }));
    return {
      finding_id: Number(finding.id) || 0,
      title: finding.name || finding.vulnclass || `Finding #${finding.id}`,
      vulnclass: finding.vulnclass || "other",
      severity: cvssOut?.effective_severity?.effective_severity || finding.severity,
      status: finding.status,
      target_url: routeOrUrl || finding.assets?.[0]?.label || "",
      asset_label: finding.assets?.[0]?.label || "",
      summary: finding.summary || "",
      impact: finding.summary || "",
      remediation: "建议对目标接口实施服务端对象级权限校验与输入输出安全编码，并补充回归测试。",
      reproduction_steps: finding.evidence ? [finding.evidence.slice(0, 600)] : ["参见关联 HTTP 流量证据复现"],
      cvss_vector: cvssOut?.cvss?.vector || cvssVector,
      cvss_score: cvssOut?.cvss?.base_score,
      cwe_id: cweId,
      evidence_version: Math.max(1, versions.length + 1),
      identities_tested: idList,
      has_runtime_dom_proof: true,
      exchanges,
    };
  }, [cvssOut, cvssVector, cweId, finding, identitiesTested, routeOrUrl, trafficDetails, versions.length]);

  const evalCVSS = async () => {
    setCvssBusy(true);
    try {
      const res = await srcWorkbenchApi.evaluateFindingCVSS(finding.id, {
        vector: cvssVector,
        metric_reasons: reasons,
        require_reasons: true,
        cwe_id: cweId,
        vulnclass: finding.vulnclass || "other",
        route_or_url: routeOrUrl,
        param: paramName,
        status: finding.status,
      });
      setCvssOut(res);
      toast.success(`CVSS 3.1 计算并入库成功：${res.cvss.base_score.toFixed(1)} (${res.cvss.base_severity})`);
      onUpdated?.();
    } catch (e) {
      toast.error(`CVSS 校验失败：${(e as Error).message}`);
    } finally {
      setCvssBusy(false);
    }
  };

  const runLint = async () => {
    setBusyAction("lint");
    try {
      const res = await srcWorkbenchApi.lintFinding(finding.id, { doc: buildCanonicalDoc(), profile });
      setLintRes(res);
      if (res.passed) toast.success("冻结前证据契约检查通过");
      else toast.warning(`存在 ${res.blocking_count} 项阻断问题，请补齐证据后冻结`);
    } catch (e) {
      toast.error(`检查失败：${(e as Error).message}`);
    } finally {
      setBusyAction(null);
    }
  };

  const saveVersion = async (state: "draft" | "frozen") => {
    setBusyAction(state);
    try {
      const ver = await srcWorkbenchApi.createFindingVersion(finding.id, {
        template_id: templateId,
        state,
        profile,
        doc: buildCanonicalDoc(),
      });
      toast.success(state === "frozen" ? `已冻结版本 v${ver.version_no}` : `已保存草稿 v${ver.version_no}`);
      refreshMeta();
    } catch (e) {
      toast.error(`保存版本失败：${(e as Error).message}`);
    } finally {
      setBusyAction(null);
    }
  };

  const customRules = customSecret
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((literal) => ({ literal, replacement: "[REDACTED]" }));

  const exportMarkdown = async () => {
    setBusyAction("md");
    try {
      const res = await srcWorkbenchApi.exportFindingMarkdown(finding.id, {
        template_id: templateId,
        redact_auth: redactAuth,
        redactions: customRules,
        doc: buildCanonicalDoc(),
      });
      setExportedMd(res.content);
      toast.success(`脱敏渲染成功（替换 ${res.replacements} 处，认证头脱敏 ${res.auth_redacted} 处）`);
    } catch (e) {
      toast.error(`Fail-Closed 导出被阻止：${(e as Error).message}`);
    } finally {
      setBusyAction(null);
    }
  };

  const downloadFormat = async (fmt: "docx" | "docx_zip" | "har" | "raw") => {
    setBusyAction(fmt);
    try {
      const r = await srcWorkbenchApi.downloadFindingSRC(finding.id, fmt, {
        template_id: templateId,
        redact_auth: redactAuth,
        redactions: customRules,
        doc: buildCanonicalDoc(),
      });
      toast.success(`已导出 ${r.filename}`);
    } catch (e) {
      toast.error(`导出失败：${(e as Error).message}`);
    } finally {
      setBusyAction(null);
    }
  };

  const submitRecord = async () => {
    setBusyAction("sub");
    try {
      await srcWorkbenchApi.addFindingSubmission(finding.id, {
        platform: subPlatform,
        external_id: subTicket,
        status: subStatus,
      });
      toast.success("已登记 SRC 平台提交记录");
      setSubTicket("");
    } catch (e) {
      toast.error(`提交登记失败：${(e as Error).message}`);
    } finally {
      setBusyAction(null);
    }
  };

  const submitFeedback = async () => {
    if (!fbSummary.trim()) return;
    setBusyAction("fb");
    try {
      await srcWorkbenchApi.addFindingFeedback(finding.id, {
        platform: subPlatform,
        category: fbCategory,
        summary: fbSummary.trim(),
      });
      toast.success("已记录平台复审反馈");
      setFbSummary("");
      refreshMeta();
    } catch (e) {
      toast.error(`保存反馈失败：${(e as Error).message}`);
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {/* 1. FIRST CVSS 3.1 + Strong Signature Dedup */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm">
            <CalculatorIcon className="size-4" />
            FIRST CVSS 3.1 精确评分与跨任务去重
          </CardTitle>
          <CardDescription>强制 8 项基础指标逐项证据理由，按验证置信度自动封顶有效严重度。</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            {Object.entries(CVSS_OPTIONS).map(([k, opts]) => (
              <div key={k} className="space-y-1">
                <Label className="text-xs">{k}</Label>
                <Select value={metrics[k]} onValueChange={(v) => setMetrics((m) => ({ ...m, [k]: v }))}>
                  <SelectTrigger className="h-8 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {opts.map((o) => (
                      <SelectItem key={o.val} value={o.val}>
                        {o.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            ))}
          </div>

          <div className="rounded-md bg-muted/60 px-2.5 py-1.5 font-mono text-xs">{cvssVector}</div>

          <div className="grid gap-2 sm:grid-cols-2">
            {Object.keys(CVSS_OPTIONS).map((k) => (
              <div key={k} className="flex items-center gap-1.5">
                <Badge variant="outline" className="w-8 shrink-0 justify-center font-mono text-[11px]">
                  {k}
                </Badge>
                <Input
                  value={reasons[k] ?? ""}
                  onChange={(e) => setReasons((r) => ({ ...r, [k]: e.target.value }))}
                  placeholder={`${k} 指标判定依据`}
                  className="h-7 text-xs"
                />
              </div>
            ))}
          </div>

          <div className="grid gap-2 sm:grid-cols-3">
            <Input value={cweId} onChange={(e) => setCweId(e.target.value)} placeholder="CWE-639" className="h-8 text-xs" />
            <Input
              value={routeOrUrl}
              onChange={(e) => setRouteOrUrl(e.target.value)}
              placeholder="规范化路由或 URL"
              className="h-8 text-xs"
            />
            <Input
              value={paramName}
              onChange={(e) => setParamName(e.target.value)}
              placeholder="参数名（强签名用）"
              className="h-8 text-xs"
            />
          </div>

          <Button size="sm" onClick={() => void evalCVSS()} disabled={cvssBusy}>
            <CalculatorIcon data-icon="inline-start" />
            {cvssBusy ? "计算中…" : "精确计算并落库"}
          </Button>

          {cvssOut && (
            <div className="space-y-2 rounded-md border p-3 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <Badge>基础分 {cvssOut.cvss.base_score.toFixed(1)} ({cvssOut.cvss.base_severity})</Badge>
                <Badge variant={cvssOut.effective_severity.capped ? "destructive" : "secondary"}>
                  有效等级 {cvssOut.effective_severity.effective_score.toFixed(1)} ({cvssOut.effective_severity.effective_severity})
                  {cvssOut.effective_severity.capped ? " · 已按置信度封顶" : ""}
                </Badge>
                <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">{cvssOut.strong_signature}</code>
              </div>
              {cvssOut.cross_task_dups && cvssOut.cross_task_dups.length > 0 && (
                <Alert variant="destructive">
                  <AlertTriangleIcon className="size-4" />
                  <AlertTitle>跨任务强签名重复预警 ({cvssOut.cross_task_dups.length})</AlertTitle>
                  <AlertDescription>
                    {cvssOut.cross_task_dups.map((d) => `任务 #${d.task_id} 漏洞 #${d.finding_id} (${d.name})`).join("；")}
                  </AlertDescription>
                </Alert>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 2. Templates, Freeze Lint & Fail-Closed Export */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm">
            <ShieldCheckIcon className="size-4" />
            企业级 SRC 模板、冻结契约与 Fail-Closed 脱敏导出
          </CardTitle>
          <CardDescription>6 套国内/海外赏金模板，冻结前强制验证证据完整性，脱敏 0 命中自动阻断防泄露。</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1">
              <Label className="text-xs">SRC 报告模板</Label>
              <Select value={templateId} onValueChange={setTemplateId}>
                <SelectTrigger className="h-8 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(templates.length > 0
                    ? templates
                    : [
                        { id: "enterprise-src-v1", name: "企业 SRC / 补天标准版", locale: "zh-CN", description: "" },
                        { id: "edusrc-v1", name: "EduSRC 教育行业版", locale: "zh-CN", description: "" },
                        { id: "generic-zh-v1", name: "通用中文渗透报告", locale: "zh-CN", description: "" },
                        { id: "hackerone-en-v1", name: "HackerOne English", locale: "en-US", description: "" },
                        { id: "bugcrowd-en-v1", name: "Bugcrowd VRT English", locale: "en-US", description: "" },
                        { id: "bilingual-src-v1", name: "中英双语跨国交付版", locale: "bi", description: "" },
                      ]
                  ).map((t) => (
                    <SelectItem key={t.id} value={t.id}>
                      {t.name} ({t.id})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <Label className="text-xs">证据契约档位</Label>
              <Select value={profile} onValueChange={(v) => setProfile(v as "domestic" | "overseas")}>
                <SelectTrigger className="h-8 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="domestic">国内 SRC 档位 (domestic)</SelectItem>
                  <SelectItem value="overseas">海外赏金档位 (overseas)</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1">
              <Label className="text-xs">已验证身份列表（逗号分隔，IDOR 需 ≥2）</Label>
              <Input
                value={identitiesTested}
                onChange={(e) => setIdentitiesTested(e.target.value)}
                className="h-8 text-xs"
              />
            </div>
            <div className="flex items-end pb-1.5">
              <label className="flex items-center gap-2 text-xs">
                <Checkbox checked={redactAuth} onCheckedChange={(c) => setRedactAuth(c === true)} />
                自动脱敏 Authorization / Cookie / Token（Fail-Closed）
              </label>
            </div>
          </div>

          <div className="space-y-1">
            <Label className="text-xs">自定义敏感明文规则（每行一条，若未命中将 Fail-Closed 拦截导出）</Label>
            <Textarea
              rows={2}
              value={customSecret}
              onChange={(e) => setCustomSecret(e.target.value)}
              placeholder="例如：内部员工手机号、明文 SessionId、测试账号密码（留空则仅执行认证头脱敏）"
              className="text-xs"
            />
          </div>

          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="outline" onClick={() => void runLint()} disabled={busyAction !== null}>
              <FileCheck2Icon data-icon="inline-start" />
              冻结前契约检查
            </Button>
            <Button size="sm" variant="outline" onClick={() => void saveVersion("draft")} disabled={busyAction !== null}>
              保存草稿
            </Button>
            <Button size="sm" onClick={() => void saveVersion("frozen")} disabled={busyAction !== null}>
              <LockIcon data-icon="inline-start" />
              冻结正式版本
            </Button>
          </div>

          {lintRes && (
            <div className="rounded-md border p-2.5 text-xs">
              <div className="mb-1 flex items-center gap-2 font-medium">
                {lintRes.passed ? (
                  <CheckCircle2Icon className="size-4 text-emerald-600" />
                ) : (
                  <AlertTriangleIcon className="size-4 text-destructive" />
                )}
                <span>
                  {lintRes.passed
                    ? "契约检查通过，允许冻结"
                    : `阻断 ${lintRes.blocking_count} 项 · 警告 ${lintRes.warning_count} 项`}
                </span>
              </div>
              {lintRes.violations?.map((v, idx) => (
                <div key={`${v.code}-${idx}`} className="flex items-center gap-1.5 py-0.5 text-muted-foreground">
                  <Badge variant={v.severity === "blocking" ? "destructive" : "secondary"} className="text-[10px]">
                    {v.severity}
                  </Badge>
                  <code className="font-mono text-[11px]">{v.code}</code>
                  <span>{v.message}</span>
                </div>
              ))}
            </div>
          )}

          <div className="flex flex-wrap gap-2 border-t pt-2">
            <Button size="sm" variant="secondary" onClick={() => void exportMarkdown()} disabled={busyAction !== null}>
              <FileTextIcon data-icon="inline-start" />
              预览脱敏 MD
            </Button>
            <Button size="sm" variant="outline" onClick={() => void downloadFormat("docx")} disabled={busyAction !== null}>
              <DownloadIcon data-icon="inline-start" />
              Word (.docx)
            </Button>
            <Button size="sm" variant="outline" onClick={() => void downloadFormat("docx_zip")} disabled={busyAction !== null}>
              <FileArchiveIcon data-icon="inline-start" />
              一洞一 Word ZIP
            </Button>
            <Button size="sm" variant="outline" onClick={() => void downloadFormat("har")} disabled={busyAction !== null}>
              <FileCode2Icon data-icon="inline-start" />
              HAR 1.2
            </Button>
            <Button size="sm" variant="outline" onClick={() => void downloadFormat("raw")} disabled={busyAction !== null}>
              Raw HTTP
            </Button>
          </div>

          {exportedMd && (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-muted-foreground">脱敏 Markdown 预览</span>
                <CopyButton text={exportedMd} successMessage="已复制脱敏报告" />
              </div>
              <pre className="max-h-56 overflow-auto rounded-md bg-muted p-2.5 font-mono text-xs whitespace-pre-wrap">
                {exportedMd}
              </pre>
            </div>
          )}
        </CardContent>
      </Card>

      {/* 3. Report Versions */}
      <Card>
        <CardHeader>
          <CardTitle className="text-sm">报告版本历史 ({versions.length})</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 text-xs">
          {versions.length === 0 ? (
            <p className="text-muted-foreground">暂无保存或冻结的 SRC 交付版本。</p>
          ) : (
            versions.map((v) => (
              <div key={v.id} className="flex items-center justify-between rounded-md border px-2.5 py-2">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-1.5 font-medium">
                    <span>v{v.version_no}</span>
                    <Badge variant={v.state === "frozen" ? "default" : "secondary"}>{v.state}</Badge>
                    <code className="font-mono text-[11px]">{v.template_id}</code>
                  </div>
                  <p className="text-muted-foreground">
                    CVSS {v.cvss_score ? v.cvss_score.toFixed(1) : "—"} · {new Date(v.created_at).toLocaleString("zh-CN")}
                  </p>
                </div>
                <CopyButton text={v.content_md} successMessage={`已复制 v${v.version_no}`} />
              </div>
            ))
          )}
        </CardContent>
      </Card>

      {/* 4. Submissions & Platform Feedback Ledger */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm">
            <SendIcon className="size-4" />
            SRC 平台提交与复审反馈台账
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-xs">
          <div className="grid gap-2 sm:grid-cols-3">
            <Input value={subPlatform} onChange={(e) => setSubPlatform(e.target.value)} placeholder="平台名" className="h-8 text-xs" />
            <Input value={subTicket} onChange={(e) => setSubTicket(e.target.value)} placeholder="外部工单号" className="h-8 text-xs" />
            <div className="flex gap-1.5">
              <Select value={subStatus} onValueChange={setSubStatus}>
                <SelectTrigger className="h-8 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="submitted">已提交</SelectItem>
                  <SelectItem value="triaged">已确认</SelectItem>
                  <SelectItem value="duplicate">重复</SelectItem>
                  <SelectItem value="bounty_paid">已发奖金</SelectItem>
                </SelectContent>
              </Select>
              <Button size="sm" variant="outline" onClick={() => void submitRecord()} disabled={busyAction !== null}>
                登记
              </Button>
            </div>
          </div>

          <div className="flex gap-2 border-t pt-2">
            <Select value={fbCategory} onValueChange={setFbCategory}>
              <SelectTrigger className="h-8 w-36 shrink-0 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="need_more_info">需补充证据</SelectItem>
                <SelectItem value="severity_dispute">定级异议</SelectItem>
                <SelectItem value="accepted">审核通过</SelectItem>
                <SelectItem value="retest_request">复测请求</SelectItem>
              </SelectContent>
            </Select>
            <Input
              value={fbSummary}
              onChange={(e) => setFbSummary(e.target.value)}
              placeholder="记录审核员反馈或复测结论…"
              className="h-8 text-xs"
            />
            <Button size="sm" onClick={() => void submitFeedback()} disabled={busyAction !== null || !fbSummary.trim()}>
              记录
            </Button>
          </div>

          {feedback.length > 0 && (
            <div className="space-y-1.5">
              {feedback.map((f) => (
                <div key={f.id} className="rounded-md bg-muted/50 px-2.5 py-1.5">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-1.5">
                      <Badge variant="outline" className="text-[10px]">
                        {f.platform}
                      </Badge>
                      <Badge variant="secondary" className="text-[10px]">
                        {f.category}
                      </Badge>
                    </div>
                    <span className="text-[11px] text-muted-foreground">
                      {new Date(f.created_at).toLocaleString("zh-CN")}
                    </span>
                  </div>
                  <p className="mt-1">{f.summary}</p>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, ArrowUpRightIcon, BotIcon, FileTextIcon, Loader2Icon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { FindingAutoChat } from "@/components/finding-auto-chat";
import { FindingPythonPocCard } from "@/components/finding-python-poc-card";
import { FindingReproductionPanel } from "@/components/finding-reproduction-panel";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { FindingTrafficPanel } from "@/components/finding-traffic-panel";
import { FindingVerificationBadge, FindingVerificationCard } from "@/components/finding-verification-badge";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { srcWorkbenchApi } from "@/lib/src-workbench-api";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingStatus, FindingTrafficDetail, Severity } from "@/lib/types";

import { FindingLineageView } from "./lineage";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("zh-CN");
}

function usesStructuredReproduction(report: string) {
  return (
    /^##\s+(?:复现步骤|测试过程|复现过程)\s*$/im.test(report) && /^\s*(?:###\s*)?步骤\s*\d+[.、:：)）]/im.test(report)
  );
}

// FieldRow is one label/value line in the right-hand status panel.
function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 py-2.5">
      <span className="shrink-0 pt-0.5 text-xs text-muted-foreground">{label}</span>
      <div className="flex min-w-0 flex-col items-end gap-1 text-right text-sm">{children}</div>
    </div>
  );
}

function FindingDetailInner() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const contextTaskId = searchParams.get("context_task") ?? "";
  const backHref = contextTaskId ? `/function/tasks/detail?id=${contextTaskId}&tab=findings` : "/function/findings";
  const [finding, setFinding] = React.useState<Finding | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = React.useState("overview");
  const [reportGenerating, setReportGenerating] = React.useState(false);
  const [autoChatOpen, setAutoChatOpen] = React.useState(false);
  const [reportChatOpen, setReportChatOpen] = React.useState(false);
  const [trafficDetails, setTrafficDetails] = React.useState<FindingTrafficDetail[]>([]);
  const [cvssOpen, setCvssOpen] = React.useState(false);
  const [cvssVectorInput, setCvssVectorInput] = React.useState("");
  const [cweInput, setCweInput] = React.useState("");
  const [cvssSaving, setCvssSaving] = React.useState(false);
  const title = finding?.name || finding?.vulnclass || "未分类";

  const load = React.useCallback(() => {
    if (!id) {
      setLoaded(true);
      return;
    }
    api
      .getFinding(id, contextTaskId || undefined)
      .then((f) => {
        setFinding(f);
        if (f?.cvss_vector) setCvssVectorInput(f.cvss_vector);
        if (f?.cwe_id) setCweInput(f.cwe_id);
      })
      .catch(() => setFinding(null))
      .finally(() => setLoaded(true));
  }, [contextTaskId, id]);

  const submitCvss = React.useCallback(async () => {
    if (!finding || finding.inherited || cvssSaving) return;
    const vec = cvssVectorInput.trim() || "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";
    setCvssSaving(true);
    try {
      const res = await srcWorkbenchApi.evaluateFindingCVSS(finding.id, {
        vector: vec,
        cwe_id: cweInput.trim(),
        vulnclass: finding.vulnclass,
        status: finding.status,
      });
      toast.success(`CVSS 3.1 已计算并保存：${res.cvss.base_score.toFixed(1)} (${res.cvss.base_severity})`);
      setCvssOpen(false);
      load();
    } catch (e) {
      toast.error("CVSS 评分失败：" + (e as Error).message);
    } finally {
      setCvssSaving(false);
    }
  }, [cvssSaving, cvssVectorInput, cweInput, finding, load]);
  React.useEffect(() => {
    load();
  }, [load]);

  const changeSeverity = React.useCallback(
    async (next: Severity) => {
      if (!finding || finding.inherited || next === finding.severity) return;
      const prev = finding.severity;
      setFinding({ ...finding, severity: next });
      try {
        const updated = await api.setFindingSeverity(id, next);
        setFinding(updated);
        toast.success(`严重等级已改为「${statusMeta("severity", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, severity: prev } : cur));
        toast.error("更新失败：" + (e as Error).message);
      }
    },
    [finding, id],
  );

  const changeStatus = React.useCallback(
    async (next: FindingStatus) => {
      if (!finding || finding.inherited || next === finding.status) return;
      const prev = finding.status;
      setFinding({ ...finding, status: next });
      try {
        const updated = await api.setFindingStatus(id, next);
        setFinding(updated);
        toast.success(`处理状态已改为「${statusMeta("finding", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, status: prev } : cur));
        toast.error("更新失败：" + (e as Error).message);
      }
    },
    [finding, id],
  );

  const generateReport = React.useCallback(async () => {
    if (!finding || finding.inherited || reportGenerating) return;
    setReportGenerating(true);
    try {
      await api.generateFindingReport(id);
      toast.success("已提交生成请求，报告 Agent 将补全步骤与详细报告");
      // The reporter runs asynchronously. Refresh once after it has had a
      // chance to persist the report, while keeping the button available if
      // the run is delayed or interrupted.
      window.setTimeout(() => void load(), 2000);
    } catch (e) {
      toast.error("提交生成请求失败：" + (e as Error).message);
    } finally {
      setReportGenerating(false);
    }
  }, [finding, id, load, reportGenerating]);

  if (!finding) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? `未找到发现 ${id}` : "加载中…"}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href={backHref}>
              <ArrowLeftIcon /> 返回发现列表
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const structuredReproduction = usesStructuredReproduction(finding.report || "");

  return (
    <>
      <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Sticky header */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex flex-wrap items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href={backHref}>
              <ArrowLeftIcon />
            </Link>
          </Button>
          <ShieldAlertIcon className="size-4 text-muted-foreground" />
          {finding.case_id ? (
            <Button asChild variant="outline" size="sm">
              <Link
                href={`/function/findings/case?id=${finding.case_id}${contextTaskId ? `&context_task=${contextTaskId}` : ""}`}
              >
                所属漏洞文件夹
              </Link>
            </Button>
          ) : null}
          <h1 className="max-w-md truncate text-sm font-semibold" title={title}>
            {title}
          </h1>
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">#{finding.id}</code>
          <Separator orientation="vertical" className="mx-1 h-4" />
          <StatusBadge domain="severity" value={finding.severity} dot />
          {finding.cvss_score != null ? (
            <Badge variant="outline" className="font-mono text-xs tabular-nums" title={finding.cvss_vector || undefined}>
              CVSS {finding.cvss_score.toFixed(1)}
            </Badge>
          ) : null}
          <StatusBadge domain="finding" value={finding.status} dot />
          <FindingVerificationBadge verification={finding.verification} />
          <Button variant="outline" size="sm" onClick={() => setAutoChatOpen(true)} title="在当前页面打开 Auto Agent 对话">
            <BotIcon data-icon="inline-start" />
            询问 Auto Agent
          </Button>
          {!finding.inherited ? (
            <Button variant="outline" size="sm" onClick={() => setReportChatOpen(true)} title="打开当前漏洞报告撰写对话">
              <FileTextIcon data-icon="inline-start" />
              调整报告
            </Button>
          ) : null}
          {finding.inherited && finding.source_task_id && (
            <Badge variant="outline">来源任务 #{finding.source_task_id} · 只读</Badge>
          )}
        </div>
        <TabsList>
          <TabsTrigger value="overview">概览</TabsTrigger>
          <TabsTrigger value="lineage">链路图</TabsTrigger>
        </TabsList>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        {/* 概览：左（摘要 + 证据）/ 右（状态区） */}
        <TabsContent value="overview" className="mt-0">
          <div className="grid gap-4 lg:grid-cols-3">
            {/* 左栏 */}
            <div className="flex flex-col gap-4 lg:col-span-2">
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">摘要</CardTitle>
                </CardHeader>
                <CardContent>
                  <p className="text-sm leading-relaxed whitespace-pre-wrap">{finding.summary || "（无摘要）"}</p>
                </CardContent>
              </Card>
              <FindingVerificationCard
                verification={finding.verification}
                contextTaskId={contextTaskId || undefined}
              />
              {structuredReproduction ? (
                <FindingReproductionPanel finding={finding} contextTask={contextTaskId || undefined} />
              ) : (
                <>
                  <Card>
                    <CardHeader>
                      <CardTitle className="text-sm">证据 / PoC</CardTitle>
                    </CardHeader>
                    <CardContent>
                      {finding.evidence ? (
                        <pre className="max-h-[46vh] overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                          {finding.evidence}
                        </pre>
                      ) : (
                        <p className="text-sm text-muted-foreground">（无证据）</p>
                      )}
                    </CardContent>
                  </Card>
                  <FindingTrafficPanel
                    key={`traffic:${id}`}
                    findingId={id}
                    contextTask={contextTaskId || undefined}
                    readOnly={finding.inherited}
                    onChanged={load}
                    onDetailsChange={setTrafficDetails}
                  />
                  <FindingPythonPocCard
                    findingId={finding.id}
                    findingTitle={title}
                    report={finding.report ?? ""}
                    trafficDetails={trafficDetails}
                  />
                  <Card>
                    <CardHeader className="flex-row items-center justify-between">
                      <CardTitle className="text-sm">详细报告</CardTitle>
                      <div className="flex flex-wrap items-center justify-end gap-2">
                        {finding.report && <CopyButton text={finding.report} successMessage="已复制详细报告" />}
                        {!finding.inherited ? (
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => void generateReport()}
                            disabled={reportGenerating}
                            title="由报告撰写 Agent 生成，不使用 Auto Agent"
                          >
                            {reportGenerating ? (
                              <Loader2Icon data-icon="inline-start" className="animate-spin" />
                            ) : (
                              <FileTextIcon data-icon="inline-start" />
                            )}
                            {finding.report ? "重新生成步骤与报告" : "生成步骤与报告"}
                          </Button>
                        ) : null}
                      </div>
                    </CardHeader>
                    <CardContent>
                      {finding.report_stale ? (
                        <Alert>
                          <AlertDescription>流量证据已变更，详细报告待更新。</AlertDescription>
                        </Alert>
                      ) : null}
                      {finding.report ? (
                        <Markdown text={finding.report} />
                      ) : (
                        <p className="text-sm text-muted-foreground">暂无详细报告。</p>
                      )}
                    </CardContent>
                  </Card>
                </>
              )}
            </div>

            {/* 右栏：状态区 */}
            <div className="flex min-w-0 flex-col gap-4 lg:sticky lg:top-24 lg:self-start">
              <Card className="h-fit">
                <CardHeader>
                  <CardTitle className="text-sm">状态</CardTitle>
                </CardHeader>
                <CardContent className="divide-y">
                  {/* 漏洞 ID */}
                  <FieldRow label="漏洞 ID">
                    <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                      #{finding.id}
                    </code>
                  </FieldRow>

                  {/* 严重等级 */}
                  <FieldRow label="严重等级">
                    {finding.inherited ? (
                      <StatusBadge domain="severity" value={finding.severity} dot />
                    ) : (
                      <Select value={finding.severity} onValueChange={(v) => changeSeverity(v as Severity)}>
                        <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                          <StatusBadge domain="severity" value={finding.severity} dot />
                        </SelectTrigger>
                        <SelectContent position="popper" align="end">
                          <SelectGroup>
                            {SEVERITIES.map((sv) => (
                              <SelectItem key={sv} value={sv}>
                                {statusMeta("severity", sv).label}
                              </SelectItem>
                            ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    )}
                  </FieldRow>

                  {/* CVSS 3.1 评分 */}
                  <FieldRow label="CVSS 3.1">
                    <div className="flex flex-col items-end gap-1.5">
                      <div className="flex flex-wrap items-center justify-end gap-1.5">
                        {finding.cvss_score != null ? (
                          <Badge variant="secondary" className="font-mono text-xs tabular-nums">
                            {finding.cvss_score.toFixed(1)}
                          </Badge>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                        {finding.cwe_id ? (
                          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">{finding.cwe_id}</code>
                        ) : null}
                        {!finding.inherited ? (
                          <Button
                            variant="ghost"
                            size="sm"
                            className="h-6 px-1.5 text-xs text-muted-foreground"
                            onClick={() => setCvssOpen((v) => !v)}
                          >
                            {cvssOpen ? "收起" : finding.cvss_score != null ? "重算" : "评分"}
                          </Button>
                        ) : null}
                      </div>
                      {finding.cvss_vector ? (
                        <div className="flex max-w-[16rem] items-center gap-1">
                          <code
                            className="truncate rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground"
                            title={finding.cvss_vector}
                          >
                            {finding.cvss_vector}
                          </code>
                          <CopyButton text={finding.cvss_vector} successMessage="已复制 CVSS 向量" />
                        </div>
                      ) : null}
                      {cvssOpen && !finding.inherited ? (
                        <div className="mt-1 flex w-60 flex-col gap-1.5 rounded-md border bg-muted/30 p-2 text-left">
                          <Input
                            value={cvssVectorInput}
                            onChange={(e) => setCvssVectorInput(e.target.value)}
                            placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
                            className="h-7 font-mono text-[11px]"
                          />
                          <div className="flex items-center gap-1.5">
                            <Input
                              value={cweInput}
                              onChange={(e) => setCweInput(e.target.value)}
                              placeholder="CWE-639 (可选)"
                              className="h-7 font-mono text-[11px]"
                            />
                            <Button
                              size="sm"
                              className="h-7 shrink-0 px-2.5 text-xs"
                              disabled={cvssSaving}
                              onClick={() => void submitCvss()}
                            >
                              {cvssSaving ? "计算中…" : "保存"}
                            </Button>
                          </div>
                        </div>
                      ) : null}
                    </div>
                  </FieldRow>

                  {/* 处理状态 */}
                  <FieldRow label="处理状态">
                    {finding.inherited ? (
                      <StatusBadge domain="finding" value={finding.status} dot />
                    ) : (
                      <Select value={finding.status} onValueChange={(v) => changeStatus(v as FindingStatus)}>
                        <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                          <StatusBadge domain="finding" value={finding.status} dot />
                        </SelectTrigger>
                        <SelectContent position="popper" align="end">
                          <SelectGroup>
                            {FINDING_STATUSES.map((st) => (
                              <SelectItem key={st} value={st}>
                                {statusMeta("finding", st).label}
                              </SelectItem>
                            ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    )}
                  </FieldRow>

                  {/* 漏洞类型 */}
                  <FieldRow label="漏洞类型">
                    {finding.vulnclass ? (
                      <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{finding.vulnclass}</code>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </FieldRow>

                  {/* 涉及资产 */}
                  <FieldRow label="涉及资产">
                    {finding.assets && finding.assets.length > 0 ? (
                      <div className="flex flex-wrap justify-end gap-1">
                        {finding.assets.map((a) => (
                          <code
                            key={a.id}
                            className="max-w-[16rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                            title={`${a.type} · ${a.label}`}
                          >
                            {a.label}
                          </code>
                        ))}
                      </div>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </FieldRow>

                  {/* 所属任务 */}
                  <FieldRow label="所属任务">
                    {finding.task_id ? (
                      <Link
                        href={`/function/tasks/detail?id=${finding.task_id}`}
                        className="inline-flex max-w-[16rem] items-center gap-1 text-primary hover:underline"
                        title={finding.task_description}
                      >
                        <span className="truncate">{finding.task_description || `#${finding.task_id}`}</span>
                        <ArrowUpRightIcon className="size-3 shrink-0" />
                      </Link>
                    ) : (
                      <span className="text-muted-foreground">—（任务已删除）</span>
                    )}
                  </FieldRow>

                  {/* 发现时间 */}
                  <FieldRow label="发现时间">
                    <span className="tabular-nums">{fmtTime(finding.ts)}</span>
                  </FieldRow>
                </CardContent>
              </Card>
              <FindingRetestPanel
                key={`retest:${id}`}
                findingId={id}
                readOnly={finding.inherited}
                onCompleted={load}
              />
            </div>
          </div>
        </TabsContent>

        {/* 链路图：从任务初始节点回溯到本漏洞节点的攻击链路 */}
        <TabsContent value="lineage" className="mt-0">
          <FindingLineageView findingId={finding.id} />
        </TabsContent>
      </div>
      </Tabs>
      <FindingAutoChat
        findingId={finding.id}
        findingTitle={title}
        open={autoChatOpen}
        onOpenChange={setAutoChatOpen}
      />
      <FindingAutoChat
        findingId={finding.id}
        findingTitle={title}
        agentKey="reporter"
        agentLabel="报告撰写 Agent"
        promptPlaceholder="描述要如何调整漏洞报告…"
        modal
        initialConversationId={finding.report_conversation_id}
        open={reportChatOpen}
        onOpenChange={setReportChatOpen}
      />
    </>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingDetailInner />
    </React.Suspense>
  );
}

"use client";

import Link from "next/link";

import { CheckCircle2Icon, CopyIcon, HelpCircleIcon, Link2Icon, ShieldCheckIcon, XCircleIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { FindingVerification } from "@/lib/types";
import { cn } from "@/lib/utils";

function verdictMeta(verdict: string) {
  switch (verdict) {
    case "confirmed":
      return {
        label: "自动确认",
        badgeClass:
          "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-300",
        Icon: CheckCircle2Icon,
      };
    case "false_positive":
      return {
        label: "自动判误报",
        badgeClass:
          "border-rose-200 bg-rose-50 text-rose-700 dark:border-rose-900 dark:bg-rose-950/40 dark:text-rose-300",
        Icon: XCircleIcon,
      };
    case "duplicate":
      return {
        label: "自动判重复",
        badgeClass:
          "border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-300",
        Icon: CopyIcon,
      };
    default:
      return {
        label: "复核待定",
        badgeClass:
          "border-slate-200 bg-slate-100 text-slate-700 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-300",
        Icon: HelpCircleIcon,
      };
  }
}

function stageLabel(stage?: string): { short: string; full: string } {
  switch (stage) {
    case "deterministic_dedup":
      return { short: "Stage1 去重", full: "Stage 1 · 同源端点确定性去重（0 Token）" };
    case "deterministic_poc":
      return { short: "Stage1 验证", full: "Stage 1 · 确定性 PoC 校验（0 Token）" };
    case "adversarial_llm":
      return { short: "Stage2 对抗", full: "Stage 2 · 有界对抗证伪复核" };
    default: {
      const fallback = stage?.trim() ? stage.trim() : "";
      return { short: fallback, full: fallback || "自动复核" };
    }
  }
}

function fmtVerifiedAt(ts?: string): string {
  if (!ts) return "";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString("zh-CN");
}

export function FindingVerificationBadge({
  verification,
  className,
}: {
  verification?: FindingVerification;
  className?: string;
}) {
  if (!verification?.verdict) return null;
  const meta = verdictMeta(verification.verdict);
  const stage = stageLabel(verification.stage);
  const Icon = meta.Icon;
  const titleParts = [stage.full, verification.reason].filter(Boolean);
  return (
    <Badge
      variant="outline"
      className={cn("inline-flex shrink-0 items-center gap-1 whitespace-nowrap", meta.badgeClass, className)}
      title={titleParts.join(" — ")}
    >
      <Icon className="size-3 shrink-0" />
      <span>
        {meta.label}
        {stage.short ? ` · ${stage.short}` : ""}
      </span>
    </Badge>
  );
}

export function FindingVerificationSummary({
  verification,
  contextTaskId,
}: {
  verification?: FindingVerification;
  contextTaskId?: string;
}) {
  if (!verification?.verdict) return null;
  const stage = stageLabel(verification.stage);
  const dupHref = verification.duplicate_of_finding_id
    ? `/function/findings/detail?id=${verification.duplicate_of_finding_id}${contextTaskId ? `&context_task=${contextTaskId}` : ""}`
    : "";

  return (
    <div className="mb-3 rounded-md border bg-background/80 px-3 py-2 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <FindingVerificationBadge verification={verification} />
        <span className="text-muted-foreground">{stage.full}</span>
        {verification.primitive && verification.primitive !== "none" ? (
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">原语：{verification.primitive}</code>
        ) : null}
        {dupHref ? (
          <Link href={dupHref} className="inline-flex items-center gap-1 text-primary hover:underline">
            <Link2Icon className="size-3" />
            重复于 #{verification.duplicate_of_finding_id}
          </Link>
        ) : null}
        {verification.verified_at ? (
          <span className="ml-auto text-muted-foreground tabular-nums">{fmtVerifiedAt(verification.verified_at)}</span>
        ) : null}
      </div>
      {verification.reason ? (
        <p className="mt-1.5 leading-relaxed text-foreground whitespace-pre-wrap">{verification.reason}</p>
      ) : null}
      {verification.chain_opportunity ? (
        <p className="mt-1.5 rounded bg-emerald-500/10 px-2 py-1 leading-relaxed text-emerald-700 dark:text-emerald-300">
          组合利用线索：{verification.chain_opportunity}
        </p>
      ) : null}
    </div>
  );
}

export function FindingVerificationCard({
  verification,
  contextTaskId,
}: {
  verification?: FindingVerification;
  contextTaskId?: string;
}) {
  if (!verification?.verdict) return null;
  const stage = stageLabel(verification.stage);
  const dupHref = verification.duplicate_of_finding_id
    ? `/function/findings/detail?id=${verification.duplicate_of_finding_id}${contextTaskId ? `&context_task=${contextTaskId}` : ""}`
    : "";

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between gap-2 pb-2">
        <CardTitle className="flex items-center gap-2 text-sm">
          <ShieldCheckIcon className="size-4 text-muted-foreground" />
          自动复核结论（Finding Verifier）
        </CardTitle>
        <FindingVerificationBadge verification={verification} />
      </CardHeader>
      <CardContent className="flex flex-col gap-2 text-sm">
        <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
          <span>复核路径：{stage.full}</span>
          {verification.primitive && verification.primitive !== "none" ? (
            <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-foreground">
              提取原语：{verification.primitive}
            </code>
          ) : null}
          {dupHref ? (
            <Link href={dupHref} className="inline-flex items-center gap-1 text-primary hover:underline">
              <Link2Icon className="size-3" />
              指向已有漏洞 #{verification.duplicate_of_finding_id}
            </Link>
          ) : null}
          {verification.verified_at ? (
            <span className="ml-auto tabular-nums">{fmtVerifiedAt(verification.verified_at)}</span>
          ) : null}
        </div>
        {verification.reason ? <p className="leading-relaxed whitespace-pre-wrap">{verification.reason}</p> : null}
        {verification.chain_opportunity ? (
          <div className="rounded-md border border-emerald-200 bg-emerald-50/70 px-3 py-2 text-xs leading-relaxed text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-200">
            <span className="font-medium">可组合利用线索（已通知 Planner）：</span>
            {verification.chain_opportunity}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  ArrowUpRightIcon,
  BugIcon,
  ClockIcon,
  CpuIcon,
  HardDriveIcon,
  MemoryStickIcon,
  NetworkIcon,
  ShieldCheckIcon,
  TargetIcon,
  ZapIcon,
} from "lucide-react";
import { Bar, BarChart, CartesianGrid, Tooltip as RechartsTooltip, XAxis, YAxis } from "recharts";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { Progress } from "@/components/ui/progress";
import { api } from "@/lib/api";
import type {
  Activity,
  Agent,
  ConvTokenSummary,
  Finding,
  InterceptPending,
  LLMProfile,
  MCPServer,
  Settings,
  SkillItem,
  Stats,
  Task,
  TokenTotal,
  Tool,
  TrafficExchange,
  UsageStats,
  SystemMetrics,
} from "@/lib/types";
import { cn } from "@/lib/utils";

// ── chart constants ───────────────────────────────────────────────────────────

const dailyTrendConfig = {
  input: { label: "输入", color: "var(--chart-1)" },
  output: { label: "输出", color: "var(--chart-2)" },
  cacheRead: { label: "缓存读", color: "#0f766e" },
} satisfies ChartConfig;

// ── helpers ──────────────────────────────────────────────────────────────────

function fmtRel(ts?: string | number): string {
  if (!ts) return "—";
  const ms = Date.now() - (typeof ts === "number" ? ts * 1000 : Date.parse(ts as string));
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s 前`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m 前`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h 前`;
  return `${Math.floor(h / 24)}d 前`;
}

function fmtTokens(n: number): string {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1) + "M";
  if (n >= 1000) return (n / 1000).toFixed(1) + "k";
  return String(n);
}

const ASSET_TYPE_LABELS: Record<string, string> = {
  root_domain: "根域名",
  ip: "IP",
  subdomain: "子域名",
  app: "应用",
  service: "服务",
  endpoint: "端点",
};

const ASSET_COLORS: Record<string, string> = {
  root_domain: "bg-zinc-900 dark:bg-zinc-200",
  ip: "bg-[#c84b31] dark:bg-[#e05a3e]",
  subdomain: "bg-zinc-600 dark:bg-zinc-400",
  app: "bg-amber-600 dark:bg-amber-400",
  service: "bg-teal-700 dark:bg-teal-400",
  endpoint: "bg-stone-500 dark:bg-stone-400",
};

function statusColor(code: number): string {
  if (code < 300) return "text-emerald-700 dark:text-emerald-400";
  if (code < 400) return "text-sky-700 dark:text-sky-400";
  if (code < 500) return "text-amber-700 dark:text-amber-400";
  return "text-red-700 dark:text-red-400";
}

function statusBg(code: number): string {
  if (code < 300) return "bg-emerald-600 dark:bg-emerald-500";
  if (code < 400) return "bg-sky-600 dark:bg-sky-500";
  if (code < 500) return "bg-amber-600 dark:bg-amber-500";
  return "bg-red-600 dark:bg-red-500";
}

function SystemResourceStatus({ metrics }: { metrics: SystemMetrics | null }) {
  if (!metrics) return null;
  if (!metrics.supported) {
    return (
      <div className="text-xs text-muted-foreground sm:ml-auto" role="status">
        资源监控：当前环境暂不支持
      </div>
    );
  }
  const items = [
    [CpuIcon, "CPU", metrics.cpu.percent],
    [MemoryStickIcon, "内存", metrics.memory.percent],
    [HardDriveIcon, "磁盘", metrics.data_disk.percent],
  ] as const;
  return (
    <div
      className="grid w-full grid-cols-3 gap-3 text-xs text-muted-foreground sm:ml-auto sm:flex sm:w-auto sm:items-center sm:justify-end sm:gap-4"
      role="status"
      aria-live="polite"
    >
      <span className="hidden shrink-0 font-medium md:inline">容器资源</span>
      {items.map(([Icon, label, value]) => (
        <div key={label} className="min-w-0 sm:w-24" title={`${label} ${value.toFixed(1)}%`}>
          <div className="mb-1 flex items-center justify-between gap-1 text-xs">
            <span className="inline-flex items-center gap-1">
              <Icon className="size-3.5 shrink-0" aria-hidden="true" />
              {label}
            </span>
            <span className="tabular-nums">{value.toFixed(1)}%</span>
          </div>
          <Progress
            value={value}
            className="h-1.5 bg-muted [&_[data-slot=progress-indicator]]:bg-foreground/70"
          />
        </div>
      ))}
    </div>
  );
}

// ── sub-components ────────────────────────────────────────────────────────────

function LiveDot({ className }: { className?: string }) {
  return <span className={cn("inline-block size-1.5 shrink-0 animate-pulse rounded-full bg-emerald-600 dark:bg-emerald-400", className)} />;
}

function SectionTitle({
  icon: Icon,
  children,
  sub,
}: {
  icon: React.ElementType;
  children: React.ReactNode;
  sub?: React.ReactNode;
}) {
  return (
    <div className="mb-3 flex items-center justify-between gap-2">
      <div className="flex items-center gap-2 text-sm font-medium text-foreground">
        <Icon className="size-4 shrink-0 text-muted-foreground" />
        {children}
      </div>
      {sub && <span className="text-xs text-muted-foreground tabular-nums">{sub}</span>}
    </div>
  );
}

// ── page ─────────────────────────────────────────────────────────────────────

export default function DashboardPage() {
  // data state
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [stats, setStats] = React.useState<Stats | null>(null);
  const [settings, setSettings] = React.useState<Settings | null>(null);
  const [pending, setPending] = React.useState<InterceptPending[]>([]);
  const [activity, setActivity] = React.useState<Activity[]>([]);
  const [tokens, setTokens] = React.useState<TokenTotal | null>(null);
  const [convTokens, setConvTokens] = React.useState<ConvTokenSummary[]>([]);
  const [usageStats, setUsageStats] = React.useState<UsageStats | null>(null);
  const [assetCounts, setAssetCounts] = React.useState<Record<string, number>>({});
  const [traffic, setTraffic] = React.useState<TrafficExchange[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [mcpServers, setMcpServers] = React.useState<MCPServer[]>([]);
  const [skills, setSkills] = React.useState<SkillItem[]>([]);
  const [tools, setTools] = React.useState<Tool[]>([]);
  const [llmProfiles, setLLMProfiles] = React.useState<LLMProfile[]>([]);
  const [systemMetrics, setSystemMetrics] = React.useState<SystemMetrics | null>(null);

  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const next = await api.systemMetrics();
        if (alive) setSystemMetrics(next);
      } catch {
        /* retry on the next interval */
      }
    };
    void load();
    const timer = setInterval(load, 5000);
    return () => { alive = false; clearInterval(timer); };
  }, []);

  // The task list is the most expensive dashboard source. Poll it independently
  // so a large history cannot hold back every other dashboard panel.
  React.useEffect(() => {
    let alive = true;
    let loading = false;
    let signature = "";
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const tr = await api.tasks();
        if (!alive) return;
        const nextSignature = JSON.stringify(tr.tasks);
        if (nextSignature !== signature) {
          signature = nextSignature;
          setTasks(tr.tasks);
        }
      } catch {
        /* transient errors — next poll retries */
      } finally {
        loading = false;
      }
    };
    void load();
    const t = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  // The remaining fast sources stay batched so one poll causes a single render.
  React.useEffect(() => {
    let alive = true;
    let loading = false;
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const [findings, stats, settings, pending, activity, tokens, conversationTokens] = await Promise.all([
          api.findings(),
          api.stats(),
          api.settings(),
          api.interceptPending(),
          api.activity(undefined, { limit: 30 }),
          api.tokenStats(),
          api.conversationTokens(),
        ]);
        if (!alive) return;
        setFindings(findings);
        setStats(stats);
        setSettings(settings);
        setPending(pending);
        setActivity(activity.items);
        setTokens(tokens.total ?? null);
        setConvTokens(conversationTokens);
      } catch {
        // Preserve stale data and retry on the next interval.
      } finally {
        loading = false;
      }
    };
    void load();
    const timer = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  // slow poll: traffic, assets, system-static (every 15s)
  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const [traf, counts, agentList, mcpList, skillList, toolList, profileList, usage] = await Promise.all([
          api.traffic(0, 50),
          api.assetCounts(),
          api.agents(),
          api.mcpServers(),
          api.skills(),
          api.tools(),
          api.llmProfiles(),
          api.usageStats(365),
        ]);
        if (!alive) return;
        setTraffic(traf.exchanges ?? []);
        setAssetCounts(counts ?? {});
        setAgents(agentList);
        setMcpServers(mcpList);
        setSkills(skillList);
        setTools(toolList);
        setLLMProfiles(profileList);
        setUsageStats(usage);
      } catch {
        /* transient errors */
      }
    };
    void load();
    const t = setInterval(load, 15000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  // ── derived ───────────────────────────────────────────────────────────────

  const tasksByStatus = React.useMemo(() => {
    const m: Record<string, number> = {};
    for (const t of tasks) m[t.status] = (m[t.status] ?? 0) + 1;
    return m;
  }, [tasks]);

  const findingsBySev = React.useMemo(() => {
    const m = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) {
      if (f.severity in m) m[f.severity as keyof typeof m]++;
    }
    return m;
  }, [findings]);

  const sortedTasks = React.useMemo(
    () =>
      [...tasks]
        .sort((a, b) => (b.last_activity_unix ?? b.created_unix ?? 0) - (a.last_activity_unix ?? a.created_unix ?? 0))
        .slice(0, 5),
    [tasks],
  );

  const recentFindings = React.useMemo(
    () => [...findings].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, 8),
    [findings],
  );

  const recentActivity = React.useMemo(
    () =>
      [...activity]
        .filter((a) => a.kind !== "usage")
        .sort((a, b) => b.seq - a.seq)
        .slice(0, 6),
    [activity],
  );

  const totalAssets = React.useMemo(() => Object.values(assetCounts).reduce((a, b) => a + b, 0), [assetCounts]);

  // asset type breakdown
  const assetByType = React.useMemo(() => {
    return Object.entries(assetCounts)
      .filter(([, n]) => n > 0)
      .sort(([, a], [, b]) => b - a)
      .slice(0, 8);
  }, [assetCounts]);

  const assetMax = assetByType[0]?.[1] ?? 1;

  // traffic status code breakdown
  const trafficByCodes = React.useMemo(() => {
    const m: Record<number, number> = {};
    for (const e of traffic) {
      const bucket = Math.floor(e.status / 100) * 100;
      m[bucket] = (m[bucket] ?? 0) + 1;
    }
    return Object.entries(m)
      .sort(([a], [b]) => Number(a) - Number(b))
      .map(([code, n]) => ({ code: Number(code), n }));
  }, [traffic]);

  const trafficMax = Math.max(...trafficByCodes.map((x) => x.n), 1);
  const recentTraffic = [...traffic].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, 5);

  // system
  const activeProfile = llmProfiles.find((p) => p.is_default);
  const enabledTools = tools.filter((t) => t.enabled);
  const pendingCount = pending.length;

  // ── token stats per LLM profile ──────────────────────────────────────────
  // tasks whose llm_profile_id is null/undefined used the active default profile
  const defaultProfileId = activeProfile ? Number(activeProfile.id) : null;

  // 数据源开关：旧版 = activity（task.tokens + 会话），新版 = llm_usage 计量账本。
  const [tokenVersion, setTokenVersion] = React.useState<"old" | "new">("old");
  // selected profile tab: "all" = 全部; number = specific profile id
  const [tokenTab, setTokenTab] = React.useState<number | null | "all">("all");
  // day range for the daily bar chart
  const [tokenDays, setTokenDays] = React.useState<7 | 30 | 90 | 180 | 365>(30);

  // profile 名 → id，用于把 llm_usage 的 profile_name 映射到现有 profile 分栏。
  const profileIdByName = React.useMemo(() => {
    const m = new Map<string, number>();
    for (const p of llmProfiles) m.set(p.name, Number(p.id));
    return m;
  }, [llmProfiles]);

  type Bucket = { input: number; output: number; cacheRead: number; cacheWrite: number; taskCount: number };

  // 旧版：按 profile 归桶（来自 activity 的 task.tokens + 会话用量）。
  const tokenByProfileOld = React.useMemo<Map<number | null, Bucket>>(() => {
    const m = new Map<number | null, Bucket>();
    const fold = (key: number | null, inp: number, out: number, cr: number, cw: number, addTask: boolean) => {
      const prev = m.get(key) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
      m.set(key, {
        input: prev.input + inp,
        output: prev.output + out,
        cacheRead: prev.cacheRead + cr,
        cacheWrite: prev.cacheWrite + cw,
        taskCount: prev.taskCount + (addTask ? 1 : 0),
      });
    };
    for (const t of tasks) {
      fold(
        t.llm_profile_id ?? defaultProfileId,
        t.tokens?.input_tokens ?? 0,
        t.tokens?.output_tokens ?? 0,
        t.tokens?.cache_read_tokens ?? 0,
        t.tokens?.cache_write_tokens ?? 0,
        true,
      );
    }
    for (const c of convTokens) {
      fold(
        c.llm_profile_id ?? defaultProfileId,
        c.input_tokens,
        c.output_tokens,
        c.cache_read_tokens,
        c.cache_write_tokens,
        false,
      );
    }
    return m;
  }, [tasks, convTokens, defaultProfileId]);

  // 新版：按 profile 归桶（来自 llm_usage 全局聚合，逐次调用精确）。
  const tokenByProfileNew = React.useMemo<Map<number | null, Bucket>>(() => {
    const m = new Map<number | null, Bucket>();
    for (const p of usageStats?.by_profile ?? []) {
      // 未匹配到现有 profile（改名/删除/空名）→ 落到默认桶，仍计入「全部」。
      const key = profileIdByName.get(p.profile_name) ?? defaultProfileId;
      const prev = m.get(key) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
      m.set(key, {
        input: prev.input + p.input_tokens,
        output: prev.output + p.output_tokens,
        cacheRead: prev.cacheRead + p.cache_read_tokens,
        cacheWrite: prev.cacheWrite + p.cache_write_tokens,
        taskCount: prev.taskCount + p.tasks,
      });
    }
    return m;
  }, [usageStats, profileIdByName, defaultProfileId]);

  const tokenByProfile = tokenVersion === "new" ? tokenByProfileNew : tokenByProfileOld;

  const displayedTokens = React.useMemo(() => {
    if (tokenTab === "all") {
      let input = 0,
        output = 0,
        cacheRead = 0,
        cacheWrite = 0,
        taskCount = 0;
      for (const v of tokenByProfile.values()) {
        input += v.input;
        output += v.output;
        cacheRead += v.cacheRead;
        cacheWrite += v.cacheWrite;
        taskCount += v.taskCount;
      }
      return { input, output, cacheRead, cacheWrite, taskCount };
    }
    const v = tokenByProfile.get(tokenTab as number | null);
    return v
      ? { input: v.input, output: v.output, cacheRead: v.cacheRead, cacheWrite: v.cacheWrite, taskCount: v.taskCount }
      : { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
  }, [tokenTab, tokenByProfile]);

  // 旧版每日：把任务/会话的总量按其创建日期归桶（近似，非真实每日消耗）。
  const dailyTokenDataOld = React.useMemo(() => {
    const now = new Date();
    now.setDate(now.getDate() - tokenDays);
    const cutoff = now.toISOString().slice(0, 10);
    const m = new Map<string, { input: number; output: number; cacheRead: number }>();
    const fold = (date: string, inp: number, out: number, cr: number) => {
      if (date < cutoff) return;
      const prev = m.get(date) ?? { input: 0, output: 0, cacheRead: 0 };
      m.set(date, { input: prev.input + inp, output: prev.output + out, cacheRead: prev.cacheRead + cr });
    };
    for (const t of tasks) {
      if (tokenTab !== "all" && (t.llm_profile_id ?? defaultProfileId) !== tokenTab) continue;
      fold(
        t.created_at.slice(0, 10),
        t.tokens?.input_tokens ?? 0,
        t.tokens?.output_tokens ?? 0,
        t.tokens?.cache_read_tokens ?? 0,
      );
    }
    for (const c of convTokens) {
      if (tokenTab !== "all" && (c.llm_profile_id ?? defaultProfileId) !== tokenTab) continue;
      fold(c.created_at.slice(0, 10), c.input_tokens, c.output_tokens, c.cache_read_tokens);
    }
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, v]) => ({ date: date.slice(5), ...v }));
  }, [tasks, convTokens, tokenDays, tokenTab, defaultProfileId]);

  // 新版每日：来自 llm_usage 的真实每日消耗（ts 是实际调用时刻）。
  const dailyTokenDataNew = React.useMemo(() => {
    const now = new Date();
    now.setDate(now.getDate() - tokenDays);
    const cutoff = now.toISOString().slice(0, 10);
    const m = new Map<string, { input: number; output: number; cacheRead: number }>();
    for (const d of usageStats?.daily ?? []) {
      if (d.date < cutoff) continue;
      if (tokenTab !== "all" && (profileIdByName.get(d.profile_name) ?? defaultProfileId) !== tokenTab) continue;
      const prev = m.get(d.date) ?? { input: 0, output: 0, cacheRead: 0 };
      m.set(d.date, {
        input: prev.input + d.input_tokens,
        output: prev.output + d.output_tokens,
        cacheRead: prev.cacheRead + d.cache_read_tokens,
      });
    }
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, v]) => ({ date: date.slice(5), ...v }));
  }, [usageStats, tokenDays, tokenTab, profileIdByName, defaultProfileId]);

  const dailyTokenData = tokenVersion === "new" ? dailyTokenDataNew : dailyTokenDataOld;

  // activity kind label
  function kindLabel(a: Activity): string {
    if (a.kind === "tool_use") return a.tool ?? "tool_use";
    if (a.kind === "tool_result") return "tool_result";
    return a.kind;
  }

  function workerBg(w: string): string {
    if (w === "planner") return "bg-[#c84b31]/10 text-[#a83b24] border-[#c84b31]/25 dark:text-[#e87860]";
    if (w === "mainagent") return "bg-zinc-900/10 text-zinc-800 border-zinc-900/20 dark:bg-zinc-100/10 dark:text-zinc-200 dark:border-zinc-100/20";
    return "bg-muted text-foreground/80 border-border";
  }

  // ── render ────────────────────────────────────────────────────────────────

  return (
    <div className="flex flex-1 flex-col gap-6 pb-6">
      {/* ── Header ── */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">总览</h1>
          <p className="mt-0.5 text-xs text-muted-foreground">系统全局态势 · 实时刷新</p>
        </div>
        <SystemResourceStatus metrics={systemMetrics} />
      </div>

      {/* ── Row 1: 主次分明的态势总览（无落单空洞） ── */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* 主视觉焦点卡：任务与确认发现双核态势 */}
        <Card className="py-0 lg:col-span-5">
          <div className="grid h-full grid-cols-2 divide-x divide-border/80">
            <div className="flex flex-col justify-between gap-2 p-4">
              <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <TargetIcon className="size-3.5 shrink-0" />
                <span>活跃任务</span>
              </div>
              <div className="flex items-baseline gap-1.5">
                <span className="text-3xl font-semibold tracking-tight tabular-nums">
                  {tasksByStatus.running ?? 0}
                </span>
                <span className="text-xs text-muted-foreground tabular-nums">/ {tasks.length}</span>
              </div>
              <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs">
                {(tasksByStatus.running ?? 0) > 0 && (
                  <span className="text-sky-700 dark:text-sky-400 tabular-nums">探索 {tasksByStatus.running}</span>
                )}
                {(tasksByStatus.paused ?? 0) > 0 && (
                  <span className="text-amber-700 dark:text-amber-400 tabular-nums">暂停 {tasksByStatus.paused}</span>
                )}
                {(tasksByStatus.done ?? 0) > 0 && (
                  <span className="text-emerald-700 dark:text-emerald-400 tabular-nums">完成 {tasksByStatus.done}</span>
                )}
                {tasks.length === 0 && <span className="text-muted-foreground">暂无任务</span>}
              </div>
            </div>

            <div className="flex flex-col justify-between gap-2 p-4">
              <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <BugIcon className="size-3.5 shrink-0" />
                <span>确认发现</span>
              </div>
              <div className="text-3xl font-semibold tracking-tight tabular-nums">{findings.length}</div>
              <div className="flex flex-wrap gap-x-2.5 gap-y-1 text-xs tabular-nums">
                <span className={findingsBySev.critical > 0 ? "font-medium text-rose-700 dark:text-rose-400" : "text-muted-foreground"}>
                  严重 {findingsBySev.critical}
                </span>
                <span className={findingsBySev.high > 0 ? "font-medium text-red-700 dark:text-red-400" : "text-muted-foreground"}>
                  高危 {findingsBySev.high}
                </span>
                <span className={findingsBySev.medium > 0 ? "text-amber-700 dark:text-amber-400" : "text-muted-foreground"}>
                  中危 {findingsBySev.medium}
                </span>
                <span className="text-muted-foreground">低危 {findingsBySev.low}</span>
              </div>
            </div>
          </div>
        </Card>

        {/* 次级运营指标组：桌面三列、手机紧凑统一三栏无落单 */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3 lg:col-span-7">
          <Card className="gap-2 py-4">
            <CardHeader className="gap-1 pb-0">
              <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <NetworkIcon className="size-3.5 shrink-0" /> 资产节点
              </div>
              <div className="text-2xl font-semibold tracking-tight tabular-nums">{totalAssets}</div>
            </CardHeader>
            <CardContent className="text-xs text-muted-foreground">跨任务共享资产图谱</CardContent>
          </Card>

          <Card className="gap-2 py-4">
            <CardHeader className="gap-1 pb-0">
              <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <ActivityIcon className="size-3.5 shrink-0" /> 流量交互
              </div>
              <div className="text-2xl font-semibold tracking-tight tabular-nums">{traffic.length}</div>
            </CardHeader>
            <CardContent className="flex items-center gap-1.5 text-xs text-muted-foreground">
              {settings?.traffic_capture ? (
                <>
                  <LiveDot />
                  <span className="text-emerald-700 dark:text-emerald-400">录制中</span>
                </>
              ) : (
                <span>捕获未开启</span>
              )}
            </CardContent>
          </Card>

          <Card className="gap-2 py-4">
            <CardHeader className="gap-1 pb-0">
              <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <ZapIcon className="size-3.5 shrink-0" /> Token 用量
              </div>
              <div className="text-2xl font-semibold tracking-tight tabular-nums">
                {fmtTokens(displayedTokens.input + displayedTokens.output) || "—"}
              </div>
            </CardHeader>
            <CardContent className="text-xs text-muted-foreground tabular-nums">
              入 {fmtTokens(displayedTokens.input)} · 出 {fmtTokens(displayedTokens.output)}
            </CardContent>
          </Card>
        </div>
      </div>

      {/* ── Row 2: LLM Token 消耗 ── */}
      <Card className="gap-4 p-4">
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
            <ZapIcon className="size-4 shrink-0 text-muted-foreground" />
            <span>LLM Token 消耗</span>
            {/* 数据源开关：旧版=活动汇总（含历史任务），新版=计量账本（逐次调用精确） */}
            <div className="flex gap-0.5 rounded-lg border border-border/80 bg-muted/50 p-0.5">
              {(
                [
                  { v: "old", label: "活动汇总" },
                  { v: "new", label: "计量账本" },
                ] as const
              ).map(({ v, label }) => (
                <button
                  type="button"
                  key={v}
                  onClick={() => setTokenVersion(v)}
                  title={
                    v === "new"
                      ? "计量账本：逐次调用精确、含中断消耗；仅覆盖启用后的数据"
                      : "活动汇总：来自历史任务与会话活动记录"
                  }
                  className={cn(
                    "rounded-md px-2 py-0.5 text-xs font-medium transition-colors",
                    tokenVersion === v
                      ? "bg-card text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
          {/* Profile tabs */}
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setTokenTab("all")}
              className={cn(
                "rounded-md px-2.5 py-1 text-xs font-medium transition-colors",
                tokenTab === "all"
                  ? "bg-foreground text-background"
                  : "bg-muted/60 text-muted-foreground hover:text-foreground",
              )}
            >
              全部
            </button>
            {llmProfiles.map((p) => {
              const key = Number(p.id);
              const hasData = tokenByProfile.has(key) || (p.is_default && tokenByProfile.has(defaultProfileId));
              const resolvedKey = tokenByProfile.has(key) ? key : p.is_default ? defaultProfileId : key;
              return (
                <button
                  type="button"
                  key={p.id}
                  onClick={() => setTokenTab(resolvedKey)}
                  className={cn(
                    "flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-colors",
                    tokenTab === resolvedKey
                      ? "bg-foreground text-background"
                      : "bg-muted/60 text-muted-foreground hover:text-foreground",
                    !hasData && "opacity-50",
                  )}
                >
                  {p.name}
                  {p.is_default && (
                    <span
                      className={cn(
                        "rounded-sm px-1 py-0 text-[10px]",
                        tokenTab === resolvedKey
                          ? "bg-background/20 text-background"
                          : "bg-emerald-600/15 text-emerald-700 dark:text-emerald-400",
                      )}
                    >
                      默认
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </div>

        {/* Body: metrics left + bar chart right */}
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-[240px_1fr]">
          {/* Left: key metrics */}
          <div className="flex flex-col gap-4">
            {/* Total */}
            <div>
              <div className="text-xs text-muted-foreground">合计（输入 + 输出）</div>
              <div className="mt-1 text-3xl font-semibold tabular-nums tracking-tight">
                {fmtTokens(displayedTokens.input + displayedTokens.output) || "—"}
              </div>
              <div className="mt-1 text-xs text-muted-foreground tabular-nums">{displayedTokens.taskCount} 个任务</div>
            </div>

            {/* Per-type bars */}
            <div className="space-y-3">
              {(() => {
                // input 已含缓存；拆成不重叠三段：未命中输入 + 缓存命中 + 输出 = 总量。
                const total = displayedTokens.input + displayedTokens.output;
                return [
                  {
                    label: "输入（未命中）",
                    value: displayedTokens.input - displayedTokens.cacheRead,
                    barColor: dailyTrendConfig.input.color!,
                    text: "text-foreground",
                  },
                  {
                    label: "缓存命中",
                    value: displayedTokens.cacheRead,
                    barColor: dailyTrendConfig.cacheRead.color!,
                    text: "text-teal-700 dark:text-teal-400",
                  },
                  {
                    label: "输出",
                    value: displayedTokens.output,
                    barColor: dailyTrendConfig.output.color!,
                    text: "text-[#c84b31] dark:text-[#e05a3e]",
                  },
                ].map(({ label, value, barColor, text }) => {
                  const pct = total > 0 ? (value / total) * 100 : 0;
                  return (
                    <div key={label}>
                      <div className="mb-1 flex items-center justify-between text-xs">
                        <span className="text-muted-foreground">{label}</span>
                        <span className={cn("font-mono font-medium tabular-nums", text)}>{fmtTokens(value)}</span>
                      </div>
                      <div className="h-1.5 overflow-hidden rounded-full bg-muted">
                        <div
                          className="h-full rounded-full transition-all duration-500"
                          style={{ width: `${pct}%`, background: barColor }}
                        />
                      </div>
                    </div>
                  );
                });
              })()}
            </div>

            {/* Cache hit rate */}
            {(() => {
              // input 已含缓存 → 命中率 = 缓存命中 / 总输入。
              const denominator = displayedTokens.input;
              const hitPct = denominator > 0 ? Math.round((displayedTokens.cacheRead / denominator) * 100) : 0;
              return (
                <div className="flex items-center justify-between border-t border-border/80 pt-3 text-xs">
                  <span className="text-muted-foreground">缓存命中率</span>
                  <span
                    className={cn(
                      "font-medium tabular-nums",
                      hitPct > 50 ? "text-emerald-700 dark:text-emerald-400" : "text-foreground",
                    )}
                  >
                    {hitPct}%
                  </span>
                </div>
              );
            })()}
          </div>

          {/* Right: daily bar chart */}
          <div className="flex min-h-0 flex-col">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-4 text-xs text-muted-foreground">
                {(["input", "output", "cacheRead"] as const).map((k) => (
                  <span key={k} className="flex items-center gap-1.5">
                    <span
                      className="inline-block size-2.5 rounded-sm"
                      style={{ background: dailyTrendConfig[k].color }}
                    />
                    {dailyTrendConfig[k].label}
                  </span>
                ))}
              </div>
              <div className="flex gap-0.5 rounded-lg border border-border/80 bg-muted/50 p-0.5">
                {(
                  [
                    { days: 7, label: "7天" },
                    { days: 30, label: "30天" },
                    { days: 90, label: "3月" },
                    { days: 180, label: "6月" },
                    { days: 365, label: "一年" },
                  ] as const
                ).map(({ days, label }) => (
                  <button
                    type="button"
                    key={days}
                    onClick={() => setTokenDays(days)}
                    className={cn(
                      "rounded-md px-2 py-0.5 text-xs font-medium transition-colors",
                      tokenDays === days
                        ? "bg-card text-foreground shadow-xs"
                        : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {dailyTokenData.length === 0 ? (
              <div
                className="flex flex-1 items-center justify-center rounded-lg bg-muted/35 text-xs text-muted-foreground"
                style={{ minHeight: 180 }}
              >
                暂无消耗记录
              </div>
            ) : (
              <ChartContainer config={dailyTrendConfig} className="h-[200px] w-full">
                <BarChart data={dailyTokenData} margin={{ top: 4, right: 4, bottom: 0, left: 0 }} maxBarSize={40}>
                  <CartesianGrid vertical={false} />
                  <XAxis
                    dataKey="date"
                    tickLine={false}
                    axisLine={false}
                    tick={{ fontSize: 11 }}
                    tickMargin={6}
                    interval="preserveStartEnd"
                  />
                  <YAxis
                    tickFormatter={(v) => fmtTokens(Number(v))}
                    tickLine={false}
                    axisLine={false}
                    tick={{ fontSize: 11 }}
                    width={44}
                  />
                  <ChartTooltip
                    cursor={false}
                    content={
                      <ChartTooltipContent
                        indicator="line"
                        formatter={(value, name) => (
                          <div className="flex w-full items-center justify-between gap-4">
                            <span>
                              {(dailyTrendConfig as Record<string, { label: string }>)[String(name)]?.label ??
                                String(name)}
                            </span>
                            <span className="font-mono font-semibold tabular-nums">{fmtTokens(Number(value))}</span>
                          </div>
                        )}
                      />
                    }
                  />
                  <Bar dataKey="input" stackId="1" fill="var(--color-input)" radius={[0, 0, 0, 0]} />
                  <Bar dataKey="output" stackId="1" fill="var(--color-output)" radius={[0, 0, 0, 0]} />
                  <Bar dataKey="cacheRead" stackId="1" fill="var(--color-cacheRead)" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ChartContainer>
            )}
          </div>
        </div>
      </Card>

      {/* ── Row 3: 活动流 | 发现 ── */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* 活动流 */}
        <Card className="gap-3 p-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-medium">
              <ActivityIcon className="size-4 shrink-0 text-muted-foreground" />
              活动流
            </div>
            <div className="flex items-center gap-3">
              <span className="text-xs text-muted-foreground tabular-nums">
                {activity.filter((a) => a.kind !== "usage").length} 条事件
              </span>
              <Link
                href="/function/tasks"
                className="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
              >
                查看任务 <ArrowUpRightIcon className="size-3.5" />
              </Link>
            </div>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {(["tool_use", "tool_result", "text", "thinking", "result"] as const).map((kind) => {
              const count = activity.filter((a) => a.kind === kind).length;
              if (count === 0) return null;
              return (
                <span key={kind} className="rounded-md bg-muted/60 px-2 py-0.5 text-xs text-muted-foreground tabular-nums">
                  {kind} <span className="font-medium text-foreground">{count}</span>
                </span>
              );
            })}
          </div>

          <div className="divide-y divide-border/70">
            {recentActivity.length === 0 ? (
              <div className="py-6 text-center text-xs text-muted-foreground">暂无活动记录</div>
            ) : (
              recentActivity.map((a) => (
                <div key={a.seq} className="flex items-start gap-3 py-2.5">
                  <span
                    className={cn(
                      "shrink-0 self-start rounded-md border px-1.5 py-0.5 font-mono text-xs",
                      workerBg(a.worker),
                    )}
                  >
                    {a.worker}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-medium">{kindLabel(a)}</div>
                    <div className="mt-0.5 truncate text-xs text-muted-foreground">{a.summary}</div>
                  </div>
                  <div className="shrink-0 text-right">
                    <Badge variant="outline" className="px-1.5 py-0 text-xs text-muted-foreground">
                      {a.kind}
                    </Badge>
                    <div className="mt-1 text-xs tabular-nums text-muted-foreground">{fmtRel(a.ts)}</div>
                  </div>
                </div>
              ))
            )}
          </div>
        </Card>

        {/* 发现 */}
        <Card className="gap-3 p-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-medium">
              <BugIcon className="size-4 shrink-0 text-muted-foreground" />
              最新发现
            </div>
            <Link
              href="/function/findings"
              className="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
            >
              全部 <ArrowUpRightIcon className="size-3.5" />
            </Link>
          </div>

          <div className="divide-y divide-border/70">
            {recentFindings.length === 0 ? (
              <div className="py-6 text-center text-xs text-muted-foreground">暂无确认发现</div>
            ) : (
              recentFindings.map((f) => (
                <div key={f.id} className="flex items-start gap-2.5 py-2.5">
                  <StatusBadge
                    domain="severity"
                    value={f.severity}
                    className="mt-0.5 shrink-0 px-1.5 py-0 text-xs"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-medium">{f.vulnclass}</span>
                      {f.task_description && (
                        <span className="truncate text-xs text-muted-foreground">{f.task_description}</span>
                      )}
                    </div>
                    <div className="mt-0.5 line-clamp-2 text-xs leading-relaxed text-muted-foreground">
                      {f.summary}
                    </div>
                  </div>
                  <span className="shrink-0 text-xs tabular-nums text-muted-foreground">{fmtRel(f.ts)}</span>
                </div>
              ))
            )}
          </div>
        </Card>
      </div>

      {/* ── Row 4: 任务表格（响应式横滚保护） ── */}
      <Card className="gap-0 overflow-hidden py-0">
        <div className="flex items-center justify-between border-b px-4 py-3">
          <div className="flex items-center gap-2 text-sm font-medium">
            <ClockIcon className="size-4 shrink-0 text-muted-foreground" />
            最近任务
          </div>
          <div className="flex items-center gap-3">
            <span className="text-xs text-muted-foreground tabular-nums">{tasks.length} 个任务</span>
            <Link
              href="/function/tasks"
              className="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
            >
              全部 <ArrowUpRightIcon className="size-3.5" />
            </Link>
          </div>
        </div>
        {sortedTasks.length === 0 ? (
          <div className="px-4 py-8 text-center text-xs text-muted-foreground">暂无任务记录</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] border-collapse text-xs">
              <thead>
                <tr className="border-b bg-muted/30">
                  {["任务", "状态", "引擎", "目标进度", "在途", "最近活动"].map((h) => (
                    <th
                      key={h}
                      className="px-4 py-2.5 text-left text-xs font-medium text-muted-foreground first:pl-4"
                    >
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {sortedTasks.map((t) => {
                  const goalsPct = t.goals_total ? Math.round(((t.goals_met ?? 0) / t.goals_total) * 100) : null;
                  return (
                    <tr key={t.id} className="border-b last:border-0 transition-colors hover:bg-muted/30">
                      <td className="max-w-xs px-4 py-3">
                        <Link href={`/function/tasks/detail?id=${t.id}`} className="group flex flex-col">
                          <span className="truncate font-medium group-hover:underline">{t.description}</span>
                          <span className="mt-0.5 truncate font-mono text-xs text-muted-foreground">{t.id}</span>
                        </Link>
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge domain="task" value={t.status} dot />
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge domain="engine" value={t.engine_mode ?? "idle"} />
                      </td>
                      <td className="px-4 py-3">
                        {goalsPct !== null ? (
                          <div className="flex items-center gap-2">
                            <Progress value={goalsPct} className="h-1.5 w-14" />
                            <span className="tabular-nums text-muted-foreground">
                              {t.goals_met ?? 0}/{t.goals_total}
                            </span>
                          </div>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3 tabular-nums">
                        {(t.in_flight ?? 0) > 0 ? (
                          <span className="font-medium">{t.in_flight}</span>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3 tabular-nums text-muted-foreground">
                        {fmtRel(t.last_activity_unix ?? t.created_unix)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* ── Row 5: 资产分布 | 流量状态码 | 系统状态 & 待审批 ── */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* 资产分布 */}
        <Card className="gap-0 p-4">
          <SectionTitle icon={NetworkIcon} sub={`共 ${totalAssets} 节点`}>
            资产分布
          </SectionTitle>

          {assetByType.length === 0 ? (
            <div className="py-8 text-center text-xs text-muted-foreground">暂无资产数据</div>
          ) : (
            <div className="flex flex-col gap-2.5">
              {assetByType.map(([type, count]) => (
                <div key={type} className="flex items-center gap-2.5 text-xs">
                  <span className="w-12 shrink-0 text-right text-muted-foreground">
                    {ASSET_TYPE_LABELS[type] ?? type}
                  </span>
                  <div className="h-2 flex-1 overflow-hidden rounded-full bg-muted">
                    <div
                      className={cn("h-full rounded-full", ASSET_COLORS[type] ?? "bg-zinc-500")}
                      style={{ width: `${(count / assetMax) * 100}%` }}
                    />
                  </div>
                  <span className="w-8 text-right font-mono tabular-nums">{count}</span>
                </div>
              ))}
            </div>
          )}
        </Card>

        {/* 流量状态码 */}
        <Card className="gap-0 p-4">
          <SectionTitle icon={ActivityIcon} sub={`${traffic.length} 次请求`}>
            流量状态码
          </SectionTitle>

          {trafficByCodes.length === 0 ? (
            <div className="py-8 text-center text-xs text-muted-foreground">暂无流量数据</div>
          ) : (
            <>
              <div className="mb-3 flex items-end gap-2" style={{ height: 56 }}>
                {trafficByCodes.map(({ code, n }) => (
                  <div key={code} className="flex flex-1 flex-col items-center gap-1">
                    <span className="text-xs tabular-nums text-muted-foreground">{n}</span>
                    <div
                      className={cn("min-h-1 w-full rounded-sm", statusBg(code), "opacity-85")}
                      style={{ height: Math.max(4, (n / trafficMax) * 32) }}
                    />
                    <span className={cn("font-mono text-xs", statusColor(code))}>{code}</span>
                  </div>
                ))}
              </div>

              <div className="border-t pt-3">
                <div className="mb-2 text-xs text-muted-foreground">最近请求</div>
                <div className="flex flex-col gap-2">
                  {recentTraffic.map((e) => (
                    <div key={e.id} className="flex items-center gap-2 text-xs">
                      <span
                        className={cn(
                          "shrink-0 rounded-sm border px-1.5 py-0 font-mono text-[11px]",
                          e.method === "GET"
                            ? "border-emerald-600/25 bg-emerald-600/10 text-emerald-700 dark:text-emerald-400"
                            : "border-sky-600/25 bg-sky-600/10 text-sky-700 dark:text-sky-400",
                        )}
                      >
                        {e.method}
                      </span>
                      <span className="min-w-0 flex-1 truncate text-muted-foreground">
                        {e.host}
                        {e.url.replace(/^https?:\/\/[^/]+/, "").substring(0, 30)}
                      </span>
                      <span className={cn("shrink-0 font-mono tabular-nums", statusColor(e.status))}>{e.status}</span>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}
        </Card>

        {/* 系统状态 & 待审批（去嵌套卡，使用清晰分隔列表） */}
        <Card className="gap-0 p-4">
          <SectionTitle icon={ShieldCheckIcon}>系统状态</SectionTitle>

          <div className="divide-y divide-border/70">
            <div className="flex items-center justify-between py-2.5 first:pt-0">
              <span className="text-xs text-muted-foreground">LLM 配置</span>
              <Badge
                variant="outline"
                className={cn(
                  stats?.llm_configured
                    ? "border-emerald-600/30 bg-emerald-600/10 text-emerald-700 dark:text-emerald-400"
                    : "border-red-600/30 bg-red-600/10 text-red-700 dark:text-red-400",
                )}
              >
                {stats?.llm_configured ? "已配置" : "未配置"}
              </Badge>
            </div>

            <div className="flex items-center justify-between py-2.5">
              <span className="text-xs text-muted-foreground">流量捕获</span>
              <Badge
                variant="outline"
                className={cn(
                  settings?.traffic_capture
                    ? "border-[#c84b31]/30 bg-[#c84b31]/10 text-[#a83b24] dark:text-[#e87860]"
                    : "text-muted-foreground",
                )}
              >
                {settings?.traffic_capture ? "开启" : "关闭"}
              </Badge>
            </div>

            {activeProfile && (
              <div className="flex items-center justify-between gap-2 py-2.5">
                <span className="shrink-0 text-xs text-muted-foreground">激活模型</span>
                <span className="truncate font-mono text-xs">{activeProfile.model}</span>
              </div>
            )}

            <div className="flex items-center justify-between py-2.5 last:pb-0">
              <span className="text-xs text-muted-foreground">待审批拦截</span>
              {pendingCount > 0 ? (
                <Link
                  href="/system/intercept/approvals"
                  className="inline-flex items-center gap-1 text-xs font-medium text-amber-700 hover:underline dark:text-amber-400 tabular-nums"
                >
                  {pendingCount} 条待处理 <ArrowUpRightIcon className="size-3.5" />
                </Link>
              ) : (
                <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
                  <ShieldCheckIcon className="size-3.5 text-emerald-600 dark:text-emerald-400" /> 无待审批
                </span>
              )}
            </div>
          </div>

          {pendingCount > 0 && (
            <div className="mt-3 divide-y divide-border/70 border-t border-border/80 pt-2">
              {pending.slice(0, 3).map((p) => (
                <Link
                  key={p.id}
                  href="/system/intercept/approvals"
                  className="flex items-center justify-between gap-2 py-2 text-xs transition-colors hover:text-foreground"
                >
                  <div className="min-w-0">
                    <div className="truncate font-medium">{p.tool_name}</div>
                    <div className="truncate text-muted-foreground">{p.agent_name}</div>
                  </div>
                  <ArrowUpRightIcon className="size-3.5 shrink-0 text-amber-700 dark:text-amber-400" />
                </Link>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}

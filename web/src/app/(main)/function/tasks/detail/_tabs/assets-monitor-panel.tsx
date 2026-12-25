"use client";

import * as React from "react";

import { ActivityIcon, PlayIcon, PlusIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { type AssetMonitorRow, srcWorkbenchApi } from "@/lib/src-workbench-api";

const MONITOR_CONNECTORS = [
  { id: "fofa", label: "FOFA" },
  { id: "quake", label: "Quake" },
  { id: "shodan", label: "Shodan" },
  { id: "zoomeye", label: "ZoomEye" },
  { id: "github", label: "GitHub" },
  { id: "gitlab", label: "GitLab" },
];

const INTERVAL_OPTIONS = [
  { value: "30", label: "每 30 分钟" },
  { value: "60", label: "每 1 小时" },
  { value: "180", label: "每 3 小时" },
  { value: "360", label: "每 6 小时" },
  { value: "1440", label: "每 24 小时" },
];

function fmtTime(raw?: string) {
  if (!raw) return "—";
  const d = new Date(raw);
  return Number.isNaN(d.getTime()) ? raw : d.toLocaleString("zh-CN");
}

export function AssetsMonitorPanel({
  taskId,
  refreshSignal = 0,
}: {
  taskId: string;
  refreshSignal?: number;
}) {
  const [monitors, setMonitors] = React.useState<AssetMonitorRow[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [creating, setCreating] = React.useState(false);
  const [runningId, setRunningId] = React.useState<number | null>(null);

  const [monName, setMonName] = React.useState("");
  const [monConnector, setMonConnector] = React.useState("fofa");
  const [monInterval, setMonInterval] = React.useState("60");
  const [monQuery, setMonQuery] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await srcWorkbenchApi.listMonitors(taskId);
      setMonitors(res.monitors ?? []);
    } catch {
      setMonitors([]);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load, refreshSignal]);

  const handleCreate = async () => {
    if (!monName.trim() || !monQuery.trim() || creating) return;
    setCreating(true);
    try {
      await srcWorkbenchApi.createMonitor(taskId, {
        name: monName.trim(),
        connector_id: monConnector,
        config: { query: monQuery.trim() },
        interval_minutes: Number(monInterval) || 60,
      });
      setMonName("");
      setMonQuery("");
      toast.success("已创建持续资产监控策略");
      await load();
    } catch (e) {
      toast.error(`创建失败：${(e as Error).message}`);
    } finally {
      setCreating(false);
    }
  };

  const handleRun = async (id: number) => {
    setRunningId(id);
    try {
      const res = await srcWorkbenchApi.runMonitor(taskId, id);
      toast.success(`监控执行完成：${JSON.stringify(res).slice(0, 120)}`);
      await load();
    } catch (e) {
      toast.error(`执行失败：${(e as Error).message}`);
    } finally {
      setRunningId(null);
    }
  };

  return (
    <Card>
      <CardHeader className="flex-row flex-wrap items-start justify-between gap-2">
        <div className="space-y-1">
          <CardTitle className="flex items-center gap-2 text-sm">
            <ActivityIcon className="size-4" />
            持续资产变化监控
            <Badge variant="secondary" className="text-[11px] font-normal">
              {monitors.length} 条规则
            </Badge>
          </CardTitle>
          <CardDescription>
            定时查询外部搜索引擎并做基线去噪差分，发现新上线子域或暴露面时自动推送通知；规则变更时自动重建基线防误报。
          </CardDescription>
        </div>
        <Button size="sm" variant="outline" onClick={() => void load()} disabled={loading}>
          <RefreshCwIcon data-icon="inline-start" className={loading ? "animate-spin" : ""} />
          刷新
        </Button>
      </CardHeader>
      <CardContent className="space-y-4 text-xs">
        <div className="grid gap-2 sm:grid-cols-12">
          <Input
            value={monName}
            onChange={(e) => setMonName(e.target.value)}
            placeholder="监控名称（如 主域新增子域）"
            className="h-8 text-xs sm:col-span-3"
          />
          <Select value={monConnector} onValueChange={setMonConnector}>
            <SelectTrigger className="h-8 text-xs sm:col-span-2">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {MONITOR_CONNECTORS.map((c) => (
                <SelectItem key={c.id} value={c.id}>
                  {c.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={monInterval} onValueChange={setMonInterval}>
            <SelectTrigger className="h-8 text-xs sm:col-span-2">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {INTERVAL_OPTIONS.map((opt) => (
                <SelectItem key={opt.value} value={opt.value}>
                  {opt.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Input
            value={monQuery}
            onChange={(e) => setMonQuery(e.target.value)}
            placeholder='查询表达式，如 domain="example.com"'
            className="h-8 font-mono text-xs sm:col-span-3"
            onKeyDown={(e) => {
              if (e.key === "Enter") void handleCreate();
            }}
          />
          <Button
            size="sm"
            className="h-8 sm:col-span-2"
            disabled={creating || !monName.trim() || !monQuery.trim()}
            onClick={() => void handleCreate()}
          >
            <PlusIcon data-icon="inline-start" />
            {creating ? "创建中…" : "新建监控"}
          </Button>
        </div>

        <div className="space-y-2 border-t pt-3">
          {monitors.map((m) => (
            <div
              key={m.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2"
            >
              <div className="space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{m.name}</span>
                  <Badge variant="outline" className="font-mono text-[10px]">
                    {m.connector_id}
                  </Badge>
                  <Badge variant={m.state === "active" ? "secondary" : "outline"} className="text-[10px]">
                    {m.state}
                  </Badge>
                  <span className="text-muted-foreground">每 {m.interval_minutes} 分钟</span>
                </div>
                <div className="text-[11px] text-muted-foreground">
                  上次执行：{fmtTime(m.last_run_at)} · 下次执行：{fmtTime(m.next_run_at)}
                </div>
              </div>
              <Button
                size="sm"
                variant="outline"
                className="h-7 text-xs"
                disabled={runningId === m.id}
                onClick={() => void handleRun(m.id)}
              >
                <PlayIcon data-icon="inline-start" />
                {runningId === m.id ? "执行中…" : "立即执行"}
              </Button>
            </div>
          ))}
          {monitors.length === 0 && (
            <p className="rounded-md border border-dashed py-8 text-center text-muted-foreground">
              暂无持续监控规则。适合长期跟进同一厂商 SRC，自动发现新上线子域与服务变更。
            </p>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

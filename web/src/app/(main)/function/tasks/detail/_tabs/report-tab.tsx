"use client";

import * as React from "react";

import { AlertTriangleIcon, CheckIcon, CopyIcon, FileTextIcon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import { type ObjectExperiment, srcWorkbenchApi } from "@/lib/src-workbench-api";
import { copyText } from "@/lib/utils";

export function ReportTab({ taskId, refreshSignal = 0 }: { taskId: string; refreshSignal?: number }) {
  const [report, setReport] = React.useState<string>("");
  const [loading, setLoading] = React.useState(true);
  const [copied, setCopied] = React.useState(false);
  const [uncleaned, setUncleaned] = React.useState<ObjectExperiment[]>([]);
  const [actingId, setActingId] = React.useState<number | null>(null);

  const loadUncleaned = React.useCallback(async () => {
    try {
      const res = await srcWorkbenchApi.listObjectExperiments(taskId);
      setUncleaned(res.uncleaned ?? []);
    } catch {
      setUncleaned([]);
    }
  }, [taskId]);

  React.useEffect(() => {
    void loadUncleaned();
  }, [loadUncleaned, refreshSignal]);

  const handleResolveObject = async (obj: ObjectExperiment, status: "restored" | "waived") => {
    setActingId(obj.id);
    try {
      await srcWorkbenchApi.restoreObjectExperiment(taskId, {
        object_type: obj.object_type,
        object_id: obj.object_id,
        fencing_token: obj.fencing_token,
        status,
        note: status === "restored" ? "已在报告页确认恢复" : undefined,
        waiver_reason: status === "waived" ? "一次性沙箱测试对象无需回滚" : undefined,
      });
      toast.success(status === "restored" ? "已标记为已恢复并释放租约" : "已豁免清理");
      await loadUncleaned();
    } catch (e) {
      toast.error(`操作失败：${(e as Error).message}`);
    } finally {
      setActingId(null);
    }
  };

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .report(taskId)
      .then((text) => {
        if (active) setReport(text);
      })
      .catch(() => {
        if (active) setReport("");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [taskId]);

  async function copy() {
    if (!report) return;
    const ok = await copyText(report);
    if (ok) {
      setCopied(true);
      toast.success("已复制 Markdown");
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error("复制失败，请手动选择文本复制");
    }
  }

  let content: React.ReactNode;
  if (loading) {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        加载中…
      </div>
    );
  } else if (report) {
    content = (
      <div className="max-h-[60vh] overflow-auto rounded-md border bg-muted/20 p-4">
        <Markdown text={report} />
      </div>
    );
  } else {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        暂无报告
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {uncleaned.length > 0 && (
        <Alert className="border-amber-500/50 bg-amber-500/5">
          <AlertTriangleIcon className="size-4 text-amber-600 dark:text-amber-400" />
          <AlertTitle className="text-sm">
            仍有 {uncleaned.length} 个未清理的测试对象
          </AlertTitle>
          <AlertDescription className="mt-2 space-y-2 text-xs">
            <p className="text-muted-foreground">
              测试期间创建或修改过以下活体业务对象，建议在对外提交报告前确认已恢复或显式豁免。
            </p>
            <div className="space-y-1.5">
              {uncleaned.map((o) => (
                <div
                  key={o.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-background px-2.5 py-1.5"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-medium">
                      {o.object_type}:{o.object_id}
                    </span>
                    <Badge variant="outline" className="font-mono text-[10px]">
                      fence #{o.fencing_token}
                    </Badge>
                    <span className="text-muted-foreground">
                      持有人 {o.owner_worker} · {o.restoration_status}
                    </span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      disabled={actingId === o.id}
                      onClick={() => void handleResolveObject(o, "restored")}
                    >
                      标记已恢复
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 text-xs"
                      disabled={actingId === o.id}
                      onClick={() => void handleResolveObject(o, "waived")}
                    >
                      豁免
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </AlertDescription>
        </Alert>
      )}

      <Card>
        <CardHeader className="flex-row items-center justify-between">
          <CardTitle className="flex items-center gap-2 text-sm">
            <FileTextIcon className="size-4" /> 渗透测试报告（Markdown）
          </CardTitle>
          <div className="flex gap-2">
            {report && (
              <Button size="sm" variant="outline" onClick={copy}>
                {copied ? <CheckIcon /> : <CopyIcon />} 复制
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent>{content}</CardContent>
      </Card>
    </div>
  );
}

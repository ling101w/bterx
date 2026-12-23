"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import {
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CopyIcon,
  DownloadIcon,
  LoaderCircleIcon,
  RotateCcwIcon,
  SendIcon,
} from "lucide-react";
import { toast } from "sonner";

import { headersFromReqHead, requestFromEvidence } from "@/components/repeater/repeater-http";
import { seedFromEvidence } from "@/components/repeater/repeater-store";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import type { FindingTrafficBinding, FindingTrafficDetail } from "@/lib/types";
import { copyText } from "@/lib/utils";

const ROLE_LABELS: Record<string, string> = {
  baseline: "正常对照",
  proof: "漏洞证明",
  verification: "补充验证",
  supporting: "辅助证据",
};

function formatCapturedAt(value: number | string | null | undefined) {
  if (value === null || value === undefined || value === "") return "";
  const numeric = typeof value === "number" ? value : Number(value);
  const date = Number.isFinite(numeric)
    ? new Date(numeric < 10_000_000_000 ? numeric * 1000 : numeric)
    : new Date(String(value));
  if (Number.isNaN(date.getTime())) return "";
  return new Intl.DateTimeFormat("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  })
    .format(date)
    .replace(/\//g, "-");
}

export function buildRawPacketText(detail: FindingTrafficDetail, side: "request" | "response"): string {
  const head = (side === "request" ? detail.binding.snapshot.req_head : detail.binding.snapshot.resp_head)?.trimEnd() ?? "";
  const body = detail[side].content ?? "";
  if (!head) return body;
  if (!body) return head;
  return `${head}\n\n${body}`;
}

function splitRawPacket(raw: string): { head: string; body: string } {
  const normalized = raw.replace(/\r\n/g, "\n");
  const sep = normalized.indexOf("\n\n");
  if (sep < 0) return { head: normalized, body: "" };
  return { head: normalized.slice(0, sep), body: normalized.slice(sep + 2) };
}

/**
 * InlinePacketCard renders a bound HTTP request/response pair directly inline
 * inside editable, resizable, copy-pasteable textareas (default expanded, no modal).
 */
export function InlinePacketCard({
  findingId,
  binding,
  contextTask,
  defaultExpanded = true,
  onDetailLoaded,
  actionsSlot,
}: {
  findingId: string;
  binding: FindingTrafficBinding;
  contextTask?: string;
  defaultExpanded?: boolean;
  onDetailLoaded?: (bindingId: string, detail: FindingTrafficDetail) => void;
  actionsSlot?: React.ReactNode;
}) {
  const [open, setOpen] = React.useState(defaultExpanded);
  const [detail, setDetail] = React.useState<FindingTrafficDetail | null>(null);
  const [error, setError] = React.useState("");
  const [reqDraft, setReqDraft] = React.useState("");
  const [respDraft, setRespDraft] = React.useState("");
  const [reqDirty, setReqDirty] = React.useState(false);
  const [respDirty, setRespDirty] = React.useState(false);
  const [loadingMore, setLoadingMore] = React.useState<"request" | "response" | null>(null);
  const [copiedSide, setCopiedSide] = React.useState<"request" | "response" | null>(null);
  const router = useRouter();
  const onLoadedRef = React.useRef(onDetailLoaded);
  onLoadedRef.current = onDetailLoaded;

  React.useEffect(() => {
    if (!open || detail) return;
    let active = true;
    setError("");
    api
      .findingTrafficDetail(findingId, binding.id, contextTask)
      .then((value) => {
        if (!active) return;
        setDetail(value);
        setReqDraft(buildRawPacketText(value, "request"));
        setRespDraft(buildRawPacketText(value, "response"));
        setReqDirty(false);
        setRespDirty(false);
        onLoadedRef.current?.(binding.id, value);
      })
      .catch((e: Error) => {
        if (active) setError(e.message);
      });
    return () => {
      active = false;
    };
  }, [binding.id, contextTask, detail, findingId, open]);

  async function loadAllRemaining(side: "request" | "response") {
    if (!detail || detail[side].binary || !detail[side].truncated) return;
    setLoadingMore(side);
    try {
      let currentSide = detail[side];
      let combined = currentSide.content;
      // Load up to 4 additional chunks (2 MB) cleanly in one click.
      for (let i = 0; i < 4 && currentSide.truncated; i++) {
        const next = await api.findingTrafficBody(findingId, binding.id, side, currentSide.next_offset, contextTask);
        combined += next.content;
        currentSide = { ...next, content: combined };
        if (next.next_offset <= detail[side].next_offset && i > 0) break;
      }
      const nextDetail: FindingTrafficDetail = { ...detail, [side]: currentSide };
      setDetail(nextDetail);
      const nextRaw = buildRawPacketText(nextDetail, side);
      if (side === "request") {
        setReqDraft(nextRaw);
        setReqDirty(false);
      } else {
        setRespDraft(nextRaw);
        setRespDirty(false);
      }
      onLoadedRef.current?.(binding.id, nextDetail);
    } catch (e) {
      toast.error(`加载完整正文失败：${(e as Error).message}`);
    } finally {
      setLoadingMore(null);
    }
  }

  async function copySide(side: "request" | "response") {
    const text = side === "request" ? reqDraft : respDraft;
    const ok = await copyText(text);
    if (ok) {
      setCopiedSide(side);
      window.setTimeout(() => setCopiedSide((cur) => (cur === side ? null : cur)), 1400);
    } else {
      toast.error("复制失败，请直接在文本框内全选复制");
    }
  }

  function resetSide(side: "request" | "response") {
    if (!detail) return;
    const orig = buildRawPacketText(detail, side);
    if (side === "request") {
      setReqDraft(orig);
      setReqDirty(false);
    } else {
      setRespDraft(orig);
      setRespDirty(false);
    }
  }

  function sendToRepeater() {
    if (!detail) return;
    try {
      const { head, body } = splitRawPacket(reqDraft);
      const effectiveHead = head || detail.binding.snapshot.req_head || "";
      const methodMatch = /^([A-Z]+)\s+/.exec(effectiveHead);
      const method = methodMatch?.[1] || detail.binding.snapshot.method || "GET";
      if (!reqDirty && detail.request.binary) {
        toast.info("请求体为二进制，已留空；完整正文请先下载");
      }
      seedFromEvidence(
        requestFromEvidence(
          {
            method,
            url: detail.binding.snapshot.url || "",
            headersText: headersFromReqHead(effectiveHead),
            body: !reqDirty && detail.request.binary ? "" : body,
          },
          effectiveHead,
        ),
        { findingId, bindingId: detail.binding.id },
      );
      router.push("/function/traffic/?tab=repeater");
    } catch (e) {
      toast.error(`送入请求重发失败：${(e as Error).message}`);
    }
  }

  const snap = binding.snapshot;

  return (
    <div className="rounded-lg border bg-muted/15">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-muted/25 px-3 py-2 text-xs">
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-6 gap-1 px-1.5 text-xs"
            aria-expanded={open}
            onClick={() => setOpen((v) => !v)}
          >
            {open ? <ChevronDownIcon className="size-3.5" /> : <ChevronRightIcon className="size-3.5" />}
            <span className="font-mono font-medium">#{binding.id}</span>
          </Button>
          <Badge variant="outline" className="text-[11px]">
            {ROLE_LABELS[binding.role] ?? binding.role}
          </Badge>
          <Badge variant="secondary" className="font-mono text-[11px]">
            {snap.method}
          </Badge>
          <Badge variant="outline" className="font-mono text-[11px]">
            {snap.status}
          </Badge>
          <span className="min-w-0 flex-1 break-all font-mono text-muted-foreground" title={snap.url}>
            {snap.url}
          </span>
          {snap.source_traffic_id ? (
            <span className="shrink-0 font-mono text-[11px] text-muted-foreground/80">
              traffic:{snap.source_traffic_id}
            </span>
          ) : null}
          <span className="shrink-0 whitespace-nowrap text-[11px] text-muted-foreground">
            {formatCapturedAt(snap.captured_at)}
          </span>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-1">
          {detail ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-6 gap-1 px-2 text-[11px]"
              onClick={sendToRepeater}
              title={reqDirty ? "将当前编辑后的请求报文送入请求重发" : "将原始请求报文送入请求重发"}
            >
              <SendIcon className="size-3" />
              送入请求重发
            </Button>
          ) : null}
          {actionsSlot}
        </div>
      </div>

      {binding.note ? (
        <div className="border-b bg-background/60 px-3 py-1.5 text-xs text-muted-foreground">{binding.note}</div>
      ) : null}

      {open ? (
        <div className="p-3">
          {error ? <p className="text-xs text-destructive">数据包加载失败：{error}</p> : null}
          {!error && !detail ? (
            <div className="flex items-center gap-2 py-4 text-xs text-muted-foreground">
              <LoaderCircleIcon className="size-3.5 animate-spin" /> 正在读取已保存的完整流量…
            </div>
          ) : null}
          {detail ? (
            <div className="grid min-w-0 grid-cols-1 gap-3 xl:grid-cols-2">
              {(["request", "response"] as const).map((side) => {
                const info = detail[side];
                const draft = side === "request" ? reqDraft : respDraft;
                const dirty = side === "request" ? reqDirty : respDirty;
                const label = side === "request" ? "请求 Request" : "响应 Response";
                return (
                  <div key={side} className="flex min-w-0 flex-col gap-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-medium">{label}</span>
                        <span className="text-[11px] text-muted-foreground tabular-nums">
                          正文 {info.total.toLocaleString()} B
                          {info.truncated ? `（当前已载入 ${info.next_offset.toLocaleString()} B）` : " · 完整"}
                        </span>
                        {dirty ? (
                          <Badge variant="outline" className="h-4 px-1 text-[10px] text-amber-600">
                            已编辑
                          </Badge>
                        ) : null}
                      </div>
                      <div className="flex flex-wrap items-center gap-1">
                        {info.truncated && !info.binary ? (
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            className="h-6 px-2 text-[11px]"
                            disabled={loadingMore === side}
                            onClick={() => void loadAllRemaining(side)}
                          >
                            {loadingMore === side ? "加载中…" : "加载完整正文"}
                          </Button>
                        ) : null}
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="h-6 gap-1 px-1.5 text-[11px]"
                          onClick={() =>
                            void api
                              .downloadFindingTrafficBody(findingId, detail.binding.id, side, contextTask)
                              .catch((e: Error) => toast.error(e.message))
                          }
                          title="下载原始正文文件"
                        >
                          <DownloadIcon className="size-3" />
                          下载
                        </Button>
                        {dirty ? (
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            className="h-6 gap-1 px-1.5 text-[11px]"
                            onClick={() => resetSide(side)}
                            title="还原为已保存的原始报文"
                          >
                            <RotateCcwIcon className="size-3" />
                            还原
                          </Button>
                        ) : null}
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="h-6 gap-1 px-1.5 text-[11px]"
                          onClick={() => void copySide(side)}
                        >
                          {copiedSide === side ? <CheckIcon className="size-3" /> : <CopyIcon className="size-3" />}
                          {copiedSide === side ? "已复制" : "复制"}
                        </Button>
                      </div>
                    </div>
                    <textarea
                      aria-label={`${label} #${binding.id}`}
                      spellCheck={false}
                      value={draft}
                      onChange={(e) => {
                        if (side === "request") {
                          setReqDraft(e.target.value);
                          setReqDirty(true);
                        } else {
                          setRespDraft(e.target.value);
                          setRespDirty(true);
                        }
                      }}
                      className="min-h-[240px] max-h-[640px] w-full resize-y rounded-md border bg-background p-2.5 font-mono text-xs leading-relaxed text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                    />
                  </div>
                );
              })}
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

"use client";

import * as React from "react";

import { FindingPythonPocCard } from "@/components/finding-python-poc-card";
import { InlinePacketCard } from "@/components/inline-packet-editor";
import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { Finding, FindingTrafficBinding, FindingTrafficDetail } from "@/lib/types";

type ReproductionStep = {
  number: number;
  title: string;
  body: string;
  rawText: string;
};

function extractSection(report: string) {
  const match = report.match(/^##\s+(?:复现步骤|测试过程|复现过程)\s*$/im);
  if (!match || match.index === undefined) return "";
  const start = match.index + match[0].length;
  const tail = report.slice(start);
  const end = tail.search(/^##\s+/m);
  return (end >= 0 ? tail.slice(0, end) : tail).trim();
}

function withoutPacket(text: string) {
  return text.replace(/```(?:http|bash|shell|sh|json|text)?\s*\n[\s\S]*?```/gi, "").trim();
}

function parseSteps(report: string, fallback: string): ReproductionStep[] {
  const section = extractSection(report);
  if (!section) {
    const body = fallback.trim() || "暂无结构化复现步骤，查看下方原始报告。";
    return [{ number: 1, title: "执行验证并确认结果", body, rawText: body }];
  }

  const markers = [...section.matchAll(/^\s*(?:###\s*)?(?:步骤\s*)?(\d+)[.、:：)）]\s*(.+)$/gim)];
  if (markers.length === 0) {
    return [{ number: 1, title: "复现过程", body: withoutPacket(section), rawText: section }];
  }

  return markers.map((marker, index) => {
    const start = marker.index ?? 0;
    const end = markers[index + 1]?.index ?? section.length;
    const raw = section.slice(start, end).trim();
    const firstLine = marker[2].trim();
    const rest = raw.slice(marker[0].length).trim();
    return {
      number: Number(marker[1]),
      title: firstLine,
      body: withoutPacket(rest),
      rawText: `${firstLine}\n${rest}`,
    };
  });
}

function reportSection(report: string, headings: string[]) {
  const headingPattern = headings.join("|");
  const match = report.match(new RegExp(`^##\\s+(?:${headingPattern})\\s*$`, "im"));
  if (!match || match.index === undefined) return "";
  const tail = report.slice(match.index + match[0].length);
  const end = tail.search(/^##\s+/m);
  return (end >= 0 ? tail.slice(0, end) : tail).trim();
}

function normalizeUrlPath(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    return `${u.pathname}${u.search}`.toLowerCase();
  } catch {
    return rawUrl.toLowerCase();
  }
}

/**
 * resolveStepBindings maps each reproduction step to its exact bound traffic
 * evidence instead of blindly indexing by array position.
 *
 * Matching precedence per step:
 *   1. Explicit binding IDs mentioned in step text (e.g. "绑定 162、163", "证据 #163", "binding_id=163")
 *   2. Explicit traffic IDs mentioned in step text (e.g. "traffic 1797940971-3097")
 *   3. Exact HTTP method + path mentioned in step text (e.g. "GET /api/%67raphql")
 *   4. Position fallback ONLY when zero steps in the entire report have explicit refs.
 */
function resolveStepBindings(
  steps: ReproductionStep[],
  traffic: FindingTrafficBinding[] | undefined,
): { perStep: FindingTrafficBinding[][]; unassigned: FindingTrafficBinding[] } {
  const list = traffic ?? [];
  if (list.length === 0) {
    return { perStep: steps.map(() => []), unassigned: [] };
  }

  const byId = new Map<string, FindingTrafficBinding>();
  const byTrafficId = new Map<string, FindingTrafficBinding>();
  for (const b of list) {
    byId.set(String(b.id), b);
    if (b.snapshot.source_traffic_id) {
      byTrafficId.set(b.snapshot.source_traffic_id.trim(), b);
    }
  }

  const perStep: FindingTrafficBinding[][] = steps.map(() => []);
  const referencedIds = new Set<string>();
  let anyExplicitMatch = false;

  for (let i = 0; i < steps.length; i++) {
    const text = steps[i].rawText;
    const matched: FindingTrafficBinding[] = [];
    const seen = new Set<string>();
    const add = (b: FindingTrafficBinding | undefined) => {
      if (!b || seen.has(b.id)) return;
      seen.add(b.id);
      matched.push(b);
      referencedIds.add(b.id);
      anyExplicitMatch = true;
    };

    // 1a. Explicit "绑定 162 ...、163 ..." / "证据 #163" / "binding_id=163"
    const directRefRe = /(?:绑定|证据|binding(?:_id)?)\s*[#:=：]?\s*(\d+)/gi;
    for (const m of text.matchAll(directRefRe)) {
      add(byId.get(m[1]));
    }
    // 1b. Handle multi-item lists following "证据来源：绑定 162（...）、163（...）"
    for (const line of text.split("\n")) {
      if (!/(?:证据来源|绑定|证据\s*#|binding)/i.test(line)) continue;
      for (const m of line.matchAll(/(?:^|[\s、,，(（#:=：])(\d{1,7})(?=\s*(?:[(（、,，。.\s]|$))/g)) {
        add(byId.get(m[1]));
      }
    }

    // 2. Explicit traffic_id references (e.g. 1797940971-3097)
    for (const m of text.matchAll(/\b(\d{8,14}-\d{1,8})\b/g)) {
      add(byTrafficId.get(m[1]));
    }

    // 3. Exact HTTP METHOD + /path signature fallback (only if step didn't already match by ID)
    if (matched.length === 0) {
      const methodPathRe = /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(?:https?:\/\/[^\s`'")]+)?(\/[^\s`'"),;，。；]+)/gi;
      for (const m of text.matchAll(methodPathRe)) {
        const wantMethod = m[1].toUpperCase();
        const wantPath = m[2].toLowerCase();
        for (const b of list) {
          if (b.snapshot.method.toUpperCase() !== wantMethod) continue;
          const snapPath = normalizeUrlPath(b.snapshot.url);
          if (snapPath === wantPath || snapPath.startsWith(`${wantPath}?`) || wantPath.startsWith(`${snapPath}?`)) {
            add(b);
          }
        }
      }
    }

    perStep[i] = matched;
  }

  // 4. Legacy fallback: if the report never cited any binding/traffic/method-path explicitly,
  // align by position without inventing duplicate mappings.
  if (!anyExplicitMatch) {
    for (let i = 0; i < steps.length; i++) {
      const b = list.find((item) => item.position === i) ?? list[i];
      if (b && !referencedIds.has(b.id)) {
        perStep[i] = [b];
        referencedIds.add(b.id);
      }
    }
  }

  const unassigned = list.filter((b) => !referencedIds.has(b.id));
  return { perStep, unassigned };
}

export function FindingReproductionPanel({ finding, contextTask }: { finding: Finding; contextTask?: string }) {
  const steps = React.useMemo(
    () => parseSteps(finding.report ?? "", finding.evidence || finding.summary),
    [finding.evidence, finding.report, finding.summary],
  );
  const [traffic, setTraffic] = React.useState<FindingTrafficBinding[] | undefined>(undefined);
  const [loadedDetailsMap, setLoadedDetailsMap] = React.useState<Record<string, FindingTrafficDetail>>({});

  const overviewSections = ["概述", "影响与危害", "受影响范围"]
    .map((heading) => ({ heading, content: reportSection(finding.report ?? "", [heading]) }))
    .filter((item) => item.content);
  const evidenceSection = reportSection(finding.report ?? "", ["证据"]);
  const outcome = reportSection(finding.report ?? "", ["最终结果"]);
  const rootCause = reportSection(finding.report ?? "", ["根因分析"]);
  const remediation = reportSection(finding.report ?? "", ["修复建议"]);

  React.useEffect(() => {
    let active = true;
    setLoadedDetailsMap({});
    api
      .findingTraffic(finding.id, contextTask)
      .then((value) => {
        if (active) setTraffic(value.bindings);
      })
      .catch(() => {
        if (active) setTraffic([]);
      });
    return () => {
      active = false;
    };
  }, [contextTask, finding.id]);

  const handleDetailLoaded = React.useCallback((bindingId: string, detail: FindingTrafficDetail) => {
    setLoadedDetailsMap((prev) => {
      if (prev[bindingId] === detail) return prev;
      return { ...prev, [bindingId]: detail };
    });
  }, []);

  const { perStep, unassigned } = React.useMemo(() => resolveStepBindings(steps, traffic), [steps, traffic]);

  const orderedTrafficDetails = React.useMemo(() => {
    if (!traffic) return [];
    return traffic.map((b) => loadedDetailsMap[b.id]).filter((d): d is FindingTrafficDetail => Boolean(d));
  }, [loadedDetailsMap, traffic]);

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle>复现步骤与流量证据</CardTitle>
            <CardDescription>
              按步骤内引用的绑定编号自动匹配对应真实流量并直接内联展示；请求与响应框均可自由编辑、粘贴、复制或送入重发。
            </CardDescription>
          </div>
          <Badge variant={steps.length > 0 ? "secondary" : "outline"}>
            {steps.length} 个步骤 · {traffic?.length ?? finding.traffic_count ?? 0} 个数据包
          </Badge>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        {overviewSections.map((section) => (
          <div key={section.heading} className="rounded-lg bg-muted/30 px-3 py-2.5 text-sm">
            <Markdown text={`## ${section.heading}\n\n${section.content}`} />
          </div>
        ))}

        {steps.map((step, index) => {
          const stepBindings = perStep[index] ?? [];
          return (
            <div key={`${step.number}-${step.title}`} className="relative rounded-lg border bg-background p-4">
              <div className="min-w-0 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2">
                    <Badge variant="outline" className="shrink-0 font-medium">
                      步骤 {step.number}
                    </Badge>
                    <h3 className="min-w-0 break-words font-semibold text-sm leading-5">{step.title}</h3>
                  </div>
                  {stepBindings.length > 0 ? (
                    <Badge variant="secondary" className="font-mono text-[11px]">
                      已关联 {stepBindings.map((b) => `#${b.id}`).join("、")}
                    </Badge>
                  ) : null}
                </div>
                {step.body ? <Markdown text={step.body} /> : null}
                {stepBindings.length > 0 ? (
                  <div className="space-y-3 border-t pt-3">
                    {stepBindings.map((b) => (
                      <InlinePacketCard
                        key={`${step.number}-${b.id}`}
                        findingId={finding.id}
                        binding={b}
                        contextTask={contextTask}
                        defaultExpanded
                        onDetailLoaded={handleDetailLoaded}
                      />
                    ))}
                  </div>
                ) : (
                  <p className="border-t pt-2 text-xs text-muted-foreground">此步骤无直接关联的 HTTP 数据包。</p>
                )}
              </div>
            </div>
          );
        })}

        {unassigned.length > 0 ? (
          <div className="space-y-3 rounded-lg border border-dashed bg-muted/10 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-medium">其他已关联流量（{unassigned.length}）</h3>
              <span className="text-xs text-muted-foreground">未在具体步骤正文显式标号引用，保留完整报文供核对</span>
            </div>
            {unassigned.map((b) => (
              <InlinePacketCard
                key={`unassigned-${b.id}`}
                findingId={finding.id}
                binding={b}
                contextTask={contextTask}
                defaultExpanded
                onDetailLoaded={handleDetailLoaded}
              />
            ))}
          </div>
        ) : null}

        <FindingPythonPocCard
          findingId={finding.id}
          findingTitle={finding.name || finding.vulnclass || "未分类"}
          report={finding.report ?? ""}
          trafficDetails={orderedTrafficDetails}
        />

        {evidenceSection || outcome || rootCause || remediation ? (
          <div className="space-y-3 border-t pt-3">
            {evidenceSection ? <Markdown text={`## 证据\n\n${evidenceSection}`} /> : null}
            {outcome ? <Markdown text={`## 最终结果\n\n${outcome}`} /> : null}
            {rootCause ? <Markdown text={`## 根因分析\n\n${rootCause}`} /> : null}
            {remediation ? <Markdown text={`## 修复建议\n\n${remediation}`} /> : null}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

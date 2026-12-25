"use client";

import * as React from "react";

import { CheckIcon, ChevronDownIcon, ChevronRightIcon, Code2Icon, CopyIcon, DownloadIcon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import type { FindingTrafficDetail } from "@/lib/types";
import { copyText } from "@/lib/utils";

type ExtractedPythonPoc = {
  usageMarkdown: string;
  script: string;
  source: "report" | "generated";
  quickCommand: string;
};

function extractPocSection(report: string): string {
  const match = report.match(/^##\s+(?:Python\s*复现\s*PoC|复现\s*PoC|PoC)\s*$/im);
  if (!match || match.index === undefined) return "";
  const tail = report.slice(match.index + match[0].length);
  const end = tail.search(/^##\s+/m);
  return (end >= 0 ? tail.slice(0, end) : tail).trim();
}

function extractPythonFromReport(report: string, filename: string): ExtractedPythonPoc | null {
  const section = extractPocSection(report);
  if (!section) return null;
  const pyBlock = section.match(/```(?:python3?|py)\s*\n([\s\S]*?)```/i);
  if (!pyBlock) return null;
  const script = pyBlock[1].trim();
  if (!script) return null;
  const usageMarkdown = section.replace(pyBlock[0], "").trim();
  const cmdMatch = usageMarkdown.match(/`((?:python3?|uv run)\s+[^`]+)`/i);
  const quickCommand = cmdMatch ? cmdMatch[1] : `python3 ${filename}`;
  return {
    usageMarkdown,
    script: ensurePythonShebang(script),
    source: "report",
    quickCommand,
  };
}

function ensurePythonShebang(code: string): string {
  const trimmed = code.trim();
  if (trimmed.startsWith("#!")) return `${trimmed}\n`;
  return `#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\n${trimmed}\n`;
}

function parseHeadersFromHead(reqHead: string): Record<string, string> {
  const out: Record<string, string> = {};
  const lines = reqHead.replace(/\r\n/g, "\n").split("\n").slice(1);
  for (const line of lines) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim();
    if (!key) continue;
    const low = key.toLowerCase();
    // Skip transport-managed headers so requests/urllib computes them accurately.
    if (low === "content-length" || low === "host" || low === "connection" || low === "accept-encoding") {
      continue;
    }
    out[key] = val;
  }
  return out;
}

function pyStringLiteral(s: string): string {
  return JSON.stringify(s);
}

function synthesizePythonFromTraffic(
  findingId: string,
  findingTitle: string,
  details: FindingTrafficDetail[],
  filename: string,
): ExtractedPythonPoc | null {
  if (details.length === 0) return null;
  const firstUrl = details[0]?.binding.snapshot.url || "https://target.example";
  let defaultOrigin = firstUrl;
  try {
    const u = new URL(firstUrl);
    defaultOrigin = `${u.protocol}//${u.host}`;
  } catch {
    // Keep raw URL as fallback.
  }

  const stepSpecs = details.map((d, idx) => {
    const snap = d.binding.snapshot;
    let pathWithQuery = "/";
    try {
      const u = new URL(snap.url);
      pathWithQuery = `${u.pathname}${u.search}`;
    } catch {
      pathWithQuery = snap.url;
    }
    const headers = parseHeadersFromHead(snap.req_head || "");
    const body = d.request.binary ? "" : d.request.content || "";
    return {
      step: idx + 1,
      binding_id: d.binding.id,
      role: d.binding.role,
      method: snap.method || "GET",
      path: pathWithQuery,
      headers,
      body,
      expected_status: snap.status,
    };
  });

  const stepsJson = JSON.stringify(stepSpecs, null, 2);
  const script = `#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
执徐（ZHIXU）漏洞复现脚本 — Finding #${findingId}: ${findingTitle.replace(/"""/g, "'''")}
由已绑定的真实 HTTP 流量证据自动生成，仅限在授权范围内用于复现与修复验证。
"""
import argparse
import json
import sys
import urllib3
import requests

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_TARGET = ${pyStringLiteral(defaultOrigin)}
STEPS = json.loads(r'''${stepsJson.replace(/'''/g, "\\'\\'\\'")}''')


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay bound verification traffic for Finding #${findingId}")
    parser.add_argument("--target", default=DEFAULT_TARGET, help="目标根地址 (默认: %(default)s)")
    parser.add_argument("--proxy", default="", help="可选代理地址，如 http://127.0.0.1:8080")
    parser.add_argument("--cookie", default="", help="可选：覆盖请求中的 Cookie 头")
    parser.add_argument("--timeout", type=float, default=15.0, help="单次请求超时时间（秒）")
    args = parser.parse_args()

    session = requests.Session()
    session.verify = False
    if args.proxy:
        session.proxies = {"http": args.proxy, "https": args.proxy}

    base = args.target.rstrip("/")
    all_matched = True
    for s in STEPS:
        url = s["path"] if s["path"].startswith(("http://", "https://")) else f"{base}{s['path']}"
        headers = dict(s["headers"])
        if args.cookie:
            headers["Cookie"] = args.cookie
        body = s["body"].encode("utf-8") if s["body"] else None
        print(f"[Step {s['step']} | binding #{s['binding_id']}] {s['method']} {url}")
        resp = session.request(s["method"], url, headers=headers, data=body, timeout=args.timeout, allow_redirects=False)
        matched = resp.status_code == s["expected_status"]
        all_matched = all_matched and matched
        print(f"  -> HTTP {resp.status_code} (预期 {s['expected_status']}) | {len(resp.content)} bytes")
        preview = resp.text[:400].replace("\\n", " ")
        print(f"  -> Body 预览: {preview}")

    if all_matched:
        print("\\n[+] 所有步骤状态码均与历史取证一致，请结合上方响应正文确认漏洞是否仍可复现。")
        return 0
    print("\\n[!] 部分步骤状态码与取证结果不一致，目标可能已修复或需更新认证凭据。")
    return 1


if __name__ == "__main__":
    sys.exit(main())
`;

  const usageMarkdown = [
    "- **前置依赖**：`pip install requests`（Python 3.8+）。",
    `- **直接运行**：\`python3 ${filename} --target ${defaultOrigin}\``,
    "- **常用参数**：支持 `--proxy http://127.0.0.1:8080`（挂 Burp/代理观察）、`--cookie '...'`（替换登录态）、`--timeout 20`。",
    "- **结果判断**：脚本会按绑定顺序依次重放取证请求并对比 HTTP 状态码与响应预览，用于复现确认及修复回归验收。",
  ].join("\n");

  return {
    usageMarkdown,
    script,
    source: "generated",
    quickCommand: `python3 ${filename} --target ${defaultOrigin}`,
  };
}

export function FindingPythonPocCard({
  findingId,
  findingTitle,
  report,
  trafficDetails,
}: {
  findingId: string;
  findingTitle: string;
  report: string;
  trafficDetails?: FindingTrafficDetail[];
}) {
  const filename = `poc_finding_${findingId}.py`;
  const extracted = React.useMemo(() => {
    const fromReport = extractPythonFromReport(report || "", filename);
    if (fromReport) return fromReport;
    if (trafficDetails && trafficDetails.length > 0) {
      return synthesizePythonFromTraffic(findingId, findingTitle, trafficDetails, filename);
    }
    return null;
  }, [filename, findingId, findingTitle, report, trafficDetails]);

  const [open, setOpen] = React.useState(false);
  const [draft, setDraft] = React.useState("");
  const [copied, setCopied] = React.useState(false);

  React.useEffect(() => {
    if (extracted) {
      setDraft(extracted.script);
    }
  }, [extracted]);

  if (!extracted) return null;

  const currentScript = draft || extracted.script;

  function downloadScript() {
    const blob = new Blob([currentScript], { type: "text/x-python;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast.success(`已下载 ${filename}`);
  }

  async function copyScript() {
    const ok = await copyText(currentScript);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } else {
      toast.error("复制失败");
    }
  }

  return (
    <div className="rounded-lg border bg-muted/20">
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5">
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-7 gap-1.5 px-1.5 text-sm font-medium"
            aria-expanded={open}
            onClick={() => setOpen((v) => !v)}
          >
            {open ? <ChevronDownIcon className="size-4" /> : <ChevronRightIcon className="size-4" />}
            <Code2Icon className="size-4 text-primary" />
            Python 复现 PoC
          </Button>
          <Badge variant={extracted.source === "report" ? "secondary" : "outline"} className="text-[11px]">
            {extracted.source === "report" ? "报告生成" : "基于流量自动生成"}
          </Badge>
          <code className="hidden max-w-md truncate rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground sm:inline">
            {extracted.quickCommand}
          </code>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          <Button type="button" variant="ghost" size="sm" className="h-7 gap-1 px-2 text-xs" onClick={() => void copyScript()}>
            {copied ? <CheckIcon className="size-3.5" /> : <CopyIcon className="size-3.5" />}
            {copied ? "已复制" : "复制"}
          </Button>
          <Button type="button" variant="outline" size="sm" className="h-7 gap-1 px-2.5 text-xs" onClick={downloadScript}>
            <DownloadIcon className="size-3.5" />
            下载 {filename}
          </Button>
        </div>
      </div>

      {open ? (
        <div className="space-y-3 border-t bg-background/80 p-3">
          {extracted.usageMarkdown ? (
            <div className="rounded-md border bg-muted/20 px-3 py-2 text-xs">
              <p className="mb-1 font-medium text-foreground">使用说明</p>
              <Markdown text={extracted.usageMarkdown} />
            </div>
          ) : null}
          <div className="space-y-1">
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              <span>可直接在下方编辑参数后复制或点击右上角下载</span>
              <span className="font-mono">{filename}</span>
            </div>
            <textarea
              aria-label="Python 复现 PoC 代码"
              spellCheck={false}
              value={currentScript}
              onChange={(e) => setDraft(e.target.value)}
              className="min-h-[260px] max-h-[600px] w-full resize-y rounded-md border bg-background p-3 font-mono text-xs leading-relaxed text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
            />
          </div>
        </div>
      ) : null}
    </div>
  );
}

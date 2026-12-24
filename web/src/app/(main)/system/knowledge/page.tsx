"use client";

import * as React from "react";

import {
  BookOpenIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  CodeIcon,
  FileTextIcon,
  RefreshCwIcon,
  SearchIcon,
  SparklesIcon,
} from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Markdown } from "@/components/markdown";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Spinner } from "@/components/ui/spinner";
import {
  type KBBrowseItem,
  type KBBrowseResponse,
  type KBDocResponse,
  srcWorkbenchApi,
} from "@/lib/src-workbench-api";

const PAGE_SIZE = 50;

export default function KnowledgeBasePage() {
  const [queryInput, setQueryInput] = React.useState("");
  const [appliedQuery, setAppliedQuery] = React.useState("");
  const [bucket, setBucket] = React.useState("");
  const [offset, setOffset] = React.useState(0);
  const [listResp, setListResp] = React.useState<KBBrowseResponse | null>(null);
  const [loadingList, setLoadingList] = React.useState(false);
  const [reindexing, setReindexing] = React.useState(false);

  const [selected, setSelected] = React.useState<KBBrowseItem | null>(null);
  const [doc, setDoc] = React.useState<KBDocResponse | null>(null);
  const [loadingDoc, setLoadingDoc] = React.useState(false);
  const [rawView, setRawView] = React.useState(false);

  const fetchList = React.useCallback(async (q: string, bk: string, off: number) => {
    setLoadingList(true);
    try {
      const res = await srcWorkbenchApi.browseKnowledge({ q, bucket: bk, offset: off, limit: PAGE_SIZE });
      setListResp(res);
    } catch (e) {
      toast.error(`加载知识库失败：${(e as Error).message}`);
    } finally {
      setLoadingList(false);
    }
  }, []);

  React.useEffect(() => {
    void fetchList(appliedQuery, bucket, offset);
  }, [appliedQuery, bucket, fetchList, offset]);

  const openDoc = React.useCallback(async (item: KBBrowseItem) => {
    setSelected(item);
    setLoadingDoc(true);
    setRawView(false);
    try {
      const res = await srcWorkbenchApi.readKnowledgeDoc(item.root, item.rel_path);
      setDoc(res);
    } catch (e) {
      setDoc(null);
      toast.error(`读取文档失败：${(e as Error).message}`);
    } finally {
      setLoadingDoc(false);
    }
  }, []);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    setOffset(0);
    setAppliedQuery(queryInput.trim());
  };

  const handleReindex = async () => {
    setReindexing(true);
    try {
      const res = await srcWorkbenchApi.reindexKnowledge();
      const total = res.rebuilt?.reduce((s, r) => s + (r.doc_count || 0), 0) ?? res.kb_index?.doc_count ?? 0;
      toast.success(`知识库索引已重建：共 ${total.toLocaleString()} 篇文档`);
      void fetchList(appliedQuery, bucket, offset);
    } catch (e) {
      toast.error(`重建索引失败：${(e as Error).message}`);
    } finally {
      setReindexing(false);
    }
  };

  const total = listResp?.total ?? 0;
  const page = Math.floor(offset / PAGE_SIZE) + 1;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="flex flex-1 flex-col">
      <header className="sticky top-0 z-10 flex flex-col gap-2.5 border-b bg-background/95 px-4 py-3 backdrop-blur lg:px-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <SidebarTrigger className="-ml-1" />
            <BookOpenIcon className="size-4 text-primary" />
            <h1 className="text-sm font-semibold">宿主机共享离线知识库</h1>
            {listResp?.info?.ready ? (
              <Badge variant="outline" className="border-emerald-200 bg-emerald-50 text-[11px] text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-300">
                {listResp.info.doc_count.toLocaleString()} 篇文档 · {listResp.info.bucket_count} 个分区
              </Badge>
            ) : (
              <Badge variant="secondary" className="text-[11px]">
                未挂载
              </Badge>
            )}
            {(listResp?.info?.index_files?.length ?? 0) > 0 && (
              <Badge variant="secondary" className="hidden font-mono text-[10px] sm:inline-flex">
                KNOWLEDGE_INDEX.txt
              </Badge>
            )}
          </div>
          <Button size="sm" variant="outline" onClick={() => void handleReindex()} disabled={reindexing}>
            <RefreshCwIcon data-icon="inline-start" className={reindexing ? "animate-spin" : ""} />
            {reindexing ? "重建中…" : "重建索引"}
          </Button>
        </div>

        <form onSubmit={handleSearch} className="flex flex-wrap items-center gap-2">
          <div className="relative flex-1 min-w-[220px]">
            <SearchIcon className="pointer-events-none absolute left-2.5 top-2 size-4 text-muted-foreground" />
            <Input
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder="全文 / 路径检索（如 SSRF、JWT、IDOR、GraphQL、deserialization…）"
              className="h-8 pl-8 text-xs"
            />
          </div>
          <Button type="submit" size="sm" className="h-8 text-xs">
            搜索
          </Button>
          {appliedQuery && (
            <Button
              type="button"
              size="sm"
              variant="ghost"
              className="h-8 text-xs"
              onClick={() => {
                setQueryInput("");
                setAppliedQuery("");
                setOffset(0);
              }}
            >
              清空搜索
            </Button>
          )}
        </form>

        {listResp?.buckets && listResp.buckets.length > 0 && (
          <div className="no-scrollbar flex items-center gap-1.5 overflow-x-auto pb-0.5">
            <Button
              type="button"
              size="sm"
              variant={bucket === "" ? "default" : "outline"}
              className="h-6 shrink-0 px-2 text-[11px]"
              onClick={() => {
                setBucket("");
                setOffset(0);
              }}
            >
              全部 ({listResp.info.doc_count.toLocaleString()})
            </Button>
            {listResp.buckets.map((b) => {
              const isLearned = b.name.toLowerCase().endsWith("/learned");
              const isMech = b.name.toLowerCase().endsWith("/mechanisms");
              return (
                <Button
                  key={b.name}
                  type="button"
                  size="sm"
                  variant={bucket === b.name ? "default" : "outline"}
                  className="h-6 shrink-0 gap-1 px-2 font-mono text-[11px]"
                  onClick={() => {
                    setBucket(b.name);
                    setOffset(0);
                  }}
                >
                  {(isLearned || isMech) && <SparklesIcon className="size-3" />}
                  {b.name} ({b.count.toLocaleString()})
                </Button>
              );
            })}
          </div>
        )}
      </header>

      <div className="grid flex-1 gap-4 p-4 lg:grid-cols-12 lg:p-6">
        {/* Left: Document List */}
        <Card className="flex flex-col lg:col-span-5">
          <CardHeader className="flex-row items-center justify-between space-y-0 py-3">
            <CardTitle className="text-xs font-medium text-muted-foreground">
              {appliedQuery ? `命中 ${total.toLocaleString()} 篇（关键词：${appliedQuery}）` : `共 ${total.toLocaleString()} 篇文档`}
            </CardTitle>
            <div className="flex items-center gap-1">
              <Button
                size="icon-sm"
                variant="ghost"
                disabled={offset <= 0 || loadingList}
                onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}
              >
                <ChevronLeftIcon className="size-4" />
              </Button>
              <span className="text-[11px] tabular-nums text-muted-foreground">
                {page} / {totalPages}
              </span>
              <Button
                size="icon-sm"
                variant="ghost"
                disabled={offset + PAGE_SIZE >= total || loadingList}
                onClick={() => setOffset((o) => o + PAGE_SIZE)}
              >
                <ChevronRightIcon className="size-4" />
              </Button>
            </div>
          </CardHeader>
          <CardContent className="flex-1 overflow-auto p-2 pt-0">
            {loadingList ? (
              <div className="flex items-center justify-center py-12 text-xs text-muted-foreground">
                <Spinner className="mr-2" /> 加载中…
              </div>
            ) : !listResp?.items?.length ? (
              <p className="py-12 text-center text-xs text-muted-foreground">暂无匹配文档。</p>
            ) : (
              <div className="space-y-1">
                {listResp.items.map((item) => {
                  const active = selected?.root === item.root && selected?.rel_path === item.rel_path;
                  return (
                    <button
                      key={`${item.root}:${item.rel_path}`}
                      type="button"
                      onClick={() => void openDoc(item)}
                      className={`w-full rounded-md border px-2.5 py-2 text-left transition-colors ${
                        active ? "border-primary bg-primary/5" : "border-transparent hover:bg-muted/60"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate text-xs font-medium">{item.title}</span>
                        <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
                          {item.bucket}
                        </Badge>
                      </div>
                      <div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">
                        {item.rel_path}
                      </div>
                      {item.snippet && (
                        <p className="mt-1 line-clamp-2 text-[11px] text-muted-foreground">{item.snippet}</p>
                      )}
                    </button>
                  );
                })}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Right: Document Viewer */}
        <Card className="flex flex-col lg:col-span-7">
          <CardHeader className="flex-row items-center justify-between space-y-0 border-b py-3">
            <div className="min-w-0">
              <CardTitle className="flex items-center gap-1.5 truncate text-sm">
                <FileTextIcon className="size-4 shrink-0 text-muted-foreground" />
                {doc?.title ?? "选择左侧文档查看正文"}
              </CardTitle>
              {doc && (
                <p className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">
                  {doc.root}/{doc.rel_path} · {(doc.size / 1024).toFixed(1)} KB
                </p>
              )}
            </div>
            {doc && (
              <div className="flex shrink-0 items-center gap-1.5">
                {doc.ext === ".md" && (
                  <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => setRawView((v) => !v)}>
                    <CodeIcon className="mr-1 size-3" />
                    {rawView ? "渲染视图" : "原文"}
                  </Button>
                )}
                <CopyButton text={doc.content} successMessage="已复制文档正文" />
              </div>
            )}
          </CardHeader>
          <CardContent className="flex-1 overflow-auto p-4">
            {loadingDoc ? (
              <div className="flex items-center justify-center py-16 text-xs text-muted-foreground">
                <Spinner className="mr-2" /> 正在读取文档…
              </div>
            ) : !doc ? (
              <div className="py-16 text-center text-xs text-muted-foreground">
                点击左侧任意文档即可在此只读预览（支持 Markdown 渲染、全文检索与分区筛选；`learned/` 目录收录漏洞确认后自动脱敏沉淀的机理卡）。
              </div>
            ) : (
              <div className="space-y-3">
                {doc.truncated && (
                  <Alert>
                    <AlertDescription className="text-xs">
                      文档体积超过 256 KB，当前仅展示前 256 KB 内容。
                    </AlertDescription>
                  </Alert>
                )}
                {doc.ext === ".md" && !rawView ? (
                  <Markdown text={doc.content} />
                ) : (
                  <pre className="overflow-auto rounded-md bg-muted p-3 font-mono text-xs whitespace-pre-wrap">
                    {doc.content}
                  </pre>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

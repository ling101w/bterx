"use client";

import * as React from "react";

import { FileTextIcon, PlugIcon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { type ConnectorManifest, srcWorkbenchApi } from "@/lib/src-workbench-api";

const FILE_IMPORTERS: { id: string; label: string }[] = [
  { id: "har", label: "HAR 1.2 抓包" },
  { id: "burp_xml", label: "Burp XML 导出" },
  { id: "caido", label: "Caido 导出" },
  { id: "postman", label: "Postman v2.1 集合" },
  { id: "bbot", label: "BBOT JSONL" },
  { id: "bbrf", label: "BBRF JSON" },
  { id: "reconftw", label: "ReconFTW 输出" },
  { id: "cloud_inventory", label: "云资产清单" },
];

export function AssetsImportPanel({
  taskId,
  refreshSignal = 0,
  onImported,
}: {
  taskId: string;
  refreshSignal?: number;
  onImported?: () => void;
}) {
  // External files & connectors
  const [manifests, setManifests] = React.useState<ConnectorManifest[]>([]);
  const [importConn, setImportConn] = React.useState("har");
  const [importContent, setImportContent] = React.useState("");
  const [importPreviewOnly, setImportPreviewOnly] = React.useState(true);
  const [importBusy, setImportBusy] = React.useState(false);
  const [importOut, setImportOut] = React.useState("");
  const fileInputRef = React.useRef<HTMLInputElement>(null);

  // OpenAPI / Swagger
  const [openApiText, setOpenApiText] = React.useState("");
  const [openApiSeed, setOpenApiSeed] = React.useState(true);
  const [openApiBusy, setOpenApiBusy] = React.useState(false);
  const [openApiOut, setOpenApiOut] = React.useState("");
  const openApiFileRef = React.useRef<HTMLInputElement>(null);

  // GraphQL / gRPC
  const [gqlProto, setGqlProto] = React.useState<"graphql" | "grpc">("graphql");
  const [gqlPayload, setGqlPayload] = React.useState("");
  const [gqlBusy, setGqlBusy] = React.useState(false);
  const [gqlOut, setGqlOut] = React.useState("");

  React.useEffect(() => {
    void srcWorkbenchApi
      .connectorManifests()
      .then((res) => setManifests(res.manifests ?? []))
      .catch(() => setManifests([]));
  }, [refreshSignal]);

  const readLocalFile = (file: File | undefined, onText: (text: string) => void) => {
    if (!file) return;
    if (file.size > 8 * 1024 * 1024) {
      toast.error("文件超过 8 MB，请拆分后导入");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      onText(typeof reader.result === "string" ? reader.result : "");
      toast.success(`已读取文件 ${file.name}`);
    };
    reader.onerror = () => toast.error("读取文件失败");
    reader.readAsText(file);
  };

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {/* External Asset & Traffic File Importers */}
      <Card className="lg:col-span-2">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm">
            <PlugIcon className="size-4" />
            导入外部资产与抓包文件
            {manifests.length > 0 && (
              <Badge variant="secondary" className="text-[11px] font-normal">
                已支持 {manifests.length} 个数据源
              </Badge>
            )}
          </CardTitle>
          <CardDescription>
            支持导入 HAR / Burp XML / Caido / Postman / BBOT / BBRF / ReconFTW / 云资产清单。默认先预览再入库；导入的抓包仅标为「已导入」，不会冒充「已实测」。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3 text-xs">
          {manifests.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {manifests.map((m) => (
                <Badge
                  key={m.connector_id}
                  variant="outline"
                  className="font-mono text-[11px] font-normal"
                  title={`${m.source_schema}${m.default_base_url ? ` · ${m.default_base_url}` : ""}`}
                >
                  {m.connector_id} · {m.kind === "online" ? "在线引擎" : "文件导入"}
                </Badge>
              ))}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <Select value={importConn} onValueChange={setImportConn}>
              <SelectTrigger className="h-8 w-44 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {FILE_IMPORTERS.map((item) => (
                  <SelectItem key={item.id} value={item.id}>
                    {item.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>

            <input
              ref={fileInputRef}
              type="file"
              className="hidden"
              accept=".har,.xml,.json,.jsonl,.txt,.log"
              onChange={(e) => {
                readLocalFile(e.target.files?.[0], setImportContent);
                e.target.value = "";
              }}
            />
            <Button size="sm" variant="outline" type="button" onClick={() => fileInputRef.current?.click()}>
              <UploadIcon data-icon="inline-start" />
              选择本地文件
            </Button>

            <label className="flex items-center gap-1.5">
              <Checkbox checked={importPreviewOnly} onCheckedChange={(c) => setImportPreviewOnly(c === true)} />
              仅预览解析结果（暂不入库）
            </label>

            <Button
              size="sm"
              disabled={importBusy || !importContent.trim()}
              onClick={async () => {
                setImportBusy(true);
                try {
                  const res = await srcWorkbenchApi.connectorImport(taskId, {
                    connector_id: importConn,
                    content: importContent,
                    preview_only: importPreviewOnly,
                  });
                  setImportOut(JSON.stringify(res, null, 2));
                  toast.success(importPreviewOnly ? "预览解析完成" : "导入并入库完成");
                  if (!importPreviewOnly) onImported?.();
                } catch (e) {
                  toast.error((e as Error).message);
                } finally {
                  setImportBusy(false);
                }
              }}
            >
              {importBusy ? "处理中…" : importPreviewOnly ? "预览解析" : "确认导入"}
            </Button>
          </div>

          <Textarea
            rows={5}
            value={importContent}
            onChange={(e) => setImportContent(e.target.value)}
            placeholder="粘贴 HAR / Burp XML / Postman / BBOT 等文本内容，或点击上方「选择本地文件」…"
            className="font-mono text-xs"
          />
          {importOut && (
            <pre className="max-h-56 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">{importOut}</pre>
          )}
        </CardContent>
      </Card>

      {/* OpenAPI / Swagger */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm">
            <FileTextIcon className="size-4" />
            导入 OpenAPI / Swagger 接口文档
          </CardTitle>
          <CardDescription>
            解析 OpenAPI 3.x 或 Swagger 2.0（YAML / JSON），自动拦截外部 $ref 防 SSRF，可选自动写入接口待测清单供 Worker 逐项测试。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2.5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <input
              ref={openApiFileRef}
              type="file"
              className="hidden"
              accept=".yaml,.yml,.json,.txt"
              onChange={(e) => {
                readLocalFile(e.target.files?.[0], setOpenApiText);
                e.target.value = "";
              }}
            />
            <Button size="sm" variant="outline" type="button" onClick={() => openApiFileRef.current?.click()}>
              <UploadIcon data-icon="inline-start" />
              选择文档文件
            </Button>
            <label className="flex items-center gap-1.5">
              <Checkbox checked={openApiSeed} onCheckedChange={(c) => setOpenApiSeed(c === true)} />
              自动加入接口待测清单
            </label>
            <Button
              size="sm"
              disabled={openApiBusy || !openApiText.trim()}
              onClick={async () => {
                setOpenApiBusy(true);
                try {
                  const res = await srcWorkbenchApi.ingestOpenAPI(taskId, {
                    spec_text: openApiText,
                    seed_coverage: openApiSeed,
                  });
                  setOpenApiOut(JSON.stringify(res, null, 2));
                  toast.success("接口文档解析完成");
                  onImported?.();
                } catch (e) {
                  toast.error((e as Error).message);
                } finally {
                  setOpenApiBusy(false);
                }
              }}
            >
              {openApiBusy ? "解析中…" : "解析接口文档"}
            </Button>
          </div>
          <Textarea
            rows={6}
            value={openApiText}
            onChange={(e) => setOpenApiText(e.target.value)}
            placeholder="粘贴 OpenAPI YAML 或 JSON 接口文档…"
            className="font-mono text-xs"
          />
          {openApiOut && (
            <pre className="max-h-48 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">{openApiOut}</pre>
          )}
        </CardContent>
      </Card>

      {/* GraphQL / gRPC */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm">
            <FileTextIcon className="size-4" />
            解析 GraphQL / gRPC 接口定义
          </CardTitle>
          <CardDescription>
            从 GraphQL Introspection JSON 或 gRPC `.proto` 契约中提取可测接口操作。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <Select value={gqlProto} onValueChange={(v) => setGqlProto(v as "graphql" | "grpc")}>
              <SelectTrigger className="h-8 w-36 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="graphql">GraphQL</SelectItem>
                <SelectItem value="grpc">gRPC (.proto)</SelectItem>
              </SelectContent>
            </Select>
            <Button
              size="sm"
              disabled={gqlBusy || !gqlPayload.trim()}
              onClick={async () => {
                setGqlBusy(true);
                try {
                  const res = await srcWorkbenchApi.ingestGraphQLGRPC(taskId, {
                    protocol: gqlProto,
                    payload: gqlPayload,
                  });
                  setGqlOut(JSON.stringify(res, null, 2));
                  toast.success("接口操作提取完成");
                } catch (e) {
                  toast.error((e as Error).message);
                } finally {
                  setGqlBusy(false);
                }
              }}
            >
              {gqlBusy ? "提取中…" : "提取接口"}
            </Button>
          </div>
          <Textarea
            rows={6}
            value={gqlPayload}
            onChange={(e) => setGqlPayload(e.target.value)}
            placeholder="粘贴 GraphQL Introspection JSON 或 .proto 定义…"
            className="font-mono text-xs"
          />
          {gqlOut && (
            <pre className="max-h-48 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">{gqlOut}</pre>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

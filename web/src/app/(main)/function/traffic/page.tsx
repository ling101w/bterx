"use client";

import * as React from "react";

import { useSearchParams } from "next/navigation";

import { ActivityIcon, RepeatIcon } from "lucide-react";

import { useRepeaterStore } from "@/components/repeater/repeater-store";
import { RepeaterWorkspace } from "@/components/repeater/repeater-workspace";
import { TrafficHistory } from "@/components/traffic-history";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

type TrafficTab = "history" | "repeater";

function normalizeTrafficTab(raw: string | null): TrafficTab {
  return raw === "repeater" ? "repeater" : "history";
}

function TrafficPageInner() {
  const searchParams = useSearchParams();
  const tabParam = searchParams.get("tab");
  const [activeTab, setActiveTab] = React.useState<TrafficTab>(() => normalizeTrafficTab(tabParam));

  React.useEffect(() => {
    setActiveTab(normalizeTrafficTab(tabParam));
  }, [tabParam]);

  const { workspace, hydrate } = useRepeaterStore();
  React.useEffect(() => {
    hydrate();
  }, [hydrate]);
  const repeaterCount = workspace?.tabs.length ?? 0;

  const switchTab = React.useCallback((next: string) => {
    const target = normalizeTrafficTab(next);
    setActiveTab(target);
    if (typeof window !== "undefined") {
      const nextUrl = target === "repeater" ? "/function/traffic/?tab=repeater" : "/function/traffic/";
      if (window.location.pathname + window.location.search !== nextUrl) {
        window.history.replaceState(window.history.state, "", nextUrl);
      }
    }
  }, []);

  return (
    <Tabs value={activeTab} onValueChange={switchTab} className="flex min-h-0 flex-1 flex-col gap-3">
      <div className="relative z-10 flex flex-wrap items-center justify-between gap-2 border-b pb-2.5">
        <TabsList>
          <TabsTrigger value="history" className="gap-1.5" onClick={() => switchTab("history")}>
            <ActivityIcon className="size-3.5" />
            流量记录
          </TabsTrigger>
          <TabsTrigger value="repeater" className="gap-1.5" onClick={() => switchTab("repeater")}>
            <RepeatIcon className="size-3.5" />
            请求重发
            {repeaterCount > 0 ? (
              <Badge variant="secondary" className="ml-0.5 h-4 px-1.5 font-mono text-[10px]">
                {repeaterCount}
              </Badge>
            ) : null}
          </TabsTrigger>
        </TabsList>
      </div>

      <TabsContent value="history" className="mt-0 flex min-h-0 flex-1 flex-col">
        <TrafficHistory onOpenRepeater={() => switchTab("repeater")} />
      </TabsContent>

      <TabsContent value="repeater" className="mt-0 flex min-h-0 flex-1 flex-col">
        <RepeaterWorkspace embedded />
      </TabsContent>
    </Tabs>
  );
}

export default function TrafficPage() {
  return (
    <React.Suspense fallback={null}>
      <TrafficPageInner />
    </React.Suspense>
  );
}

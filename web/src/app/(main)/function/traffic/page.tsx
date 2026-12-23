"use client";

import * as React from "react";

import { useRouter, useSearchParams } from "next/navigation";

import { ActivityIcon, RepeatIcon } from "lucide-react";

import { useRepeaterStore } from "@/components/repeater/repeater-store";
import { RepeaterWorkspace } from "@/components/repeater/repeater-workspace";
import { TrafficHistory } from "@/components/traffic-history";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

type TrafficTab = "history" | "repeater";

function TrafficPageInner() {
  const searchParams = useSearchParams();
  const router = useRouter();
  const tabParam = searchParams.get("tab");
  const activeTab: TrafficTab = tabParam === "repeater" ? "repeater" : "history";

  const { workspace, hydrate } = useRepeaterStore();
  React.useEffect(() => {
    hydrate();
  }, [hydrate]);
  const repeaterCount = workspace?.tabs.length ?? 0;

  const switchTab = React.useCallback(
    (next: string) => {
      const target: TrafficTab = next === "repeater" ? "repeater" : "history";
      router.replace(target === "repeater" ? "/function/traffic?tab=repeater" : "/function/traffic", {
        scroll: false,
      });
    },
    [router],
  );

  return (
    <Tabs value={activeTab} onValueChange={switchTab} className="flex min-h-0 flex-1 flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2.5">
        <TabsList>
          <TabsTrigger value="history" className="gap-1.5">
            <ActivityIcon className="size-3.5" />
            流量记录
          </TabsTrigger>
          <TabsTrigger value="repeater" className="gap-1.5">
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

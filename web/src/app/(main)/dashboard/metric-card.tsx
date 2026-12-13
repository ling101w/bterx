import type { ReactNode } from "react";

import type { LucideIcon } from "lucide-react";

import { Card } from "@/components/ui/card";

interface MetricCardProps {
  icon: LucideIcon;
  label: string;
  value: ReactNode;
  children: ReactNode;
}

export function MetricCard({ icon: Icon, label, value, children }: MetricCardProps) {
  return (
    <Card className="min-w-0 gap-2 px-4 last:col-span-2 xl:last:col-span-1">
      <div className="flex items-center justify-between gap-2 text-xs font-medium text-muted-foreground">
        {label}
        <span className="grid size-7 place-items-center rounded-lg bg-primary/10 text-primary">
          <Icon aria-hidden className="size-4" strokeWidth={1.75} />
        </span>
      </div>
      <div className="flex flex-wrap items-baseline gap-1.5 text-2xl font-semibold tracking-tight tabular-nums">
        {value}
      </div>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">{children}</div>
    </Card>
  );
}

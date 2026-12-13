import { CircleAlert } from "lucide-react";

import { Progress } from "@/components/ui/progress";
import type { Task } from "@/lib/types";

// All three surfaces consume the same server projection. A missing reading
// must not look like a measured zero or an assertion that a goal was met.
export function TaskProgress({
  task,
  compact = false,
}: {
  task?: Pick<Task, "goals_met" | "goals_total" | "goals_review"> | null;
  compact?: boolean;
}) {
  const total = task?.goals_total;
  const met = task?.goals_met;
  const review = task?.goals_review ?? 0;
  if (total == null || met == null || total === 0) {
    return <span className="text-xs text-muted-foreground">{total === 0 && !compact ? "暂无目标" : "—"}</span>;
  }

  return (
    <div className="inline-flex max-w-full flex-col gap-1.5 text-xs tabular-nums">
      <div className="flex items-center gap-2">
        {!compact && <span className="text-muted-foreground">目标</span>}
        <Progress aria-label="目标达成率" value={Math.round((met / total) * 100)} className="h-1.5 w-14" />
        <span className="font-medium text-foreground">
          {met}/{total}
        </span>
      </div>
      {review > 0 && (
        <span
          className="inline-flex items-center gap-1 text-amber-800 dark:text-amber-300"
          title="缺少当前有效证明，保留原始记录"
        >
          <CircleAlert aria-hidden className="size-3" />
          {review} 项待复核
        </span>
      )}
    </div>
  );
}

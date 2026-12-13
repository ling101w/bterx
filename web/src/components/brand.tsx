import Image from "next/image";

import { APP_CONFIG } from "@/config/app-config";
import { cn } from "@/lib/utils";

export function Brand({ className }: { className?: string }) {
  return (
    <span className={cn("flex items-center gap-2.5", className)}>
      <Image src="/logo.svg" alt="" width={32} height={32} unoptimized className="size-8 shrink-0" />
      <span className="text-lg font-bold tracking-[0.12em] group-data-[collapsible=icon]:sr-only">
        {APP_CONFIG.name}
      </span>
    </span>
  );
}

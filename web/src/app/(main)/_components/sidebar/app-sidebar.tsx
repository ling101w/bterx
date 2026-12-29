"use client";

import Link from "next/link";

import { useShallow } from "zustand/react/shallow";

import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { ZhixuLogo } from "@/components/zhixu-logo";
import { APP_CONFIG } from "@/config/app-config";
import { useCurrentUser } from "@/hooks/use-current-user";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

import { NavMain } from "./nav-main";
import { NavUser } from "./nav-user";

function SidebarBrandHeader() {
  const { toggleSidebar } = useSidebar();

  return (
    <SidebarHeader className="flex h-12 justify-center border-sidebar-border/80 border-b px-3 py-0 group-data-[collapsible=icon]:px-2">
      <SidebarMenu>
        <SidebarMenuItem className="flex items-center justify-between gap-1">
          <SidebarMenuButton
            asChild
            size="lg"
            className="h-8 flex-1 px-1.5 hover:bg-transparent active:bg-transparent group-data-[collapsible=icon]:size-8! group-data-[collapsible=icon]:justify-center group-data-[collapsible=icon]:p-0!"
          >
            <Link prefetch={false} href="/function/tasks" className="flex items-center gap-2.5">
              <ZhixuLogo size={26} className="size-[26px]! shrink-0" />
              <div className="flex items-baseline gap-1.5 overflow-hidden group-data-[collapsible=icon]:hidden">
                <span className="truncate font-bold text-[17px] text-sidebar-foreground tracking-[0.06em]">
                  {APP_CONFIG.name}
                </span>
                <span className="shrink-0 font-semibold text-[11px] text-muted-foreground tracking-[0.14em]">
                  {APP_CONFIG.enName}
                </span>
              </div>
            </Link>
          </SidebarMenuButton>
          <button
            type="button"
            onClick={toggleSidebar}
            title="收起侧边栏"
            aria-label="收起侧边栏"
            className="flex size-7 shrink-0 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-sidebar-accent hover:text-sidebar-accent-foreground group-data-[collapsible=icon]:hidden"
          >
            <svg
              className="size-4"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.75"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M5 5v14" />
              <path d="M16 7l-5 5 5 5" />
            </svg>
          </button>
        </SidebarMenuItem>
      </SidebarMenu>
    </SidebarHeader>
  );
}

export function AppSidebar({ ...props }: React.ComponentProps<typeof Sidebar>) {
  const currentUser = useCurrentUser();
  const { sidebarVariant, sidebarCollapsible, isSynced } = usePreferencesStore(
    useShallow((s) => ({
      sidebarVariant: s.sidebarVariant,
      sidebarCollapsible: s.sidebarCollapsible,
      isSynced: s.isSynced,
    })),
  );

  const variant = isSynced ? sidebarVariant : props.variant;
  const collapsible = isSynced ? sidebarCollapsible : props.collapsible;

  return (
    <Sidebar {...props} variant={variant} collapsible={collapsible}>
      <SidebarBrandHeader />
      <SidebarContent className="gap-1 px-2 py-1.5 group-data-[collapsible=icon]:px-0">
        <NavMain items={sidebarItems} />
      </SidebarContent>
      <SidebarFooter className="border-sidebar-border/80 border-t px-3 py-2 group-data-[collapsible=icon]:px-2">
        <NavUser user={currentUser} />
      </SidebarFooter>
    </Sidebar>
  );
}

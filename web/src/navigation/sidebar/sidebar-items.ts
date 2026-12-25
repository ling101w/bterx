import {
  NavAgentsIcon,
  NavApprovalsIcon,
  NavAssetInterceptIcon,
  NavAssetsIcon,
  NavChatIcon,
  NavCommandsIcon,
  NavDashboardIcon,
  NavFindingsIcon,
  type NavIconComponent,
  NavInterceptIcon,
  NavKnowledgeIcon,
  NavLLMIcon,
  NavLLMRecordsIcon,
  NavLogsIcon,
  NavMCPIcon,
  NavNotifyIcon,
  NavSchedulesIcon,
  NavSettingsIcon,
  NavSkillsIcon,
  NavSyncIcon,
  NavTasksIcon,
  NavToolsIcon,
  NavTrafficIcon,
  NavWorkspaceIcon,
} from "@/components/zhixu-nav-icons";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: NavIconComponent;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: NavIconComponent;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "功能",
    items: [
      { id: "dashboard", title: "仪表盘", url: "/dashboard", icon: NavDashboardIcon },
      { id: "chat", title: "对话", url: "/chat", icon: NavChatIcon },
      { id: "tasks", title: "任务", url: "/function/tasks", icon: NavTasksIcon },
      { id: "schedules", title: "计划任务", url: "/function/schedules", icon: NavSchedulesIcon },
      { id: "findings", title: "发现", url: "/function/findings", icon: NavFindingsIcon },
      { id: "traffic", title: "流量", url: "/function/traffic", icon: NavTrafficIcon },
      { id: "commands", title: "工具执行", url: "/function/commands", icon: NavCommandsIcon },
      { id: "llm-records", title: "LLM 录制", url: "/function/llm-records", icon: NavLLMRecordsIcon },
      { id: "assets", title: "资产", url: "/function/assets", icon: NavAssetsIcon },
      { id: "sync", title: "资产同步", url: "/function/sync", icon: NavSyncIcon },
      { id: "workspace", title: "工作空间", url: "/function/workspace", icon: NavWorkspaceIcon },
    ],
  },
  {
    id: 2,
    label: "系统",
    items: [
      { id: "llm", title: "LLM", url: "/system/llm", icon: NavLLMIcon },
      { id: "agents", title: "Agent", url: "/system/agents", icon: NavAgentsIcon },
      { id: "mcp", title: "MCP", url: "/system/mcp", icon: NavMCPIcon },
      { id: "skills", title: "Skill", url: "/system/skills", icon: NavSkillsIcon },
      { id: "knowledge", title: "知识库", url: "/system/knowledge", icon: NavKnowledgeIcon },
      { id: "tools", title: "工具", url: "/system/tools", icon: NavToolsIcon },
      { id: "notify", title: "通知推送", url: "/system/notify", icon: NavNotifyIcon },
      { id: "intercept", title: "拦截规则", url: "/system/intercept", icon: NavInterceptIcon },
      { id: "asset-intercept", title: "资产拦截", url: "/system/intercept/assets", icon: NavAssetInterceptIcon },
      { id: "approvals", title: "审批记录", url: "/system/intercept/approvals", icon: NavApprovalsIcon },
      { id: "logs", title: "日志", url: "/system/logs", icon: NavLogsIcon },
      { id: "settings", title: "系统配置", url: "/system/settings", icon: NavSettingsIcon },
    ],
  },
];

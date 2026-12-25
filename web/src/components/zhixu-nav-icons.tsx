import type * as React from "react";

export type NavIconProps = React.SVGProps<SVGSVGElement>;
export type NavIconComponent = React.ComponentType<NavIconProps>;

const TINT =
  "fill-current/[0.08] transition-colors group-data-[active=true]/menu-button:fill-[#c84b31]/[0.14] dark:group-data-[active=true]/menu-button:fill-[#e05a3e]/[0.18]";
const ACCENT_FILL =
  "fill-current/60 transition-colors group-hover/menu-button:fill-[#c84b31] group-data-[active=true]/menu-button:fill-[#c84b31] dark:group-hover/menu-button:fill-[#e05a3e] dark:group-data-[active=true]/menu-button:fill-[#e05a3e]";
const ACCENT_STROKE =
  "stroke-current/75 transition-colors group-hover/menu-button:stroke-[#c84b31] group-data-[active=true]/menu-button:stroke-[#c84b31] dark:group-hover/menu-button:stroke-[#e05a3e] dark:group-data-[active=true]/menu-button:stroke-[#e05a3e]";

function IconBase({ children, className, ...props }: NavIconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.65}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
      {...props}
    >
      {children}
    </svg>
  );
}

/** 仪表盘 — 半圆精密仪表 + 指针 */
export function NavDashboardIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <path d="M3.5 17.5a8.5 8.5 0 0 1 17 0Z" stroke="none" className={TINT} />
      <path d="M3.5 17.5a8.5 8.5 0 0 1 17 0" />
      <path d="M7.2 12.2l1.2 1.1M12 9v1.5M16.8 12.2l-1.2 1.1" strokeWidth={1.45} />
      <path d="M12 17.5l4-5" className={ACCENT_STROKE} />
      <circle cx="12" cy="17.5" r="1.8" stroke="none" className={ACCENT_FILL} />
    </IconBase>
  );
}

/** 对话 — 双层气泡 */
export function NavChatIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <path d="M4.5 9.5a5.5 5.5 0 0 1 11 0c0 2.9-2.5 5.2-5.5 5.2H6.8L4.5 17v-7.5Z" className={TINT} />
      <path d="M15.5 9.5c2.2.3 4 2.1 4 4.4v5.6l-2.3-2h-3.2c-1.8 0-3.3-.9-4-2.2" />
      <circle cx="8.2" cy="9.6" r="0.95" stroke="none" className={ACCENT_FILL} />
      <circle cx="11.6" cy="9.6" r="0.95" stroke="none" className={ACCENT_FILL} />
    </IconBase>
  );
}

/** 任务 — 旗帜标靶 */
export function NavTasksIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <path d="M6 4.5h11.5l-2.2 4.5 2.2 4.5H6V4.5Z" className={TINT} />
      <path d="M6 20V4.5" />
      <path d="M6 4.5h11.5l-2.2 4.5 2.2 4.5H6" className={ACCENT_STROKE} />
      <circle cx="10.2" cy="9" r="1.2" stroke="none" className={ACCENT_FILL} />
    </IconBase>
  );
}

/** 计划任务 — 双铃闹钟 */
export function NavSchedulesIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <circle cx="12" cy="13" r="7" className={TINT} />
      <path d="M5.5 5.5 8 7.5M18.5 5.5 16 7.5M7 18.8 5.5 20.5M17 18.8l1.5 1.7" />
      <path d="M12 9.5V13l2.6 1.6" className={ACCENT_STROKE} />
      <circle cx="12" cy="13" r="1.1" stroke="none" className={ACCENT_FILL} />
    </IconBase>
  );
}

/** 发现 — 放大镜 + 菱形星芒 */
export function NavFindingsIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <circle cx="10.8" cy="10.8" r="6.8" className={TINT} />
      <path d="M16 16l4.2 4.2" />
      <path
        d="M10.8 7.6l.85 2.35 2.35.85-2.35.85-.85 2.35-.85-2.35-2.35-.85 2.35-.85.85-2.35Z"
        stroke="none"
        className={ACCENT_FILL}
      />
    </IconBase>
  );
}

/** 流量 — 折线跃迁节点 */
export function NavTrafficIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <path d="M5.8 16.5l4.4-4 3.6 2 4.6-6.2" />
      <circle cx="5" cy="17.2" r="2" className={TINT} />
      <circle cx="11.5" cy="12" r="2" className={TINT} />
      <circle cx="19" cy="7.2" r="2.2" stroke="none" className={ACCENT_FILL} />
    </IconBase>
  );
}

/** 工具执行 — 速度线 + 执行箭头 */
export function NavCommandsIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <path d="M3.5 9h4M2.5 12h5.5M4.5 15h3" strokeWidth={1.55} />
      <path d="M11 6.8l9.2 5.2L11 17.2V6.8Z" className={TINT} />
      <path d="M11 6.8l9.2 5.2L11 17.2V6.8Z" className={ACCENT_STROKE} />
    </IconBase>
  );
}

/** LLM 录制 — 双轴磁带录制器 */
export function NavLLMRecordsIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <rect x="3" y="6" width="18" height="12" rx="2.6" className={TINT} />
      <circle cx="8.5" cy="12" r="2.2" />
      <circle cx="15.5" cy="12" r="2.2" />
      <path d="M8.5 14.2h7" strokeWidth={1.45} />
      <circle cx="8.5" cy="12" r="0.9" stroke="none" className={ACCENT_FILL} />
      <circle cx="15.5" cy="12" r="0.9" stroke="none" className={ACCENT_FILL} />
    </IconBase>
  );
}

/** 资产 — 三层数据圆柱堆栈 */
export function NavAssetsIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <ellipse cx="12" cy="6.2" rx="7" ry="2.7" className={TINT} />
      <path d="M5 6.2v11.6c0 1.5 3.1 2.7 7 2.7s7-1.2 7-2.7V6.2" />
      <path d="M5 12c0 1.5 3.1 2.7 7 2.7s7-1.2 7-2.7" />
      <circle cx="15.5" cy="15.2" r="1.1" stroke="none" className={ACCENT_FILL} />
    </IconBase>
  );
}

/** 资产同步 — 错位双向箭头 */
export function NavSyncIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <path d="M4.5 9h14.5l-3.4-3.4" className={ACCENT_STROKE} />
      <path d="M19.5 15H5l3.4 3.4" />
    </IconBase>
  );
}

/** 工作空间 — 极简宽屏工作台 */
export function NavWorkspaceIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <rect x="3" y="4.5" width="18" height="12" rx="2.2" className={TINT} />
      <path d="M9 20h6M12 16.5V20" />
      <path d="M7 9.5h4.5M7 12.5h2.5" strokeWidth={1.5} className={ACCENT_STROKE} />
    </IconBase>
  );
}

/** LLM — 三轨道原子 */
export function NavLLMIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <ellipse cx="12" cy="12" rx="8.5" ry="3.6" transform="rotate(32 12 12)" strokeWidth={1.45} />
      <ellipse cx="12" cy="12" rx="8.5" ry="3.6" transform="rotate(-32 12 12)" strokeWidth={1.45} />
      <ellipse cx="12" cy="12" rx="3.6" ry="8.5" strokeWidth={1.45} />
      <circle cx="12" cy="12" r="2.1" stroke="none" className={ACCENT_FILL} />
    </IconBase>
  );
}

/** Agent — 几何火箭 */
export function NavAgentsIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <path d="M14.5 9.5c2.2-2.2 4.3-4.6 5-5.5-.9.7-3.3 2.8-5.5 5l-5 5 2 2 3.5-3.5Z" stroke="none" className={TINT} />
      <path d="M19.5 4.5c-3.5.3-6.6 2-9 4.5l-2.5 2.5 4.5 4.5 2.5-2.5c2.5-2.4 4.2-5.5 4.5-9Z" />
      <path d="M8 11.5H4.8L3.5 14l3.5.5M12.5 16v3.2L10 20.5l-.5-3.5" strokeWidth={1.5} />
      <circle cx="14.2" cy="9.8" r="1.4" stroke="none" className={ACCENT_FILL} />
    </IconBase>
  );
}

/** MCP — 拓扑连接树 */
export function NavMCPIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <path d="M12 16v-3.5L7.5 8.5M12 12.5l4.5-4" />
      <circle cx="6.5" cy="7.2" r="2" className={TINT} />
      <circle cx="17.5" cy="7.2" r="2" className={TINT} />
      <circle cx="12" cy="18" r="2.2" stroke="none" className={ACCENT_FILL} />
    </IconBase>
  );
}

/** Skill — 锐利闪电 */
export function NavSkillsIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <path d="M13.2 3.5 5.5 13h5.7l-1.4 7.5L18.5 11h-5.7l.4-7.5Z" className={TINT} />
      <path d="M13.2 3.5 5.5 13h5.7l-1.4 7.5L18.5 11h-5.7l.4-7.5Z" className={ACCENT_STROKE} />
    </IconBase>
  );
}

/** 知识库 — 翻开的精装书卷 + 书签 */
export function NavKnowledgeIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <path
        d="M3.5 6.5c2.8-.6 5.8-.2 8.5 1.4 2.7-1.6 5.7-2 8.5-1.4v11.8c-2.8-.6-5.8-.2-8.5 1.4-2.7-1.6-5.7-2-8.5-1.4V6.5Z"
        className={TINT}
      />
      <path d="M12 7.9v11.8" />
      <path d="M15.8 6.4v5.2l1.6-1.1 1.6 1.1V6.1" stroke="none" className={ACCENT_FILL} />
    </IconBase>
  );
}

/** 工具 — 精密工具箱 */
export function NavToolsIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <rect x="3.5" y="7.5" width="17" height="12" rx="2.4" className={TINT} />
      <path d="M9 7.5V5.8A1.3 1.3 0 0 1 10.3 4.5h3.4A1.3 1.3 0 0 1 15 5.8v1.7" />
      <path d="M3.5 12.5h17" strokeWidth={1.45} />
      <rect x="10.4" y="11.2" width="3.2" height="2.6" rx="0.7" stroke="none" className={ACCENT_FILL} />
    </IconBase>
  );
}

/** 通知推送 — 扩音喇叭 + 声波 */
export function NavNotifyIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <path d="M4.5 10.2h3.8l7.2-4.2v12l-7.2-4.2H4.5a1 1 0 0 1-1-1v-1.6a1 1 0 0 1 1-1Z" className={TINT} />
      <path d="M7.5 13.8 8.8 19" />
      <path d="M18.3 9.5a3.6 3.6 0 0 1 0 5M20.3 7.8a6 6 0 0 1 0 8.4" className={ACCENT_STROKE} />
    </IconBase>
  );
}

/** 拦截规则 — 挂锁 */
export function NavInterceptIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <rect x="5" y="10.5" width="14" height="9.5" rx="2.5" className={TINT} />
      <path d="M8.5 10.5V7.8a3.5 3.5 0 0 1 7 0v2.7" />
      <circle cx="12" cy="14.7" r="1.35" stroke="none" className={ACCENT_FILL} />
      <path d="M12 16v1.6" strokeWidth={1.6} className={ACCENT_STROKE} />
    </IconBase>
  );
}

/** 资产拦截 — 禁行路障 */
export function NavAssetInterceptIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <rect x="3.5" y="6.5" width="17" height="6" rx="1.4" className={TINT} />
      <path d="M6.5 12.5V19M17.5 12.5V19M4.5 19h4M15.5 19h4" />
      <path d="M8.5 6.5 6.5 12.5M13.5 6.5l-2 6M18 6.5l-2 6" strokeWidth={1.6} className={ACCENT_STROKE} />
    </IconBase>
  );
}

/** 审批记录 — 印章与印台 */
export function NavApprovalsIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <path d="M5 17.5h14v-2.2a2 2 0 0 0-2-2H7a2 2 0 0 0-2 2v2.2Z" className={TINT} />
      <path d="M10.2 13.3 9.7 9.8a2.35 2.35 0 1 1 4.6 0l-.5 3.5" />
      <path d="M5.5 20h13" strokeWidth={2.1} className={ACCENT_STROKE} />
    </IconBase>
  );
}

/** 日志 — 线圈活页本 */
export function NavLogsIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <rect x="6" y="4" width="13.5" height="16" rx="2.2" className={TINT} />
      <path d="M4.2 8h3M4.2 12h3M4.2 16h3" strokeWidth={1.55} />
      <path d="M10 9.5h6M10 13h4.5" strokeWidth={1.45} />
      <path d="M14.2 4v4.4l1.4-1 1.4 1V4" stroke="none" className={ACCENT_FILL} />
    </IconBase>
  );
}

/** 系统配置 — 精密齿轮 */
export function NavSettingsIcon(props: NavIconProps) {
  return (
    <IconBase {...props}>
      <path
        d="M10.4 4.2h3.2l.5 2.1a6.4 6.4 0 0 1 1.7.7l1.8-1.1 2.2 2.2-1.1 1.8c.3.5.5 1.1.7 1.7l2.1.5v3.2l-2.1.5a6.4 6.4 0 0 1-.7 1.7l1.1 1.8-2.2 2.2-1.8-1.1c-.5.3-1.1.5-1.7.7l-.5 2.1h-3.2l-.5-2.1a6.4 6.4 0 0 1-1.7-.7l-1.8 1.1-2.2-2.2 1.1-1.8a6.4 6.4 0 0 1-.7-1.7l-2.1-.5v-3.2l2.1-.5c.2-.6.4-1.2.7-1.7L4.2 8.1l2.2-2.2 1.8 1.1c.5-.3 1.1-.5 1.7-.7l.5-2.1Z"
        strokeWidth={1.5}
        className={TINT}
      />
      <circle cx="12" cy="12" r="2.7" className={ACCENT_STROKE} />
    </IconBase>
  );
}

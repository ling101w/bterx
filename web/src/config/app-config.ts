import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "BTERX",
  version: packageJson.version,
  copyright: `© ${currentYear}, ARTEX.`,
  meta: {
    title: "BTERX · 任务工作台",
    description: "BTERX 任务进度、证据与状态管理",
  },
};

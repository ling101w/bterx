import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "执徐",
  enName: "ZHIXU",
  displayName: "执徐 · ZHIXU",
  tagline: "伏蛰毕露，实证为凭",
  version: packageJson.version,
  copyright: `© ${currentYear}, 执徐 · ZHIXU.`,
  meta: {
    title: "执徐 · ZHIXU — 自主安全研究控制台",
    description: "伏蛰毕露，实证为凭 — 探索图驱动的自主安全研究与漏洞挖掘引擎",
  },
};

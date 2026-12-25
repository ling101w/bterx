import { ZhixuLogo } from "@/components/zhixu-logo";
import { APP_CONFIG } from "@/config/app-config";

/**
 * Shared left-hand obsidian brand panel for /login and /setup under the
 * 玄墨朱砂 (Xuanmo-Cinnabar) identity.
 */
export function AuthBrandPanel() {
  return (
    <div className="relative hidden flex-col justify-between overflow-hidden bg-[#131316] p-10 text-[#f4f4f5] lg:flex lg:w-[40%] xl:w-[38%]">
      {/* Subtle architectural dot grid */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 opacity-30"
        style={{
          backgroundImage: "radial-gradient(rgba(244,244,245,0.16) 1px, transparent 1px)",
          backgroundSize: "24px 24px",
        }}
      />

      {/* Top minimal eyebrow */}
      <div className="relative flex items-center gap-2.5 text-xs tracking-[0.2em] text-zinc-400">
        <span className="size-1.5 rounded-full bg-[#e05a3e]" />
        <span>{APP_CONFIG.enName} · 自主安全研究引擎</span>
      </div>

      {/* Center hero emblem */}
      <div className="relative flex flex-col items-center justify-center py-8 text-center">
        {/* Anchor glow + concentric rings directly to the logo badge center (cinnabar focal dot) */}
        <div className="relative flex items-center justify-center">
          <div
            aria-hidden="true"
            className="pointer-events-none absolute top-1/2 left-1/2 size-[420px] -translate-x-1/2 -translate-y-1/2 rounded-full opacity-40 blur-3xl"
            style={{
              background: "radial-gradient(circle, rgba(200,75,49,0.28) 0%, rgba(200,75,49,0) 70%)",
            }}
          />
          <div
            aria-hidden="true"
            className="pointer-events-none absolute top-1/2 left-1/2 size-80 -translate-x-1/2 -translate-y-1/2 rounded-full border border-white/[0.06]"
          />
          <div
            aria-hidden="true"
            className="pointer-events-none absolute top-1/2 left-1/2 size-60 -translate-x-1/2 -translate-y-1/2 rounded-full border border-white/[0.09]"
          />
          <div
            aria-hidden="true"
            className="pointer-events-none absolute top-1/2 left-1/2 size-40 -translate-x-1/2 -translate-y-1/2 rounded-full border border-white/[0.12]"
          />

          <div className="relative flex size-24 items-center justify-center rounded-2xl border border-white/10 bg-white/[0.04] shadow-2xl backdrop-blur-sm">
            <ZhixuLogo size={60} inverted />
          </div>
        </div>

        <div className="relative mt-10 space-y-2.5">
          <div className="flex items-baseline justify-center gap-2.5">
            <h1 className="font-bold text-3xl tracking-[0.18em] text-[#fafaf9]">{APP_CONFIG.name}</h1>
            <span className="font-semibold text-xs tracking-[0.28em] text-zinc-400">{APP_CONFIG.enName}</span>
          </div>
          <div className="flex items-center justify-center gap-2.5 text-xs tracking-[0.2em] text-zinc-400">
            <span className="h-px w-6 bg-white/15" />
            <span>{APP_CONFIG.tagline}</span>
            <span className="h-px w-6 bg-white/15" />
          </div>
        </div>
      </div>

      {/* Bottom restrained classical note */}
      <div className="relative flex items-center justify-between gap-4 border-white/[0.08] border-t pt-5 text-xs text-zinc-500">
        <span className="tracking-wide">《史记·历书》：伏蛰之物，皆散舒而出</span>
        <span className="shrink-0 font-mono text-[11px]">{APP_CONFIG.copyright}</span>
      </div>
    </div>
  );
}

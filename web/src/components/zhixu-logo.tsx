import type * as React from "react";

interface ZhixuLogoProps extends React.SVGProps<SVGSVGElement> {
  size?: number;
  inverted?: boolean;
}

/**
 * 执徐 · ZHIXU brand mark — 「伏蛰出隙」.
 * Two geometric obsidian pillars parting subtly to reveal a single cinnabar
 * focal point ("伏蛰之物皆散舒而出").
 */
export function ZhixuLogo({ size = 28, inverted = false, className, ...props }: ZhixuLogoProps) {
  const mainClass = inverted ? "fill-[#f4f4f5]" : "fill-[#18181b] dark:fill-[#f4f4f5]";
  const midClass = inverted ? "fill-[#71717a]" : "fill-[#a1a1aa] dark:fill-[#71717a]";
  const dotClass = inverted ? "fill-[#e05a3e]" : "fill-[#c84b31] dark:fill-[#e05a3e]";

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 36 36"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className={className}
      {...props}
    >
      <path d="M7 9.5C7 8.12 8.12 7 9.5 7H15.5V29H9.5C8.12 29 7 27.88 7 26.5V9.5Z" className={mainClass} />
      <path
        d="M20.5 7H26.5C27.88 7 29 8.12 29 9.5V26.5C29 27.88 27.88 29 26.5 29H20.5V22.5H23.5V13.5H20.5V7Z"
        className={midClass}
      />
      <circle cx="18" cy="18" r="3.4" className={dotClass} />
    </svg>
  );
}

/**
 * Circular monochrome ink-and-stone geometric orb used as the default operator
 * avatar in the sidebar footer and top account menu.
 */
export function ZhixuAvatarMark({ size = 32, className }: { size?: number; className?: string }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className={className}
    >
      <circle cx="16" cy="16" r="16" className="fill-[#f4f4f5] dark:fill-[#27272a]" />
      <path
        d="M0 16C0 7.163 7.163 0 16 0C22 0 27.2 3.3 30 8.2L8.2 30C3.3 27.2 0 22 0 16Z"
        className="fill-[#18181b] dark:fill-[#e4e4e7]"
      />
      <path
        d="M16 32C24.837 32 32 24.837 32 16C32 13.1 31.2 10.4 29.9 8.1L8.1 29.9C10.4 31.2 13.1 32 16 32Z"
        className="fill-[#d4d4d8] dark:fill-[#52525b]"
      />
    </svg>
  );
}

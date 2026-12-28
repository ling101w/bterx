"""CLI entry point for ``python3 -m contest.tsec_runner``."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .config import ConfigError, PRESETS, load_config
from .runner import run_with_config


def _load_env_file(path: Path) -> None:
    if not path.is_file():
        raise ConfigError(f"env file not found: {path}")
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key and key not in os.environ:
            os.environ[key] = val


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m contest.tsec_runner",
        description="ZHIXU 竞赛特化外层调度器（零侵入 zhixu · Sweep/Partial/Retry + 三路旁路收割秒停）",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=None,
        help="从 .env 文件加载环境变量（不覆盖已导出的环境值）",
    )
    parser.add_argument(
        "--preset",
        choices=sorted(PRESETS),
        default=None,
        help="赛制档位预设：8h（TSecBench v2 完整 50 题）或 45m（托管短测）",
    )
    parser.add_argument("--workers", type=int, default=None, help="外层同时跑的题目并发数（默认 3）")
    parser.add_argument("--minutes", type=float, default=None, help="覆盖总墙钟分钟数")
    parser.add_argument("--only", type=str, default=None, help="仅运行指定题号，逗号分隔（如 tch3-01,tch3-02）")
    parser.add_argument("--skip", type=str, default=None, help="跳过指定题号，逗号分隔")
    parser.add_argument("--runs-dir", type=Path, default=None, help="日志/备份/summary.json 输出目录")
    parser.add_argument("--no-mute", action="store_true", help="启动前不自动关闭 zhixu 报告与审批护栏")
    parser.add_argument("--no-restore", action="store_true", help="退出时不自动还原 zhixu 原始设置")
    parser.add_argument("--dry-run", action="store_true", help="仅拉取 TSecBench 题目列表并打印，不建任务")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.env_file is not None:
            _load_env_file(args.env_file)
        cfg = load_config(preset_override=args.preset)
    except ConfigError as exc:
        print(f"tsec_runner: {exc}", file=sys.stderr)
        return 2

    if args.workers is not None:
        cfg.workers = max(1, args.workers)
    if args.minutes is not None:
        cfg.total_minutes = float(args.minutes)
    if args.only is not None:
        cfg.only_codes = tuple(c.strip() for c in args.only.split(",") if c.strip())
    if args.skip is not None:
        cfg.skip_codes = tuple(c.strip() for c in args.skip.split(",") if c.strip())
    if args.runs_dir is not None:
        cfg.runs_dir = args.runs_dir
    if args.no_mute:
        cfg.mute_zhixu = False
    if args.no_restore:
        cfg.restore_zhixu = False
    if args.dry_run:
        cfg.dry_run = True

    return run_with_config(cfg)


if __name__ == "__main__":
    raise SystemExit(main())

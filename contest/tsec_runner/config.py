"""Configuration and 8h/45m presets for the ZHIXU TSecBench external runner."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


class ConfigError(RuntimeError):
    """Raised when required runtime configuration is missing or invalid."""


PRESETS: dict[str, dict[str, float | int]] = {
    # Full TSecBench v2 evaluation (50 challenges, 100 flags, 8-hour wall clock).
    "8h": {
        "total_minutes": 480.0,
        "sweep_share": 0.35,
        "sweep_min_minutes": 4.0,
        "sweep_max_minutes": 7.0,
        "round_fraction": 0.65,
        "min_attempt_minutes": 8.0,
        "max_attempt_minutes": 18.0,
        "late_pass_multiplier": 1.35,
        "max_attempts": 6,
    },
    # Short hosted / smoke evaluation window (45 minutes).
    "45m": {
        "total_minutes": 45.0,
        "sweep_share": 0.65,
        "sweep_min_minutes": 2.5,
        "sweep_max_minutes": 4.5,
        "round_fraction": 0.65,
        "min_attempt_minutes": 3.0,
        "max_attempt_minutes": 10.0,
        "late_pass_multiplier": 1.35,
        "max_attempts": 5,
    },
}


def _env(*names: str, default: str = "") -> str:
    for name in names:
        val = os.environ.get(name, "").strip()
        if val:
            return val
    return default


def _float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(float(raw))
    except ValueError:
        return default


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


def _int_tuple(raw: str) -> tuple[int, ...]:
    out: list[int] = []
    for part in raw.split(","):
        s = part.strip()
        if not s:
            continue
        try:
            n = int(s)
        except ValueError:
            continue
        if n > 0 and n not in out:
            out.append(n)
    return tuple(out)


def _str_tuple(raw: str) -> tuple[str, ...]:
    out: list[str] = []
    for part in raw.split(","):
        s = part.strip()
        if s and s not in out:
            out.append(s)
    return tuple(out)


@dataclass
class Config:
    # --- TSecBench platform (kept strictly inside this external runner) -----
    benchmark_base_url: str
    benchmark_token: str

    # --- ZHIXU server connection -------------------------------------------
    zhixu_base_url: str = "http://127.0.0.1:8787"
    zhixu_username: str = "ARTEX"
    zhixu_password: str = ""
    zhixu_token: str = ""
    zhixu_work_dir: Path | None = None
    zhixu_worker_count: int = 1
    zhixu_multi_target_worker_count: int = 2
    zhixu_plan_heartbeat_seconds: int = 120
    zhixu_llm_profile_ids: tuple[int, ...] = ()
    zhixu_strong_llm_profile_ids: tuple[int, ...] = ()
    zhixu_strong_after_attempt: int = 3
    zhixu_category_id: int | None = None

    # --- Contest mute & auto-restore ---------------------------------------
    mute_zhixu: bool = True
    restore_zhixu: bool = True

    # --- Scheduling & adaptive time budget ---------------------------------
    preset: str = "8h"
    workers: int = 3
    total_minutes: float = 480.0
    deadline_margin_seconds: float = 30.0
    sweep_share: float = 0.35
    sweep_min_minutes: float = 4.0
    sweep_max_minutes: float = 7.0
    round_fraction: float = 0.65
    min_attempt_minutes: float = 8.0
    max_attempt_minutes: float = 18.0
    late_pass_multiplier: float = 1.35
    max_attempts: int = 6
    overtime_continue: bool = True
    overtime_fresh_eyes: bool = True
    rotate_strong_profiles: bool = True
    min_session_seconds: float = 20.0
    abort_after_start_errors: int = 3
    max_revives_per_attempt: int = 1
    revive_min_remaining_seconds: float = 45.0

    # --- 3-source sidecar harvester & tiered submission --------------------
    stream_submit: bool = True
    watch_interval_seconds: float = 1.5
    fast_lane_score_threshold: int = 7
    deferred_min_score: int = 3
    max_live_submits_per_attempt: int = 12
    max_submit_candidates: int = 10
    submit_per_remaining: int = 4

    # --- Platform hints (score penalty; off by default) --------------------
    use_hints: bool = False
    hint_after_attempt: int = 2

    # --- Filtering / output / debug ----------------------------------------
    runs_dir: Path = field(default_factory=lambda: Path("contest/tsec_runs"))
    only_codes: tuple[str, ...] = ()
    skip_codes: tuple[str, ...] = ()
    dry_run: bool = False

    def validate(self) -> None:
        missing: list[str] = []
        if not self.benchmark_base_url:
            missing.append("BENCHMARK_BASE_URL")
        if not self.benchmark_token:
            missing.append("BENCHMARK_TOKEN")
        if not self.dry_run:
            if not self.zhixu_base_url:
                missing.append("ZHIXU_BASE_URL")
            if not self.zhixu_token and not self.zhixu_password:
                missing.append("ZHIXU_TOKEN or ZHIXU_PASSWORD")
        if missing:
            raise ConfigError("missing required configuration: " + ", ".join(missing))
        if self.preset not in PRESETS:
            raise ConfigError(
                f"invalid preset {self.preset!r}; expected one of: {', '.join(sorted(PRESETS))}"
            )
        if self.workers < 1:
            raise ConfigError("workers must be >= 1")
        if self.total_minutes <= 0:
            raise ConfigError("total_minutes must be > 0")

    def public_summary(self) -> dict:
        """Safe-to-log configuration snapshot (never exposes credentials)."""

        def mask(value: str) -> str:
            if not value:
                return ""
            if len(value) <= 8:
                return "***"
            return value[:4] + "…" + value[-4:]

        return {
            "preset": self.preset,
            "benchmark_base_url": self.benchmark_base_url,
            "benchmark_token": mask(self.benchmark_token),
            "zhixu_base_url": self.zhixu_base_url,
            "zhixu_auth": "token" if self.zhixu_token else f"login({self.zhixu_username})",
            "zhixu_work_dir": str(self.zhixu_work_dir) if self.zhixu_work_dir else "(disabled)",
            "zhixu_worker_count": self.zhixu_worker_count,
            "zhixu_llm_profile_ids": list(self.zhixu_llm_profile_ids),
            "zhixu_strong_llm_profile_ids": list(self.zhixu_strong_llm_profile_ids),
            "mute_zhixu": self.mute_zhixu,
            "restore_zhixu": self.restore_zhixu,
            "workers": self.workers,
            "total_minutes": self.total_minutes,
            "sweep_share": self.sweep_share,
            "sweep_minutes": [self.sweep_min_minutes, self.sweep_max_minutes],
            "attempt_minutes": [self.min_attempt_minutes, self.max_attempt_minutes],
            "late_pass_multiplier": self.late_pass_multiplier,
            "max_attempts": self.max_attempts,
            "overtime_continue": self.overtime_continue,
            "overtime_fresh_eyes": self.overtime_fresh_eyes,
            "rotate_strong_profiles": self.rotate_strong_profiles,
            "stream_submit": self.stream_submit,
            "fast_lane_score_threshold": self.fast_lane_score_threshold,
            "max_live_submits_per_attempt": self.max_live_submits_per_attempt,
            "max_submit_candidates": self.max_submit_candidates,
            "use_hints": self.use_hints,
            "only_codes": list(self.only_codes),
            "skip_codes": list(self.skip_codes),
            "runs_dir": str(self.runs_dir),
            "dry_run": self.dry_run,
        }


def load_config(*, preset_override: str | None = None) -> Config:
    preset = (preset_override or _env("TSEC_PRESET", default="8h")).strip().lower()
    if preset not in PRESETS:
        raise ConfigError(
            f"unknown TSEC_PRESET={preset!r}; expected one of: {', '.join(sorted(PRESETS))}"
        )
    p = PRESETS[preset]

    work_dir_raw = _env("ZHIXU_WORK_DIR", "ARTEX_DATA_DIR")
    cat_raw = _env("ZHIXU_CATEGORY_ID")
    category_id: int | None = None
    if cat_raw:
        try:
            cid = int(cat_raw)
            if cid > 0:
                category_id = cid
        except ValueError:
            pass

    runs_dir_raw = _env("TSEC_RUNS_DIR", default="contest/tsec_runs")

    return Config(
        benchmark_base_url=_env("BENCHMARK_BASE_URL", "TSEC_BENCHMARK_BASE_URL").rstrip("/"),
        benchmark_token=_env("BENCHMARK_TOKEN", "TSEC_BENCHMARK_TOKEN"),
        zhixu_base_url=_env("ZHIXU_BASE_URL", "ARTEX_BASE_URL", default="http://127.0.0.1:8787").rstrip("/"),
        zhixu_username=_env("ZHIXU_USERNAME", default="ARTEX"),
        zhixu_password=_env("ZHIXU_PASSWORD", "ADMIN_PASSWORD"),
        zhixu_token=_env("ZHIXU_TOKEN", "ARTEX_TOKEN"),
        zhixu_work_dir=Path(work_dir_raw).expanduser().resolve() if work_dir_raw else None,
        zhixu_worker_count=max(1, min(8, _int("ZHIXU_WORKER_COUNT", 1))),
        zhixu_multi_target_worker_count=max(1, min(8, _int("ZHIXU_MULTI_TARGET_WORKER_COUNT", 2))),
        zhixu_plan_heartbeat_seconds=max(60, _int("ZHIXU_PLAN_HEARTBEAT_SECONDS", 120)),
        zhixu_llm_profile_ids=_int_tuple(_env("ZHIXU_LLM_PROFILE_IDS")),
        zhixu_strong_llm_profile_ids=_int_tuple(_env("ZHIXU_STRONG_LLM_PROFILE_IDS")),
        zhixu_strong_after_attempt=max(2, _int("ZHIXU_STRONG_AFTER_ATTEMPT", 3)),
        zhixu_category_id=category_id,
        mute_zhixu=_bool("TSEC_MUTE_ZHIXU", True),
        restore_zhixu=_bool("TSEC_RESTORE_ZHIXU", True),
        preset=preset,
        workers=max(1, min(16, _int("TSEC_WORKERS", 3))),
        total_minutes=_float("TSEC_TOTAL_MINUTES", float(p["total_minutes"])),
        deadline_margin_seconds=_float("TSEC_DEADLINE_MARGIN", 30.0),
        sweep_share=_float("TSEC_SWEEP_SHARE", float(p["sweep_share"])),
        sweep_min_minutes=_float("TSEC_SWEEP_MIN_MINUTES", float(p["sweep_min_minutes"])),
        sweep_max_minutes=_float("TSEC_SWEEP_MAX_MINUTES", float(p["sweep_max_minutes"])),
        round_fraction=_float("TSEC_ROUND_FRACTION", float(p["round_fraction"])),
        min_attempt_minutes=_float("TSEC_MIN_ATTEMPT_MINUTES", float(p["min_attempt_minutes"])),
        max_attempt_minutes=_float("TSEC_MAX_ATTEMPT_MINUTES", float(p["max_attempt_minutes"])),
        late_pass_multiplier=_float("TSEC_LATE_PASS_MULTIPLIER", float(p["late_pass_multiplier"])),
        max_attempts=max(1, _int("TSEC_MAX_ATTEMPTS", int(p["max_attempts"]))),
        overtime_continue=_bool("TSEC_OVERTIME_CONTINUE", True),
        overtime_fresh_eyes=_bool("TSEC_OVERTIME_FRESH_EYES", True),
        rotate_strong_profiles=_bool("TSEC_ROTATE_STRONG_PROFILES", True),
        min_session_seconds=max(5.0, _float("TSEC_MIN_SESSION_SECONDS", 20.0)),
        abort_after_start_errors=max(1, _int("TSEC_ABORT_AFTER_START_ERRORS", 3)),
        max_revives_per_attempt=max(0, _int("TSEC_MAX_REVIVES_PER_ATTEMPT", 1)),
        revive_min_remaining_seconds=max(15.0, _float("TSEC_REVIVE_MIN_REMAINING", 45.0)),
        stream_submit=_bool("TSEC_STREAM_SUBMIT", True),
        watch_interval_seconds=max(0.5, _float("TSEC_WATCH_INTERVAL", 1.5)),
        fast_lane_score_threshold=_int("TSEC_FAST_LANE_SCORE", 7),
        deferred_min_score=_int("TSEC_DEFERRED_MIN_SCORE", 3),
        max_live_submits_per_attempt=max(1, _int("TSEC_MAX_LIVE_SUBMITS", 12)),
        max_submit_candidates=max(1, _int("TSEC_MAX_SUBMIT", 10)),
        submit_per_remaining=max(1, _int("TSEC_SUBMIT_PER_REMAINING", 4)),
        use_hints=_bool("TSEC_USE_HINTS", False),
        hint_after_attempt=max(1, _int("TSEC_HINT_AFTER_ATTEMPT", 2)),
        runs_dir=Path(runs_dir_raw).expanduser(),
        only_codes=_str_tuple(_env("TSEC_ONLY_CODES")),
        skip_codes=_str_tuple(_env("TSEC_SKIP_CODES")),
        dry_run=_bool("TSEC_DRY_RUN", False),
    )

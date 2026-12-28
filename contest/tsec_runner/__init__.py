"""TSecBench contest-specialized external runner for ZHIXU (执徐).

Zero-invasion orchestrator sitting completely outside ``zhixu``:

* mutes ``zhixu`` intercept/judge, reporter triggers, and background overhead via
  existing REST APIs (and restores the original snapshot on exit),
* runs a Sweep -> Partial -> Retry portfolio scheduler with adaptive time-boxes
  and fresh target container resets per attempt (preserving cross-attempt intel
  via ``zhixu``'s native ``source_task_ids``),
* harvests flags from 3 live sidecar channels (structured findings/text, SSE
  activity stream, and raw disk ``.tool-results/`` spillover files), submits with
  multi-layer decoding and tiered rate limits, and triggers sub-second early stop
  when all flags of a challenge are accepted.

Pure Python standard library (Python 3.10+); no third-party packages required.
"""

__version__ = "1.0.0"

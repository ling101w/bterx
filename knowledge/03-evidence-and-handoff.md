# Evidence Recording & Clean Handoff Standard

## 1. High-Signal Blackboard Writes
- Record positive, reproducible primitives (exact endpoint, differential behavior, verified credential/role, confirmed configuration rule) as concise `record_fact` entries with 1–2 lines of raw evidence.
- Consolidate related observations from one line of inquiry into a single fact rather than fragmenting into dozens of micro-facts.
- Keep `WORKPAD.json` updated during long runs with: verified primitives, active scripts (with relative paths in the run directory), tested dead ends (including exact reason), and the immediate next step.

## 2. Output Hygiene & Scope Isolation
- Store all temporary scripts and raw responses inside the assigned per-intent working directory; never inspect unrelated host files or parent benchmark logs.
- Filter verbose command outputs (HTML, bundled JS, large tables) in Python before printing to stdout so context remains high-signal across long sessions.
- When target artifacts or verification strings are obtained, persist them immediately in the exact required format and location, then confirm completion against the objective.

# Systematic Investigation & Time-Boxing Checklist

## 1. Early Orientation (First 3 Minutes)
- Map exposed endpoints, response headers, tech stack, and error formats before running deep scripts.
- Write concise positive observations to the shared blackboard immediately so parallel workers do not repeat discovery.
- Batch related read-only checks into a single compact Python/Shell script that prints only diffs and concise summaries.

## 2. Anti-Rabbit-Hole Pivot Rule (10–15 Minute Check)
- Never spend > 10 minutes brute-forcing unknown filenames, random tokens, or large wordlists when configuration, architecture, or protocol-level evidence is still unexamined.
- If a hypothesis yields repeated identical rejections across 2–3 distinct probe families, pause and check:
  1. Are there two parsing layers (proxy vs application) interpreting inputs differently?
  2. Did we read available configuration files (service configs, auth policies, routing rules, client bundles) thoroughly before guessing?
  3. Could an early negative conclusion be a false negative caused by testing only one syntax variant?

## 3. Verification & Anti-False-Negative Discipline
- When a target enforces an explicit denylist or keyword filter on an input parser/evaluator, treat that denylist as strong evidence that richer underlying evaluation capability exists; test alternative syntax representations before declaring a dead end.
- Always distinguish sample/placeholder outputs from verified target outcomes; verify every candidate against ground-truth feedback before concluding.

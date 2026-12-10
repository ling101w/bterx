# Multi-Layer Architecture & Configuration Review Checklist

## 1. Reverse-Proxy vs Application Parser Differentials
When an edge proxy or filter sits in front of an application service, systematically verify differential handling across layers:
- Encoding layers: single vs double percent-encoding, charset/UTF-8 normalization, path segment normalization.
- Parameter parsing: duplicate query parameter precedence (first vs last), content-type switching (query vs form vs JSON), method/header handling.
- Error & status differentials: compare response length, latency, and status codes between benign baseline, rejected baseline, and differential probes in one compact script.

## 2. Data-Store & Service-Boundary Configuration Review
When investigating multi-tier services (web tier + primary database + isolated internal tier):
- Inspect service configuration and authentication policy files first (e.g., `pg_hba.conf`, service configs, network topology `/etc/hosts`, listening sockets) before attempting blind credential or file-name guessing.
- Check trust boundaries between local socket authentication, role inheritance, database extensions/connectors, and cross-container networking.
- Verify privilege boundaries explicitly rather than assuming a single role cannot transition via local configuration.

## 3. Expression / Template Evaluator Boundary Review
When auditing server-side preview, formatting, or expression evaluation endpoints:
- Determine whether evaluation runs inside a language runtime (Node.js / Python / JVM) vs a standalone lexer/AST parser.
- If dot-property access or specific keywords are blocked, test alternative valid language constructs (dynamic indexing, string construction, escaping, built-in globals) systematically before concluding no evaluation primitives exist.
- Check client-side bundles and API schemas for auxiliary parameters, hidden fields, or secondary endpoints sharing the same evaluator.

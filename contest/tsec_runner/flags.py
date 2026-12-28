"""3-source flag harvesting, multi-layer decoding, scoring, and disk tailing.

Sources (ordered by trust weight):
  1. High-confidence structured outputs (``findings``, assistant ``result``/``text``, ``flags.txt``) (+4)
  2. Live SSE ``tool_result`` stream (+2)
  3. Raw disk spillover files under ``<workDir>/tasks/<id>/i*/.tool-results/`` & ``cmd-output/`` (+1)
"""

from __future__ import annotations

import html
import re
import urllib.parse
from pathlib import Path

SRC_HIGH = 4    # findings / assistant final text / flags.txt
SRC_STREAM = 2  # SSE tool_result / activity detail
SRC_DISK = 1    # .tool-results/ & cmd-output/ raw spillover

_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_\-]{1,24}\{[^{}\r\n]{3,250}\}")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX32_RE = re.compile(r"^[0-9a-fA-F]{24,}$")
_JSON_UNICODE_BRACE_RE = re.compile(r"\\u007[bB]|\\u007[dD]|\\\"")

_TRAILING_STRIP = ".,;:'\"`)]>"

_PLACEHOLDER_WORDS = frozenset(
    {
        "flag", "test", "example", "placeholder", "your_flag", "yourflag", "your flag",
        "xxx", "xxxx", "todo", "redacted", "censored", "fake", "fakeflag", "fake_flag",
        "not_the_flag", "not_the_flag_here", "nope", "none", "null", "empty", "value",
        "result", "output", "data", "key", "secret", "token", "password", "hidden",
        "answer", "here", "this", "the_flag", "insert_flag", "put_flag_here", "sample",
    }
)

_BAD_PREFIX = frozenset(
    {
        "format", "printf", "fprintf", "sprintf", "println", "print", "echo", "if", "for",
        "while", "function", "return", "dict", "lambda", "define", "macro", "json", "object",
        "enum", "struct", "class", "select", "insert", "update", "values", "regex", "match",
        "group", "table", "const", "var", "let", "type", "impl", "template", "namespace",
        "std", "main", "range", "list", "tuple", "array", "string", "str", "int", "bool",
        "float", "set", "map", "fn", "def", "func", "method", "script", "style", "html",
        "http", "https", "url", "uri", "path", "file", "line", "char", "byte", "error",
        "warning", "info", "debug", "trace", "level", "name", "value", "field", "column",
        "param", "args", "kwargs", "self", "super", "this", "new", "delete", "void",
        "import", "export", "default", "module", "package", "interface", "abstract",
        "switch", "case", "try", "catch", "finally", "throw", "async", "await", "yield",
    }
)

_KNOWN_CTF_PREFIX = frozenset(
    {
        "flag", "ctf", "tsec", "tsecbench", "tch", "tch3", "dasctf", "xbow", "bwctf",
        "nss", "nssctf", "hgame", "geek", "qwb", "rctf", "de1ctf", "0ctf", "hitcon",
        "picoctf", "corctf", "seccon", "asis", "rwctf", "starctf", "sctf", "zctf",
        "wctf", "arena", "benchmark", "ctfshow", "buuctf", "xnuca", "tctf", "bctf",
        "hxp", "kalmar", "pace", "pacebench",
    }
)


def looks_like_flag(value: str) -> bool:
    """Filter code templates and documentation placeholders while preserving real flags."""
    if not value or len(value) > 260:
        return False
    start, end = value.find("{"), value.rfind("}")
    if start <= 0 or end <= start or end != len(value) - 1:
        return False
    prefix = value[:start]
    inner = value[start + 1 : end].strip()
    if len(inner) < 3:
        return False
    if prefix.lower() in _BAD_PREFIX:
        return False
    low_inner = inner.lower()
    if low_inner in _PLACEHOLDER_WORDS or low_inner.strip("_-") in _PLACEHOLDER_WORDS:
        return False
    if any(ch in inner for ch in ("<", ">", "...", " ", "\t", "\n", "\r", "\\", '"', "'", "`")):
        return False
    if all(ch in ".<>xX?*_- 0" for ch in inner):
        return False
    return True


def _decode_variants(text: str) -> list[str]:
    """Generate decoded variants (raw, URL 1x/2x, HTML, JSON unicode escapes)."""
    variants = [text]
    if "%" in text:
        try:
            once = urllib.parse.unquote(text)
            if once != text:
                variants.append(once)
                if "%" in once:
                    twice = urllib.parse.unquote(once)
                    if twice != once:
                        variants.append(twice)
        except Exception:
            pass
    if "&" in text:
        try:
            unescaped = html.unescape(text)
            if unescaped != text:
                variants.append(unescaped)
        except Exception:
            pass
    if "\\" in text and _JSON_UNICODE_BRACE_RE.search(text):
        normalized = (
            text.replace("\\u007b", "{")
            .replace("\\u007B", "{")
            .replace("\\u007d", "}")
            .replace("\\u007D", "}")
            .replace('\\"', '"')
        )
        if normalized != text:
            variants.append(normalized)
    return variants


def extract_flags(text: str) -> list[str]:
    """Extract all valid flag-shaped tokens from *text* (deduplicated, order preserved)."""
    if not text:
        return []
    found: list[str] = []
    seen: set[str] = set()
    for variant in _decode_variants(text):
        for match in _CANDIDATE_RE.finditer(variant):
            value = match.group(0).strip().rstrip(_TRAILING_STRIP)
            if value not in seen and looks_like_flag(value):
                seen.add(value)
                found.append(value)
    return found


def pattern_score(value: str) -> int:
    """Intrinsic likelihood that *value* is a real CTF/benchmark flag."""
    start = value.find("{")
    if start <= 0 or not value.endswith("}"):
        return 0
    prefix = value[:start].lower()
    inner = value[start + 1 : -1]
    score = 0
    if prefix == "flag":
        score += 6
    elif "flag" in prefix:
        score += 5
    elif prefix in _KNOWN_CTF_PREFIX or prefix.endswith("ctf"):
        score += 4
    elif prefix.startswith(("tsec", "tch", "arena", "bench")):
        score += 3
    if any(ch.isdigit() for ch in inner):
        score += 2
    if any(ch in inner for ch in "_-"):
        score += 1
    if _UUID_RE.match(inner) or _HEX32_RE.match(inner):
        score += 3
    if 8 <= len(value) <= 80:
        score += 1
    return score


def score_candidate(value: str, source_weight: int = 0) -> int:
    """Combined priority score = pattern score + source trust weight."""
    return pattern_score(value) + max(0, int(source_weight))


def rank_candidates(scored: dict[str, int]) -> list[tuple[str, int]]:
    """Return ``(flag, score)`` pairs sorted descending by score."""
    items = [(v, s) for v, s in scored.items() if looks_like_flag(v)]
    items.sort(key=lambda pair: (-pair[1], pair[0]))
    return items


def extract_from_finding(item: dict) -> list[str]:
    """Harvest flag candidates from one ZHIXU ``FindingDTO`` dict."""
    parts: list[str] = []
    for key in ("summary", "evidence", "report", "name"):
        val = item.get(key)
        if isinstance(val, str) and val:
            parts.append(val)
    return extract_flags("\n".join(parts))


class DiskArtifactTailer:
    """Incrementally tails ZHIXU worker spillover files and ``flags.txt``.

    Scans ``<work_dir>/tasks/<task_id>/i*/.tool-results/*``, ``cmd-output/*``,
    and ``flags.txt`` by byte offset with a 300-byte overlap window so flags
    straddling chunk boundaries are never missed.
    """

    _OVERLAP_BYTES = 300
    _MAX_CHUNK_BYTES = 2 * 1024 * 1024  # 2 MiB per poll per file

    def __init__(self, work_dir: Path | None, task_id: str) -> None:
        self.task_dir = (Path(work_dir) / "tasks" / str(task_id)) if work_dir else None
        self._offsets: dict[Path, int] = {}
        self._tails: dict[Path, bytes] = {}

    def _candidate_files(self) -> list[tuple[Path, int]]:
        if self.task_dir is None or not self.task_dir.is_dir():
            return []
        files: list[tuple[Path, int]] = []
        try:
            # Top-level flags.txt if written at task dir
            top_flags = self.task_dir / "flags.txt"
            if top_flags.is_file():
                files.append((top_flags, SRC_HIGH))
            for child in self.task_dir.iterdir():
                if not child.is_dir() or not child.name.startswith("i"):
                    continue
                intent_flags = child / "flags.txt"
                if intent_flags.is_file():
                    files.append((intent_flags, SRC_HIGH))
                for spill_name in (".tool-results", "cmd-output"):
                    spill_dir = child / spill_name
                    if not spill_dir.is_dir():
                        continue
                    try:
                        for entry in spill_dir.iterdir():
                            if entry.is_file():
                                files.append((entry, SRC_DISK))
                    except OSError:
                        continue
        except OSError:
            return []
        return files

    def poll(self) -> list[tuple[str, int]]:
        """Read newly appended bytes across all spillover files; return ``(flag, weight)``."""
        found: dict[str, int] = {}
        for path, weight in self._candidate_files():
            offset = self._offsets.get(path, 0)
            try:
                size = path.stat().st_size
                if size < offset:
                    offset = 0
                    self._tails.pop(path, None)
                if size == offset:
                    continue
                with open(path, "rb") as fh:
                    fh.seek(offset)
                    chunk = fh.read(self._MAX_CHUNK_BYTES)
                    new_offset = fh.tell()
            except OSError:
                continue
            if not chunk:
                continue
            self._offsets[path] = new_offset
            prev_tail = self._tails.get(path, b"")
            combined = prev_tail + chunk
            self._tails[path] = combined[-self._OVERLAP_BYTES :]
            text = combined.decode("utf-8", errors="replace")
            for flag in extract_flags(text):
                if weight > found.get(flag, -1):
                    found[flag] = weight
        return list(found.items())

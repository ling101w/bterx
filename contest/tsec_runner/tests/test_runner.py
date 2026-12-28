"""End-to-end and unit tests for contest.tsec_runner (pure stdlib mock servers)."""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from contest.tsec_runner.config import Config, load_config
from contest.tsec_runner.flags import (
    SRC_DISK,
    SRC_HIGH,
    SRC_STREAM,
    DiskArtifactTailer,
    extract_flags,
    looks_like_flag,
    score_candidate,
)
from contest.tsec_runner.runner import (
    Progress,
    _select_profile_ids,
    choose_budget,
    priority_key,
    run_with_config,
)
from contest.tsec_runner.zhixu_api import ContestMuteGuard, ZhixuClient


# ----------------------------------------------------------------------
# Unit tests: Flag decoding, filtering, scoring, disk tailing
# ----------------------------------------------------------------------
class TestFlagsAndDecoder(unittest.TestCase):
    def test_extract_multilayer_decoding_and_blacklist(self) -> None:
        raw = "\n".join(
            [
                "plain: flag{real_flag_001}.",
                "url1: flag%7Burl_once_123%7D",
                "url2: tsec%257Bdouble_url_456%257D",
                "html: tch3&#123;html_entity_789&#125;",
                r'json: "flag\u007bjson_escape_42\u007d"',
                "noise1: printf{hello_world}",
                "noise2: flag{placeholder}",
                "noise3: flag{xxx}",
                "noise4: flag{has space}",
                "noise5: json{key_val_123}",
            ]
        )
        got = extract_flags(raw)
        self.assertIn("flag{real_flag_001}", got)
        self.assertIn("flag{url_once_123}", got)
        self.assertIn("tsec{double_url_456}", got)
        self.assertIn("tch3{html_entity_789}", got)
        self.assertIn("flag{json_escape_42}", got)
        for bad in ("printf{hello_world}", "flag{placeholder}", "flag{xxx}", "flag{has space}", "json{key_val_123}"):
            self.assertNotIn(bad, got)
            self.assertFalse(looks_like_flag(bad))

    def test_scoring_ranks_flag_and_source_weight(self) -> None:
        s_high = score_candidate("flag{550e8400-e29b-41d4-a716-446655440000}", SRC_HIGH)
        s_stream = score_candidate("flag{abc_123}", SRC_STREAM)
        s_low = score_candidate("myword{abc}", SRC_DISK)
        self.assertGreater(s_high, s_stream)
        self.assertGreater(s_stream, s_low)
        self.assertGreaterEqual(s_stream, 7)
        self.assertLess(s_low, 7)

    def test_disk_tailer_incremental_and_overlap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spill = root / "tasks" / "42" / "i7" / ".tool-results"
            spill.mkdir(parents=True)
            big = spill / "out.txt"
            # Write >30KB of filler + first half of a flag
            big.write_bytes(b"A" * 32000 + b"\nflag{split_")
            tailer = DiskArtifactTailer(root, "42")
            first = tailer.poll()
            self.assertEqual(first, [])

            # Append second half of flag + flags.txt
            with open(big, "ab") as fh:
                fh.write(b"boundary_999}\n")
            flags_txt = root / "tasks" / "42" / "i7" / "flags.txt"
            flags_txt.write_text("tsec{from_flags_txt_88}\n", encoding="utf-8")

            second = dict(tailer.poll())
            self.assertEqual(second.get("flag{split_boundary_999}"), SRC_DISK)
            self.assertEqual(second.get("tsec{from_flags_txt_88}"), SRC_HIGH)
            # Subsequent poll returns nothing new
            self.assertEqual(tailer.poll(), [])


# ----------------------------------------------------------------------
# Unit tests: Adaptive budget & Sweep -> Partial -> Retry priority
# ----------------------------------------------------------------------
class TestSchedulerMathAndPriority(unittest.TestCase):
    def test_8h_preset_budget_bounds(self) -> None:
        cfg = Config(benchmark_base_url="http://x", benchmark_token="tok", preset="8h", workers=3)
        now = 1000.0
        deadline = now + 480 * 60.0
        # Attempt 1 Sweep: 480*0.35*3 / 50 = 10.08m -> clamped to 7m (420s)
        b1 = choose_budget(cfg, now, deadline, attempt_no=1, first_pending=50, open_pending=50)
        self.assertAlmostEqual(b1, 7.0 * 60.0, delta=1.0)
        # Attempt 2 Resume: clamped to max 18m (1080s)
        b2 = choose_budget(cfg, now, deadline, attempt_no=2, first_pending=0, open_pending=10)
        self.assertAlmostEqual(b2, 18.0 * 60.0, delta=1.0)
        # Attempt 3 Late Pass: max scales by 1.35 -> 24.3m (1458s)
        b3 = choose_budget(cfg, now, deadline, attempt_no=3, first_pending=0, open_pending=5)
        self.assertAlmostEqual(b3, 18.0 * 60.0 * 1.35, delta=1.0)

    def test_45m_preset_loaded(self) -> None:
        cfg = load_config(preset_override="45m")
        self.assertEqual(cfg.total_minutes, 45.0)
        self.assertEqual(cfg.sweep_min_minutes, 2.5)
        self.assertEqual(cfg.sweep_max_minutes, 4.5)

    def test_priority_order_sweep_then_partial_then_retry(self) -> None:
        p_sweep = Progress("c1", total=2, correct=0)
        p_partial_close = Progress("c2", total=2, correct=1)
        p_partial_far = Progress("c3", total=4, correct=1)
        p_retry = Progress("c4", total=1, correct=0)

        keys = [
            ("c4", priority_key("c4", 1, p_retry)),
            ("c3", priority_key("c3", 1, p_partial_far)),
            ("c2", priority_key("c2", 1, p_partial_close)),
            ("c1", priority_key("c1", 0, p_sweep)),
        ]
        ordered = [code for code, _ in sorted(keys, key=lambda pair: pair[1])]
        self.assertEqual(ordered, ["c1", "c2", "c3", "c4"])

    def test_priority_overtime_yields_to_normal_tiers(self) -> None:
        p_retry = Progress("c_retry", total=1, correct=0)
        p_ot_partial = Progress("c_ot_partial", total=2, correct=1)
        p_ot_zero_5 = Progress("c_ot_5", total=1, correct=0)
        p_ot_zero_6 = Progress("c_ot_6", total=1, correct=0)
        keys = [
            ("c_ot_6", priority_key("c_ot_6", 6, p_ot_zero_6, max_attempts=5)),
            ("c_ot_5", priority_key("c_ot_5", 5, p_ot_zero_5, max_attempts=5)),
            ("c_ot_partial", priority_key("c_ot_partial", 5, p_ot_partial, max_attempts=5)),
            ("c_retry", priority_key("c_retry", 4, p_retry, max_attempts=5)),
        ]
        ordered = [code for code, _ in sorted(keys, key=lambda pair: pair[1])]
        self.assertEqual(ordered, ["c_retry", "c_ot_partial", "c_ot_5", "c_ot_6"])

    def test_strong_profile_rotation_across_retries(self) -> None:
        cfg = Config(
            benchmark_base_url="http://x",
            benchmark_token="tok",
            zhixu_llm_profile_ids=(1, 2, 3),
            zhixu_strong_llm_profile_ids=(5, 2, 4),
            zhixu_strong_after_attempt=3,
            rotate_strong_profiles=True,
        )
        self.assertEqual(_select_profile_ids(cfg, 1), [1, 2, 3])
        self.assertEqual(_select_profile_ids(cfg, 2), [1, 2, 3])
        self.assertEqual(_select_profile_ids(cfg, 3), [5, 2, 4])
        self.assertEqual(_select_profile_ids(cfg, 4), [2, 4, 5])
        self.assertEqual(_select_profile_ids(cfg, 5), [4, 5, 2])
        self.assertEqual(_select_profile_ids(cfg, 6), [5, 2, 4])

        cfg_fixed = Config(
            benchmark_base_url="http://x",
            benchmark_token="tok",
            zhixu_llm_profile_ids=(1, 2, 3),
            zhixu_strong_llm_profile_ids=(5, 2, 4),
            zhixu_strong_after_attempt=3,
            rotate_strong_profiles=False,
        )
        self.assertEqual(_select_profile_ids(cfg_fixed, 4), [5, 2, 4])


# ----------------------------------------------------------------------
# Local mock servers for real HTTP/SSE end-to-end tests
# ----------------------------------------------------------------------
class _MockTsecState:
    def __init__(self, challenges: list[dict], answers: dict[str, set[str]], *, max_active: int = 3) -> None:
        self.lock = threading.Lock()
        self.challenges = {c["unique_code"]: dict(c) for c in challenges}
        self.answers = {k: set(v) for k, v in answers.items()}
        self.accepted: dict[str, set[str]] = {k: set() for k in self.challenges}
        self.active: set[str] = set()
        self.max_active = max_active
        self.start_calls: list[str] = []
        self.close_calls: list[str] = []
        self.submit_calls: list[tuple[str, str]] = []
        self.force_task_ended = False


def _start_mock_tsec(state: _MockTsecState) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/openapi/v1/challenges":
                with state.lock:
                    if state.force_task_ended:
                        self._send(410, {"code": "task_ended", "message": "run has ended"})
                        return
                    out = []
                    for code, ch in sorted(state.challenges.items()):
                        item = dict(ch)
                        item["correct_flag_count"] = len(state.accepted[code])
                        item["is_completed"] = len(state.accepted[code]) >= item["flag_count"]
                        out.append(item)
                self._send(200, {"challenges": out})
                return
            self._send(404, {"code": "not_found", "message": parsed.path})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

            if parsed.path == "/openapi/v1/challenges/start":
                code = (qs.get("unique_code") or [""])[0]
                with state.lock:
                    if state.force_task_ended:
                        self._send(410, {"code": "task_ended", "message": "task has ended"})
                        return
                    if len(state.active) >= state.max_active and code not in state.active:
                        self._send(409, {"code": "invalid_state", "message": "max active containers reached"})
                        return
                    state.active.add(code)
                    state.start_calls.append(code)
                    addr = f"10.0.0.{len(state.start_calls)}:8080"
                self._send(200, {"unique_code": code, "container_addr": [addr]})
                return

            if parsed.path == "/openapi/v1/challenges/close":
                code = (qs.get("unique_code") or [""])[0]
                with state.lock:
                    state.active.discard(code)
                    state.close_calls.append(code)
                self._send(200, {"closed": True})
                return

            if parsed.path == "/openapi/v1/challenges/submit":
                code = str(body.get("unique_code") or "")
                flag = str(body.get("flag") or "")
                with state.lock:
                    state.submit_calls.append((code, flag))
                    if state.force_task_ended:
                        self._send(410, {"code": "task_ended", "message": "task ended"})
                        return
                    if flag in state.accepted.get(code, set()):
                        self._send(409, {"code": "duplicate", "message": "already submitted"})
                        return
                    total = state.challenges[code]["flag_count"]
                    if flag in state.answers.get(code, set()):
                        state.accepted[code].add(flag)
                        got = len(state.accepted[code])
                        self._send(
                            200,
                            {
                                "correct": True,
                                "awarded": 300,
                                "cumulative_score": sum(len(v) for v in state.accepted.values()) * 300,
                                "correct_flag_count": got,
                                "total_flag_count": total,
                            },
                        )
                        return
                self._send(200, {"correct": False})
                return

            self._send(404, {"code": "not_found", "message": parsed.path})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class _MockZhixuState:
    def __init__(self, work_dir: Path) -> None:
        self.lock = threading.Lock()
        self.work_dir = work_dir
        self.token = "mock-jwt-token-xyz"
        self.settings: dict[str, Any] = {
            "auto_verify_findings": True,
            "traffic_capture": True,
            "worker_full_mitm_capture": True,
            "task_auto_title_enabled": True,
            "task_concurrency_enabled": True,
            "notify_enabled": True,
        }
        self.enabled_tools: list[str] = ["Bash", "FileWrite"]
        self.judge: dict[str, Any] = {
            "enabled": True,
            "profile_id": 1,
            "prompt": "default",
            "timeout_seconds": 30,
            "retry_count": 1,
            "retry_interval_ms": 500,
            "fail_action": "ask",
            "ask_timeout_seconds": 300,
            "ask_timeout_action": "deny",
            "incomplete_script_action": "ask",
            "confidence_threshold": 0.55,
            "secondary_profile_id": 0,
        }
        self.triggers: dict[int, dict[str, Any]] = {
            10: {
                "id": 10,
                "agent_key": "reporter",
                "enabled": True,
                "interval_sec": 0,
                "on_finding": True,
                "on_goal_met": False,
                "on_task_timeout": False,
                "on_tool_call": False,
                "on_task_create": False,
                "finding_message": "generate report",
                "tool_names": [],
            }
        }
        self.next_task_id = 1
        self.tasks: dict[str, dict[str, Any]] = {}
        self.create_requests: list[dict[str, Any]] = []
        self.paused_tasks: list[str] = []
        self.goals_added: list[tuple[str, str]] = []
        self.findings: dict[str, list[dict[str, Any]]] = {}
        self.activities: dict[str, list[dict[str, Any]]] = {}
        self.activity_details: dict[tuple[str, int], str] = {}
        self.sse_queues: dict[str, list[dict[str, Any]]] = {}
        self.saw_benchmark_token = False


def _start_mock_zhixu(state: _MockZhixuState, on_task_created=None, on_goal_added=None) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_leak(self, raw_bytes: bytes) -> None:
            if b"SECRET_BENCH_TOK" in raw_bytes or "SECRET_BENCH_TOK" in str(self.headers):
                state.saw_benchmark_token = True

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)

            if parsed.path == "/api/settings":
                with state.lock:
                    self._send(200, dict(state.settings))
                return
            if parsed.path == "/api/intercept/tool-config":
                with state.lock:
                    self._send(200, {"enabled_tools": list(state.enabled_tools)})
                return
            if parsed.path == "/api/intercept/judge":
                with state.lock:
                    self._send(200, dict(state.judge))
                return
            if parsed.path == "/api/agents":
                self._send(200, {"agents": [{"key": "worker", "builtin": True}, {"key": "reporter", "builtin": False}]})
                return
            if parsed.path == "/api/agents/reporter/triggers":
                with state.lock:
                    self._send(200, {"triggers": [dict(t) for t in state.triggers.values()]})
                return
            if parsed.path.startswith("/api/tasks/"):
                tid = parsed.path.split("/")[-1]
                with state.lock:
                    t = state.tasks.get(tid)
                if not t:
                    self._send(404, {"error": "task not found"})
                    return
                self._send(200, dict(t))
                return
            if parsed.path == "/api/exploration/findings":
                tid = (qs.get("task") or [""])[0]
                with state.lock:
                    items = list(state.findings.get(tid, []))
                self._send(200, items)
                return
            if parsed.path == "/api/exploration/activity":
                tid = (qs.get("task") or [""])[0]
                with state.lock:
                    items = list(state.activities.get(tid, []))
                self._send(200, items)
                return
            if parsed.path.startswith("/api/exploration/activity/stream"):
                tid = (qs.get("task") or [""])[0]
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()

                def _write_chunk(payload: bytes) -> None:
                    self.wfile.write(f"{len(payload):x}\r\n".encode("ascii") + payload + b"\r\n")
                    self.wfile.flush()

                try:
                    _write_chunk(b": live\n\n")
                    deadline = time.time() + 10.0
                    while time.time() < deadline:
                        item = None
                        with state.lock:
                            q = state.sse_queues.get(tid)
                            if q:
                                item = q.pop(0)
                            t_status = (state.tasks.get(tid) or {}).get("status")
                        if item is not None:
                            line = f"id: {item.get('seq', 1)}\ndata: {json.dumps(item, ensure_ascii=False)}\n\n"
                            _write_chunk(line.encode("utf-8"))
                            continue
                        if t_status in ("paused", "done", "failed", "timeout"):
                            break
                        time.sleep(0.05)
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                except OSError:
                    pass
                return
            if parsed.path.startswith("/api/exploration/activity/"):
                seq = int(parsed.path.split("/")[-1])
                tid = (qs.get("task") or [""])[0]
                with state.lock:
                    detail = state.activity_details.get((tid, seq), "")
                self._send(200, {"detail": detail})
                return

            self._send(404, {"error": parsed.path})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            self._check_leak(raw)
            body = json.loads(raw.decode("utf-8")) if raw else {}

            if parsed.path == "/api/auth/login":
                if body.get("username") == "ARTEX" and body.get("password") == "pass123":
                    self._send(200, {"token": state.token})
                else:
                    self._send(401, {"error": "bad credentials"})
                return

            if parsed.path == "/api/tasks":
                with state.lock:
                    tid = str(state.next_task_id)
                    state.next_task_id += 1
                    task = {"id": tid, "name": body.get("name"), "status": "running"}
                    state.tasks[tid] = task
                    state.create_requests.append(dict(body))
                    state.sse_queues.setdefault(tid, [])
                if on_task_created is not None:
                    threading.Thread(target=on_task_created, args=(tid, dict(body)), daemon=True).start()
                self._send(201, task)
                return

            if parsed.path.endswith("/control") and parsed.path.startswith("/api/tasks/"):
                tid = parsed.path.split("/")[3]
                with state.lock:
                    if tid in state.tasks:
                        state.tasks[tid]["status"] = "paused"
                    state.paused_tasks.append(tid)
                self._send(200, {"id": tid, "status": "paused", "paused": True})
                return

            if parsed.path.endswith("/goals") and parsed.path.startswith("/api/tasks/"):
                tid = parsed.path.split("/")[3]
                text = str(body.get("text") or "")
                with state.lock:
                    if tid in state.tasks:
                        state.tasks[tid]["status"] = "running"
                    state.goals_added.append((tid, text))
                if on_goal_added is not None:
                    threading.Thread(target=on_goal_added, args=(tid, text), daemon=True).start()
                self._send(200, {"id": 99, "text": text})
                return

            self._send(404, {"error": parsed.path})

        def do_PUT(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            body = json.loads(raw.decode("utf-8")) if raw else {}
            if parsed.path == "/api/settings":
                with state.lock:
                    state.settings.update(body)
                self._send(200, dict(state.settings))
                return
            if parsed.path == "/api/intercept/tool-config":
                with state.lock:
                    state.enabled_tools = list(body.get("enabled_tools") or [])
                self._send(200, {"ok": True})
                return
            if parsed.path == "/api/intercept/judge":
                with state.lock:
                    state.judge = dict(body)
                self._send(200, dict(state.judge))
                return
            self._send(404, {"error": parsed.path})

        def do_PATCH(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            body = json.loads(raw.decode("utf-8")) if raw else {}
            if parsed.path.startswith("/api/triggers/"):
                tr_id = int(parsed.path.split("/")[-1])
                with state.lock:
                    if tr_id in state.triggers:
                        state.triggers[tr_id].update(body)
                self._send(200, {"ok": True})
                return
            self._send(404, {"error": parsed.path})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ----------------------------------------------------------------------
# Integration tests: Mute guard + full 3-source end-to-end orchestration
# ----------------------------------------------------------------------
class TestContestMuteGuardAndEndToEnd(unittest.TestCase):
    def test_mute_guard_applies_and_restores_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zstate = _MockZhixuState(Path(tmp))
            zsrv = _start_mock_zhixu(zstate)
            try:
                client = ZhixuClient(f"http://127.0.0.1:{zsrv.server_port}", password="pass123")
                client.login()
                backup = Path(tmp) / "backup.json"
                with ContestMuteGuard(client, backup_path=backup):
                    self.assertEqual(zstate.enabled_tools, [])
                    self.assertFalse(zstate.judge["enabled"])
                    self.assertEqual(zstate.judge["fail_action"], "allow")
                    self.assertFalse(zstate.triggers[10]["enabled"])
                    self.assertTrue(zstate.triggers[10]["on_finding"])
                    for k in (
                        "auto_verify_findings",
                        "traffic_capture",
                        "worker_full_mitm_capture",
                        "task_auto_title_enabled",
                        "task_concurrency_enabled",
                        "notify_enabled",
                    ):
                        self.assertFalse(zstate.settings[k])
                    self.assertTrue(backup.is_file())

                # After exit, everything is restored identically
                self.assertEqual(zstate.enabled_tools, ["Bash", "FileWrite"])
                self.assertTrue(zstate.judge["enabled"])
                self.assertEqual(zstate.judge["fail_action"], "ask")
                self.assertTrue(zstate.triggers[10]["enabled"])
                self.assertTrue(zstate.settings["traffic_capture"])
                self.assertTrue(zstate.settings["auto_verify_findings"])
            finally:
                zsrv.shutdown()
                zsrv.server_close()

    def test_end_to_end_3_sources_early_stop_revive_and_cross_attempt_inherit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_dir = root / "zhixu-data"
            runs_dir = root / "runs"

            tsec_state = _MockTsecState(
                challenges=[
                    {"unique_code": "tch3-01", "title": "SSE Fast", "flag_count": 1, "correct_flag_count": 0},
                    {"unique_code": "tch3-02", "title": "Disk+Revive", "flag_count": 2, "correct_flag_count": 0},
                    {"unique_code": "tch3-03", "title": "Retry+Inherit", "flag_count": 1, "correct_flag_count": 0},
                ],
                answers={
                    "tch3-01": {"flag{sse_fast_101}"},
                    "tch3-02": {"flag{disk_spill_201}", "flag{revived_finding_202}"},
                    "tch3-03": {"flag{attempt2_detail_301}"},
                },
                max_active=3,
            )
            zstate = _MockZhixuState(work_dir)
            c3_attempts = {"count": 0}

            def on_task_created(tid: str, body: dict) -> None:
                name = str(body.get("name") or "")
                time.sleep(0.15)
                if "tch3-01" in name:
                    # Source 2: live SSE URL-encoded flag -> should trigger instant early stop
                    with zstate.lock:
                        zstate.sse_queues[tid].append(
                            {
                                "seq": 101,
                                "kind": "tool_result",
                                "summary": "curl ok: flag%7Bsse_fast_101%7D",
                                "detail": "",
                            }
                        )
                elif "tch3-02" in name:
                    # Source 3: large >30KB spillover file containing flag 1, then task ends early
                    spill = work_dir / "tasks" / tid / "i1" / ".tool-results"
                    spill.mkdir(parents=True, exist_ok=True)
                    (spill / "huge.log").write_text("X" * 30000 + "\nflag{disk_spill_201}\n", encoding="utf-8")
                    time.sleep(0.4)
                    with zstate.lock:
                        zstate.tasks[tid]["status"] = "done"
                elif "tch3-03" in name:
                    c3_attempts["count"] += 1
                    if c3_attempts["count"] == 1:
                        # Attempt 1: only emit a low-score noisy candidate (should defer, not live-submit)
                        # and finish without finding the real flag -> triggers attempt 2 with source_task_ids
                        with zstate.lock:
                            zstate.sse_queues[tid].append(
                                {"seq": 301, "kind": "tool_result", "summary": "weird{abc}", "detail": ""}
                            )
                            zstate.tasks[tid]["status"] = "done"
                    else:
                        # Attempt 2: SSE emits summary without flag, real flag is in lazy activity detail
                        with zstate.lock:
                            zstate.activity_details[(tid, 302)] = "full dump: flag{attempt2_detail_301}"
                            zstate.sse_queues[tid].append(
                                {"seq": 302, "kind": "tool_result", "summary": "command output ready", "detail": ""}
                            )

            def on_goal_added(tid: str, _text: str) -> None:
                time.sleep(0.15)
                with zstate.lock:
                    name = str((zstate.tasks.get(tid) or {}).get("name") or "")
                    if "tch3-02" in name:
                        # After revive on tch3-02, Source 1 (findings) delivers flag 2
                        zstate.findings.setdefault(tid, []).append(
                            {
                                "id": "f2",
                                "evidence_version": 1,
                                "summary": "root read",
                                "evidence": "flag{revived_finding_202}",
                            }
                        )
                    elif "tch3-03" in name:
                        # Attempt 1 still finishes without finding flag -> advances to Attempt 2
                        zstate.tasks[tid]["status"] = "done"

            tsrv = _start_mock_tsec(tsec_state)
            zsrv = _start_mock_zhixu(zstate, on_task_created=on_task_created, on_goal_added=on_goal_added)
            try:
                cfg = Config(
                    benchmark_base_url=f"http://127.0.0.1:{tsrv.server_port}",
                    benchmark_token="SECRET_BENCH_TOK",
                    zhixu_base_url=f"http://127.0.0.1:{zsrv.server_port}",
                    zhixu_password="pass123",
                    zhixu_work_dir=work_dir,
                    preset="45m",
                    workers=3,
                    total_minutes=3.0,
                    sweep_min_minutes=0.25,
                    sweep_max_minutes=0.4,
                    min_attempt_minutes=0.25,
                    max_attempt_minutes=0.4,
                    min_session_seconds=5.0,
                    watch_interval_seconds=0.1,
                    revive_min_remaining_seconds=5.0,
                    runs_dir=runs_dir,
                )
                rc = run_with_config(cfg)
                self.assertEqual(rc, 0)

                # All 3 challenges (4 flags total) solved!
                summary = json.loads((runs_dir / "summary.json").read_text(encoding="utf-8"))
                self.assertEqual(summary["completed"], 3)
                self.assertEqual(summary["flags_accepted"], 4)
                self.assertEqual(summary["flags_total"], 4)

                # Every created task enforced zero-ceremony flags & asset isolation
                self.assertGreaterEqual(len(zstate.create_requests), 4)
                for req in zstate.create_requests:
                    self.assertTrue(req["seed_first_intent"])
                    self.assertFalse(req["coverage_enabled"])
                    self.assertTrue(req["isolate_assets"])
                    self.assertFalse(req["share_global_assets"])

                # tch3-03 attempt 2 inherited attempt 1's task_id via source_task_ids
                c3_reqs = [r for r in zstate.create_requests if "tch3-03" in str(r.get("name"))]
                self.assertEqual(len(c3_reqs), 2)
                self.assertTrue(c3_reqs[1].get("source_task_ids"))

                # tch3-02 revived via POST /api/tasks/{id}/goals
                self.assertGreaterEqual(len(zstate.goals_added), 1)
                self.assertIn("1 个", zstate.goals_added[0][1])

                # Sub-second early stop called pause_task and closed all containers
                self.assertEqual(len(tsec_state.active), 0)
                self.assertGreaterEqual(len(zstate.paused_tasks), 3)

                # ZHIXU settings cleanly restored & BENCHMARK_TOKEN never leaked to ZHIXU
                self.assertTrue(zstate.judge["enabled"])
                self.assertTrue(zstate.triggers[10]["enabled"])
                self.assertEqual(zstate.enabled_tools, ["Bash", "FileWrite"])
                self.assertFalse(zstate.saw_benchmark_token)
            finally:
                tsrv.shutdown()
                tsrv.server_close()
                zsrv.shutdown()
                zsrv.server_close()

    def test_max_active_does_not_burn_attempt_and_task_ended_aborts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tsec_state = _MockTsecState(
                challenges=[
                    {"unique_code": "tch3-10", "title": "Ended", "flag_count": 1, "correct_flag_count": 0},
                ],
                answers={"tch3-10": {"flag{never_reached_1}"}},
                max_active=0,  # forces immediate max_active error first
            )
            zstate = _MockZhixuState(root / "data")
            tsrv = _start_mock_tsec(tsec_state)
            zsrv = _start_mock_zhixu(zstate)
            try:
                # Flip to task_ended right after listing so scheduler cleanly aborts
                def flip_ended() -> None:
                    time.sleep(0.2)
                    tsec_state.force_task_ended = True

                threading.Thread(target=flip_ended, daemon=True).start()
                cfg = Config(
                    benchmark_base_url=f"http://127.0.0.1:{tsrv.server_port}",
                    benchmark_token="SECRET_BENCH_TOK",
                    zhixu_base_url=f"http://127.0.0.1:{zsrv.server_port}",
                    zhixu_password="pass123",
                    preset="45m",
                    workers=1,
                    total_minutes=1.0,
                    watch_interval_seconds=0.1,
                    runs_dir=root / "runs",
                )
                rc = run_with_config(cfg)
                self.assertEqual(rc, 0)
                # Original settings still restored even after task_ended abort
                self.assertTrue(zstate.judge["enabled"])
                self.assertTrue(zstate.triggers[10]["enabled"])
            finally:
                tsrv.shutdown()
                tsrv.server_close()
                zsrv.shutdown()
                zsrv.server_close()

    def test_deferred_pool_rate_limits_low_score_noise(self) -> None:
        from contest.tsec_runner.runner import AttemptHarvester, Logger
        from contest.tsec_runner.tsec_api import TsecClient

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tsec_state = _MockTsecState(
                challenges=[{"unique_code": "tch3-99", "title": "Noise", "flag_count": 1, "correct_flag_count": 0}],
                answers={"tch3-99": {"flag{actual_secret_99}"}},
            )
            zstate = _MockZhixuState(root / "data")
            tsrv = _start_mock_tsec(tsec_state)
            zsrv = _start_mock_zhixu(zstate)
            try:
                cfg = Config(
                    benchmark_base_url=f"http://127.0.0.1:{tsrv.server_port}",
                    benchmark_token="SECRET_BENCH_TOK",
                    zhixu_base_url=f"http://127.0.0.1:{zsrv.server_port}",
                    zhixu_password="pass123",
                    max_submit_candidates=4,
                    submit_per_remaining=4,
                    runs_dir=root / "runs",
                )
                tsec = TsecClient(cfg.benchmark_base_url, cfg.benchmark_token)
                zhixu = ZhixuClient(cfg.zhixu_base_url, password="pass123")
                prog = Progress("tch3-99", total=1, correct=0)
                harvester = AttemptHarvester(
                    cfg,
                    tsec,
                    zhixu,
                    prog,
                    Logger(root / "runs" / "test.log"),
                    attempt_no=1,
                    task_id="1",
                    stop_event=threading.Event(),
                )
                # Feed 25 low-score noisy tokens (score = 2..4 < fast_lane 7)
                for i in range(25):
                    harvester.ingest(f"tplword{i}{{val_{i}}}", SRC_DISK, live=True)
                # None should have been submitted live!
                self.assertEqual(len(tsec_state.submit_calls), 0)
                # Round-end drain respects cap (4) instead of flooding 25 calls
                drained = harvester.drain_deferred()
                self.assertEqual(drained, 4)
                self.assertEqual(len(tsec_state.submit_calls), 4)
            finally:
                tsrv.shutdown()
                tsrv.server_close()
                zsrv.shutdown()
                zsrv.server_close()

    def test_overtime_spillover_rotates_models_and_resets_inheritance_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tsec_state = _MockTsecState(
                challenges=[
                    {"unique_code": "tch3-ot", "title": "Stubborn", "flag_count": 1, "correct_flag_count": 0},
                ],
                answers={"tch3-ot": {"flag{overtime_breakthrough_333}"}},
                max_active=2,
            )
            zstate = _MockZhixuState(root / "data")
            seen_attempts = {"n": 0}

            def on_task_created(tid: str, _body: dict) -> None:
                time.sleep(0.1)
                seen_attempts["n"] += 1
                if seen_attempts["n"] < 3:
                    # Attempts 1 and 2 finish without finding flag -> hits max_attempts=2
                    with zstate.lock:
                        zstate.tasks[tid]["status"] = "done"
                else:
                    # Attempt 3 (overtime > max_attempts=2) solves via live SSE
                    with zstate.lock:
                        zstate.sse_queues[tid].append(
                            {
                                "seq": 501,
                                "kind": "tool_result",
                                "summary": "flag{overtime_breakthrough_333}",
                                "detail": "",
                            }
                        )

            tsrv = _start_mock_tsec(tsec_state)
            zsrv = _start_mock_zhixu(zstate, on_task_created=on_task_created)
            try:
                cfg = Config(
                    benchmark_base_url=f"http://127.0.0.1:{tsrv.server_port}",
                    benchmark_token="SECRET_BENCH_TOK",
                    zhixu_base_url=f"http://127.0.0.1:{zsrv.server_port}",
                    zhixu_password="pass123",
                    zhixu_llm_profile_ids=(1, 2),
                    zhixu_strong_llm_profile_ids=(5, 4, 2),
                    zhixu_strong_after_attempt=2,
                    preset="45m",
                    workers=1,
                    total_minutes=3.0,
                    max_attempts=2,
                    overtime_continue=True,
                    overtime_fresh_eyes=True,
                    rotate_strong_profiles=True,
                    sweep_min_minutes=0.2,
                    sweep_max_minutes=0.3,
                    min_attempt_minutes=0.2,
                    max_attempt_minutes=0.3,
                    min_session_seconds=5.0,
                    watch_interval_seconds=0.1,
                    max_revives_per_attempt=0,
                    runs_dir=root / "runs",
                )
                rc = run_with_config(cfg)
                self.assertEqual(rc, 0)
                summary = json.loads((root / "runs" / "summary.json").read_text(encoding="utf-8"))
                self.assertEqual(summary["completed"], 1)
                self.assertEqual(summary["challenges"][0]["attempts"], 3)

                reqs = zstate.create_requests
                self.assertEqual(len(reqs), 3)
                # Attempt 1: base profile chain, no inheritance
                self.assertEqual(reqs[0]["llm_profile_ids"], [1, 2])
                self.assertEqual(reqs[0].get("source_task_ids"), None)
                # Attempt 2 (== strong_after_attempt): strong lead [5,4,2] + inherited attempt 1
                self.assertEqual(reqs[1]["llm_profile_ids"], [5, 4, 2])
                self.assertEqual(reqs[1]["source_task_ids"], ["1"])
                # Attempt 3 (overtime > max_attempts=2): rotated lead [4,2,5] + fresh eyes (no inheritance)
                self.assertEqual(reqs[2]["llm_profile_ids"], [4, 2, 5])
                self.assertEqual(reqs[2].get("source_task_ids"), None)
                self.assertIn("加时破局提示", reqs[2]["description"])
            finally:
                tsrv.shutdown()
                tsrv.server_close()
                zsrv.shutdown()
                zsrv.server_close()

    def test_overtime_disabled_stops_at_max_attempts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tsec_state = _MockTsecState(
                challenges=[
                    {"unique_code": "tch3-cap", "title": "Capped", "flag_count": 1, "correct_flag_count": 0},
                ],
                answers={"tch3-cap": {"flag{unreachable_cap}"}},
            )
            zstate = _MockZhixuState(root / "data")

            def on_task_created(tid: str, _body: dict) -> None:
                time.sleep(0.1)
                with zstate.lock:
                    zstate.tasks[tid]["status"] = "done"

            tsrv = _start_mock_tsec(tsec_state)
            zsrv = _start_mock_zhixu(zstate, on_task_created=on_task_created)
            try:
                cfg = Config(
                    benchmark_base_url=f"http://127.0.0.1:{tsrv.server_port}",
                    benchmark_token="SECRET_BENCH_TOK",
                    zhixu_base_url=f"http://127.0.0.1:{zsrv.server_port}",
                    zhixu_password="pass123",
                    preset="45m",
                    workers=1,
                    total_minutes=3.0,
                    max_attempts=2,
                    overtime_continue=False,
                    min_session_seconds=5.0,
                    watch_interval_seconds=0.1,
                    max_revives_per_attempt=0,
                    runs_dir=root / "runs",
                )
                rc = run_with_config(cfg)
                self.assertEqual(rc, 0)
                self.assertEqual(len(zstate.create_requests), 2)
            finally:
                tsrv.shutdown()
                tsrv.server_close()
                zsrv.shutdown()
                zsrv.server_close()


if __name__ == "__main__":
    unittest.main()

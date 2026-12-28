"""Pure-stdlib HTTP/SSE client and zero-invasion Contest Mute guard for ZHIXU."""

from __future__ import annotations

import http.client
import json
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterator

# Settings toggled off during contest runs (zero impact on Worker system prompt).
CONTEST_MUTE_SETTINGS: dict[str, bool] = {
    "auto_verify_findings": False,
    "traffic_capture": False,
    "worker_full_mitm_capture": False,
    "task_auto_title_enabled": False,
    "task_concurrency_enabled": False,
    "notify_enabled": False,
}

# Trigger keys preserved verbatim when toggling ``enabled`` on PATCH /api/triggers/{id}.
_TRIGGER_PATCH_FIELDS = (
    "interval_sec",
    "on_finding",
    "on_goal_met",
    "on_task_timeout",
    "on_tool_call",
    "on_task_create",
    "interval_message",
    "finding_message",
    "goal_message",
    "task_timeout_message",
    "tool_call_message",
    "task_create_message",
    "tool_names",
)


class ZhixuApiError(RuntimeError):
    def __init__(self, status: int | None, message: str, *, path: str = "") -> None:
        super().__init__(f"zhixu {status} {path}: {message}" if status else f"zhixu {path}: {message}")
        self.status = status
        self.message = message
        self.path = path


class ZhixuClient:
    """Thread-safe pure-stdlib client for ZHIXU REST and SSE APIs."""

    def __init__(
        self,
        base_url: str,
        *,
        username: str = "ARTEX",
        password: str = "",
        token: str = "",
        timeout: float = 30.0,
        log: Callable[[str], None] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self._token = token.strip()
        self.timeout = timeout
        self._log = log or (lambda *_: None)
        self._auth_lock = threading.Lock()

    @property
    def token(self) -> str:
        with self._auth_lock:
            return self._token

    def login(self) -> str:
        """Authenticate against ``POST /api/auth/login`` unless a token is already set."""
        with self._auth_lock:
            if self._token:
                return self._token
            if not self.password:
                raise ZhixuApiError(None, "neither token nor password configured", path="/api/auth/login")
            data = self._request(
                "POST",
                "/api/auth/login",
                json_body={"username": self.username, "password": self.password},
                auth=False,
            )
            tok = str((data or {}).get("token") or "").strip() if isinstance(data, dict) else ""
            if not tok:
                raise ZhixuApiError(500, "login response missing token", path="/api/auth/login")
            self._token = tok
            return tok

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        auth: bool = True,
        retries: int = 2,
    ) -> Any:
        url = self.base_url + path
        if params:
            query = urllib.parse.urlencode(
                [(k, str(v)) for k, v in params.items() if v is not None]
            )
            if query:
                url = f"{url}?{query}"

        raw_body: bytes | None = None
        headers = {
            "Accept": "application/json",
            "User-Agent": "Zhixu-TSecRunner/1.0",
        }
        if auth:
            tok = self.token
            if tok:
                headers["Authorization"] = f"Bearer {tok}"
        if json_body is not None:
            raw_body = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"

        last_err: ZhixuApiError | None = None
        for attempt in range(retries + 1):
            req = urllib.request.Request(url, data=raw_body, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    content = resp.read()
                    return _parse_json(content)
            except urllib.error.HTTPError as exc:
                try:
                    raw = exc.read().decode("utf-8", errors="replace")
                except Exception:
                    raw = ""
                parsed = _parse_json(raw.encode("utf-8"))
                msg = (
                    str(parsed.get("error") or parsed.get("message") or raw[:300])
                    if isinstance(parsed, dict)
                    else raw[:300]
                )
                # Refresh JWT once on 401 when password is available.
                if exc.code == 401 and auth and self.password and attempt == 0:
                    with self._auth_lock:
                        self._token = ""
                    self.login()
                    headers["Authorization"] = f"Bearer {self.token}"
                    continue
                last_err = ZhixuApiError(exc.code, msg, path=path)
                if exc.code in (429, 500, 502, 503, 504) and attempt < retries:
                    time.sleep(0.8 * (attempt + 1))
                    continue
                raise last_err
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_err = ZhixuApiError(None, str(exc), path=path)
                if attempt < retries:
                    time.sleep(0.8 * (attempt + 1))
                    continue
                raise last_err

        assert last_err is not None
        raise last_err

    # ------------------------------------------------------------------
    # Settings / Intercept / Triggers (used by ContestMuteGuard)
    # ------------------------------------------------------------------
    def get_settings(self) -> dict[str, Any]:
        data = self._request("GET", "/api/settings")
        return data if isinstance(data, dict) else {}

    def put_settings(self, patch: dict[str, Any]) -> dict[str, Any]:
        data = self._request("PUT", "/api/settings", json_body=patch)
        return data if isinstance(data, dict) else {}

    def get_intercept_tool_config(self) -> list[str]:
        data = self._request("GET", "/api/intercept/tool-config")
        if isinstance(data, dict) and isinstance(data.get("enabled_tools"), list):
            return [str(x) for x in data["enabled_tools"]]
        return []

    def set_intercept_tool_config(self, enabled_tools: list[str]) -> None:
        self._request("PUT", "/api/intercept/tool-config", json_body={"enabled_tools": list(enabled_tools)})

    def get_intercept_judge(self) -> dict[str, Any]:
        data = self._request("GET", "/api/intercept/judge")
        return data if isinstance(data, dict) else {}

    def set_intercept_judge(self, cfg: dict[str, Any]) -> None:
        self._request("PUT", "/api/intercept/judge", json_body=cfg)

    def list_agents(self) -> list[dict[str, Any]]:
        data = self._request("GET", "/api/agents")
        if isinstance(data, dict) and isinstance(data.get("agents"), list):
            return [item for item in data["agents"] if isinstance(item, dict)]
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        return []

    def list_agent_triggers(self, agent_key: str) -> list[dict[str, Any]]:
        data = self._request("GET", f"/api/agents/{urllib.parse.quote(agent_key, safe='')}/triggers")
        if isinstance(data, dict) and isinstance(data.get("triggers"), list):
            return [item for item in data["triggers"] if isinstance(item, dict)]
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        return []

    def update_trigger(self, trigger_id: int | str, payload: dict[str, Any]) -> None:
        self._request("PATCH", f"/api/triggers/{trigger_id}", json_body=payload)

    # ------------------------------------------------------------------
    # Tasks / Goals / Exploration
    # ------------------------------------------------------------------
    def create_task(
        self,
        *,
        name: str,
        description: str,
        goal: str,
        timeout_seconds: int,
        plan_heartbeat_seconds: int = 120,
        seed_first_intent: bool = True,
        coverage_enabled: bool = False,
        isolate_assets: bool = True,
        share_global_assets: bool = False,
        worker_count: int = 1,
        source_task_ids: list[str] | None = None,
        llm_profile_ids: list[int] | None = None,
        category_id: int | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "name": name,
            "description": description,
            "goal": goal,
            "timeout_seconds": max(0, int(timeout_seconds)),
            "plan_heartbeat_seconds": max(60, int(plan_heartbeat_seconds)),
            "seed_first_intent": bool(seed_first_intent),
            "coverage_enabled": bool(coverage_enabled),
            "isolate_assets": bool(isolate_assets),
            "share_global_assets": bool(share_global_assets),
            "worker_count": max(1, int(worker_count)),
        }
        if source_task_ids:
            body["source_task_ids"] = [str(tid) for tid in source_task_ids if str(tid).strip()]
        if llm_profile_ids:
            body["llm_profile_ids"] = [int(pid) for pid in llm_profile_ids if int(pid) > 0]
        if category_id is not None and category_id > 0:
            body["category_id"] = int(category_id)
        data = self._request("POST", "/api/tasks", json_body=body)
        return data if isinstance(data, dict) else {}

    def get_task(self, task_id: str) -> dict[str, Any]:
        data = self._request("GET", f"/api/tasks/{urllib.parse.quote(str(task_id), safe='')}")
        return data if isinstance(data, dict) else {}

    def pause_task(self, task_id: str) -> bool:
        """Stop all running workers for *task_id* via ``POST /api/tasks/{id}/control``."""
        try:
            self._request(
                "POST",
                f"/api/tasks/{urllib.parse.quote(str(task_id), safe='')}/control",
                json_body={"action": "pause"},
                retries=1,
            )
            return True
        except ZhixuApiError as exc:
            # 409 means the task is already terminal or paused — desired end state.
            if exc.status in (404, 409):
                return False
            raise

    def add_goal(self, task_id: str, text: str) -> dict[str, Any]:
        """Append a goal via ``POST /api/tasks/{id}/goals`` (also revives early-stopped tasks)."""
        data = self._request(
            "POST",
            f"/api/tasks/{urllib.parse.quote(str(task_id), safe='')}/goals",
            json_body={"text": text},
            retries=1,
        )
        return data if isinstance(data, dict) else {}

    def list_findings(self, task_id: str) -> list[dict[str, Any]]:
        data = self._request("GET", "/api/exploration/findings", params={"task": task_id}, retries=1)
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if isinstance(data, dict) and isinstance(data.get("items"), list):
            return [item for item in data["items"] if isinstance(item, dict)]
        return []

    def list_activity(self, task_id: str) -> list[dict[str, Any]]:
        data = self._request("GET", "/api/exploration/activity", params={"task": task_id}, retries=1)
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if isinstance(data, dict):
            for key in ("items", "activities", "data"):
                if isinstance(data.get(key), list):
                    return [item for item in data[key] if isinstance(item, dict)]
        return []

    def get_activity_detail(self, task_id: str, seq: int | str) -> str:
        data = self._request(
            "GET",
            f"/api/exploration/activity/{seq}",
            params={"task": task_id},
            retries=1,
        )
        if isinstance(data, dict):
            detail = data.get("detail")
            return str(detail) if detail else ""
        return ""

    # ------------------------------------------------------------------
    # SSE live activity stream
    # ------------------------------------------------------------------
    def iter_activity_stream(
        self,
        task_id: str,
        stop_event: threading.Event,
        *,
        since: int = 0,
        live_only: bool = True,
        socket_timeout: float = 1.5,
    ) -> Iterator[dict[str, Any]]:
        """Yield ``ActivityDTO`` dicts from ``GET /api/exploration/activity/stream``.

        Uses ``http.client`` directly with a short read timeout so ``stop_event``
        cancels promptly without blocking for heartbeats, and reconnects with
        ``Last-Event-ID`` on transient drops.
        """
        parsed = urllib.parse.urlsplit(self.base_url)
        scheme = parsed.scheme.lower() or "http"
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if scheme == "https" else 80)
        base_path = parsed.path.rstrip("/")
        last_id = str(since) if since > 0 else ""

        read_timeout = max(1.0, float(socket_timeout))
        connect_timeout = max(10.0, read_timeout)

        while not stop_event.is_set():
            query_items: list[tuple[str, str]] = [("task", str(task_id))]
            if last_id:
                query_items.append(("since", last_id))
            elif live_only:
                query_items.append(("live", "1"))
            tok = self.token
            if tok:
                query_items.append(("token", tok))
            path = f"{base_path}/api/exploration/activity/stream?{urllib.parse.urlencode(query_items)}"

            conn: http.client.HTTPConnection | None = None
            try:
                if scheme == "https":
                    conn = http.client.HTTPSConnection(
                        host, port, timeout=connect_timeout, context=ssl.create_default_context()
                    )
                else:
                    conn = http.client.HTTPConnection(host, port, timeout=connect_timeout)
                headers = {
                    "Accept": "text/event-stream",
                    "Cache-Control": "no-cache",
                    "User-Agent": "Zhixu-TSecRunner/1.0",
                }
                if tok:
                    headers["Authorization"] = f"Bearer {tok}"
                if last_id:
                    headers["Last-Event-ID"] = last_id

                conn.request("GET", path, headers=headers)
                resp = conn.getresponse()
                if resp.status != 200:
                    resp.read()
                    if resp.status in (401, 404):
                        return
                    stop_event.wait(1.0)
                    continue

                if conn.sock is not None:
                    conn.sock.settimeout(read_timeout)

                data_lines: list[str] = []
                event_id = ""
                while not stop_event.is_set():
                    try:
                        # Use HTTPResponse.readline() (NOT resp.fp.readline()) so
                        # Go net/http Transfer-Encoding: chunked streams are decoded cleanly.
                        raw = resp.readline()
                    except TimeoutError:
                        continue
                    except (http.client.IncompleteRead, OSError):
                        break
                    if not raw:
                        # Server closed stream cleanly.
                        break
                    line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                    if not line:
                        if data_lines:
                            payload = "\n".join(data_lines)
                            data_lines.clear()
                            if event_id:
                                last_id = event_id
                            event_id = ""
                            obj = _parse_json(payload.encode("utf-8"))
                            if isinstance(obj, dict):
                                if obj.get("seq"):
                                    last_id = str(obj["seq"])
                                yield obj
                        continue
                    if line.startswith(":"):
                        continue
                    if line.startswith("id:"):
                        event_id = line[3:].strip()
                    elif line.startswith("data:"):
                        data_lines.append(line[5:].lstrip(" "))
            except (http.client.HTTPException, OSError):
                if stop_event.is_set():
                    return
                stop_event.wait(1.0)
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass


def _build_trigger_patch(trigger: dict[str, Any], *, enabled: bool) -> dict[str, Any]:
    patch: dict[str, Any] = {"enabled": bool(enabled)}
    for key in _TRIGGER_PATCH_FIELDS:
        if key in trigger:
            patch[key] = trigger[key]
    if patch.get("tool_names") is None:
        patch["tool_names"] = []
    return patch


class ContestMuteGuard:
    """Context manager that disables intercept/judge, reporter triggers, and background
    overhead via ZHIXU's existing HTTP APIs, saving a backup and restoring on exit.
    """

    def __init__(
        self,
        client: ZhixuClient,
        *,
        backup_path: Path | None = None,
        enabled: bool = True,
        restore_on_exit: bool = True,
        log: Callable[[str], None] | None = None,
    ) -> None:
        self.client = client
        self.backup_path = backup_path
        self.enabled = enabled
        self.restore_on_exit = restore_on_exit
        self._log = log or (lambda *_: None)
        self.snapshot: dict[str, Any] | None = None
        self._restored = False
        self._lock = threading.Lock()

    def apply(self) -> dict[str, Any]:
        if not self.enabled:
            return {}
        settings_now = self.client.get_settings()
        orig_settings = {k: settings_now[k] for k in CONTEST_MUTE_SETTINGS if k in settings_now}
        orig_enabled_tools = self.client.get_intercept_tool_config()
        orig_judge = self.client.get_intercept_judge()

        disabled_triggers: list[dict[str, Any]] = []
        custom_agent_keys: list[str] = []
        try:
            agents = self.client.list_agents()
            for agent in agents:
                if not agent.get("builtin") and agent.get("key"):
                    custom_agent_keys.append(str(agent["key"]))
        except Exception as exc:
            self._log(f"[mute] warn: list_agents failed ({exc}); falling back to ['reporter']")
            custom_agent_keys = ["reporter"]
        if "reporter" not in custom_agent_keys:
            custom_agent_keys.append("reporter")

        for key in custom_agent_keys:
            try:
                triggers = self.client.list_agent_triggers(key)
            except ZhixuApiError as exc:
                if exc.status == 404:
                    continue
                self._log(f"[mute] warn: list triggers for {key} failed: {exc}")
                continue
            for tr in triggers:
                if tr.get("enabled") and tr.get("id") is not None:
                    disabled_triggers.append(tr)

        self.snapshot = {
            "captured_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "settings": orig_settings,
            "intercept_enabled_tools": orig_enabled_tools,
            "intercept_judge": orig_judge,
            "disabled_triggers": disabled_triggers,
        }
        if self.backup_path is not None:
            try:
                self.backup_path.parent.mkdir(parents=True, exist_ok=True)
                self.backup_path.write_text(
                    json.dumps(self.snapshot, ensure_ascii=False, indent=2), encoding="utf-8"
                )
            except OSError as exc:
                self._log(f"[mute] warn: could not write backup {self.backup_path}: {exc}")

        # 1. Disable intercept tool list + LLM judge fallback.
        self.client.set_intercept_tool_config([])
        if orig_judge:
            muted_judge = dict(orig_judge)
            muted_judge["enabled"] = False
            muted_judge["fail_action"] = "allow"
            muted_judge["ask_timeout_action"] = "allow"
            self.client.set_intercept_judge(muted_judge)

        # 2. Disable custom post-processing triggers (reporter, retester, etc.).
        for tr in disabled_triggers:
            self.client.update_trigger(tr["id"], _build_trigger_patch(tr, enabled=False))

        # 3. Disable background settings overhead.
        if orig_settings:
            self.client.put_settings({k: CONTEST_MUTE_SETTINGS[k] for k in orig_settings})
        else:
            self.client.put_settings(dict(CONTEST_MUTE_SETTINGS))

        self._log(
            f"[mute] contest mode applied | intercept_tools={len(orig_enabled_tools)}->0 "
            f"| judge={orig_judge.get('enabled', False)}->False "
            f"| disabled_triggers={len(disabled_triggers)} "
            f"| settings_muted={len(orig_settings) or len(CONTEST_MUTE_SETTINGS)}"
        )
        return self.snapshot

    def restore(self) -> None:
        with self._lock:
            if not self.enabled or not self.restore_on_exit or self.snapshot is None or self._restored:
                return
            self._restored = True

        snap = self.snapshot
        errors: list[str] = []
        try:
            self.client.set_intercept_tool_config(list(snap.get("intercept_enabled_tools") or []))
        except Exception as exc:
            errors.append(f"intercept_tools: {exc}")
        try:
            orig_judge = snap.get("intercept_judge")
            if isinstance(orig_judge, dict) and orig_judge:
                self.client.set_intercept_judge(orig_judge)
        except Exception as exc:
            errors.append(f"intercept_judge: {exc}")
        for tr in snap.get("disabled_triggers") or []:
            try:
                self.client.update_trigger(tr["id"], _build_trigger_patch(tr, enabled=True))
            except Exception as exc:
                errors.append(f"trigger#{tr.get('id')}: {exc}")
        try:
            orig_settings = snap.get("settings")
            if isinstance(orig_settings, dict) and orig_settings:
                self.client.put_settings(orig_settings)
        except Exception as exc:
            errors.append(f"settings: {exc}")

        if errors:
            self._log("[mute] restore finished with warnings: " + "; ".join(errors))
        else:
            self._log("[mute] restored original ZHIXU intercept/triggers/settings cleanly")

    def __enter__(self) -> "ContestMuteGuard":
        self.apply()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.restore()


def _parse_json(content: bytes) -> Any:
    if not content:
        return None
    try:
        return json.loads(content.decode("utf-8", errors="replace"))
    except ValueError:
        return None

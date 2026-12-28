"""Pure-stdlib HTTP client for TSecBench OpenAPI (``/openapi/v1/challenges/*``)."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})


class ApiError(RuntimeError):
    """Business or transport error returned by the TSecBench platform."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int | None = None,
        detail: Any = None,
        path: str = "",
    ) -> None:
        super().__init__(f"{code} ({status}): {message}" if status else f"{code}: {message}")
        self.code = code
        self.message = message
        self.status = status
        self.detail = detail
        self.path = path

    @property
    def max_active(self) -> bool:
        text = f"{self.code} {self.message}".lower()
        return (
            (self.code == "invalid_state" and "max active" in text)
            or "max active" in text
            or "最大并发" in self.message
            or "达到并发上限" in self.message
        )

    @property
    def task_ended(self) -> bool:
        """True when the benchmark evaluation window has ended or expired."""
        if self.max_active:
            return False
        if self.code in ("invalid_state", "task_ended", "run_ended", "task_expired", "expired"):
            return True
        text = f"{self.code} {self.message}".lower()
        markers = (
            "task ended",
            "task has ended",
            "run has ended",
            "run ended",
            "task expired",
            "run expired",
            "time limit exceeded",
            "no longer active",
            "submission closed",
            "已结束",
            "已过期",
            "任务结束",
            "评测结束",
        )
        return any(marker in text for marker in markers)

    @property
    def duplicate(self) -> bool:
        text = f"{self.code} {self.message}".lower()
        return self.code == "duplicate" or "already submitted" in text or "重复提交" in self.message


def _normalize_list(data: Any) -> list[dict]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        for key in ("challenges", "data", "items", "results"):
            value = data.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
    return []


class TsecClient:
    """Thread-safe stdlib HTTP client for the TSecBench evaluation platform."""

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        timeout: float = 30.0,
        log: Callable[[str], None] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self._log = log or (lambda *_: None)

    def close(self) -> None:
        return None

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        retries: int = 3,
        base_delay: float = 2.0,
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
            "BENCHMARK_TOKEN": self.token,
            "Accept": "application/json",
            "User-Agent": "Zhixu-TSecRunner/1.0",
        }
        if json_body is not None:
            raw_body = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"

        delays = [base_delay * (1.7 ** i) for i in range(max(0, retries))]
        last_error: ApiError | None = None

        for attempt in range(retries + 1):
            req = urllib.request.Request(url, data=raw_body, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    status = resp.status
                    content = resp.read()
            except urllib.error.HTTPError as exc:
                status = exc.code
                try:
                    content = exc.read()
                except Exception:
                    content = b""
                parsed = _parse_json_bytes(content)
                text = content.decode("utf-8", errors="replace")
                if isinstance(parsed, dict):
                    code = str(parsed.get("code") or f"http_{status}")
                    message = str(parsed.get("message") or text[:300])
                    detail = parsed.get("detail")
                else:
                    code = f"http_{status}"
                    message = text[:300]
                    detail = None
                last_error = ApiError(code, message, status=status, detail=detail, path=path)
                if status in RETRYABLE_STATUS and attempt < retries:
                    self._sleep(delays[attempt])
                    continue
                raise last_error
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_error = ApiError("transport_error", str(exc), path=path)
                if attempt < retries:
                    self._sleep(delays[attempt])
                    continue
                raise last_error

            parsed = _parse_json_bytes(content)
            if status < 300:
                return parsed if parsed is not None else {}

            text = content.decode("utf-8", errors="replace")
            last_error = ApiError(f"http_{status}", text[:300], status=status, path=path)
            if status in RETRYABLE_STATUS and attempt < retries:
                self._sleep(delays[attempt])
                continue
            raise last_error

        assert last_error is not None
        raise last_error

    def _sleep(self, seconds: float) -> None:
        self._log(f"    [tsec] retry in {seconds:.1f}s …")
        time.sleep(seconds)

    def list_challenges(self, retries: int = 4) -> list[dict]:
        data = self._request("GET", "/openapi/v1/challenges", retries=retries)
        return _normalize_list(data)

    def start_challenge(self, unique_code: str, retries: int = 4) -> dict:
        data = self._request(
            "POST",
            "/openapi/v1/challenges/start",
            params={"unique_code": unique_code},
            retries=retries,
            base_delay=2.5,
        )
        if isinstance(data, dict):
            addrs = data.get("container_addr")
            if isinstance(addrs, str):
                data["container_addr"] = [a.strip() for a in addrs.split(",") if a.strip()]
            elif isinstance(addrs, list):
                flat: list[str] = []
                for item in addrs:
                    for piece in str(item).split(","):
                        if piece.strip():
                            flat.append(piece.strip())
                data["container_addr"] = flat
            else:
                data["container_addr"] = []
            data.setdefault("unique_code", unique_code)
            return data
        return {"unique_code": unique_code, "container_addr": []}

    def submit_flag(self, unique_code: str, flag: str, retries: int = 3) -> dict:
        data = self._request(
            "POST",
            "/openapi/v1/challenges/submit",
            json_body={"unique_code": unique_code, "flag": flag},
            retries=retries,
            base_delay=1.5,
        )
        return data if isinstance(data, dict) else {}

    def close_challenge(self, unique_code: str, retries: int = 4) -> bool:
        try:
            data = self._request(
                "POST",
                "/openapi/v1/challenges/close",
                params={"unique_code": unique_code},
                retries=retries,
                base_delay=2.0,
            )
            return bool(isinstance(data, dict) and data.get("closed", True))
        except ApiError as exc:
            if exc.task_ended or exc.code in ("challenge_not_found",):
                return False
            raise

    def get_hint(self, unique_code: str, retries: int = 2) -> str | None:
        data = self._request(
            "GET",
            "/openapi/v1/challenges/hint",
            params={"unique_code": unique_code},
            retries=retries,
            base_delay=2.0,
        )
        if isinstance(data, dict):
            hint = data.get("hint")
            return str(hint) if hint else None
        return None


def _parse_json_bytes(content: bytes) -> Any:
    if not content:
        return None
    try:
        return json.loads(content.decode("utf-8", errors="replace"))
    except ValueError:
        return None

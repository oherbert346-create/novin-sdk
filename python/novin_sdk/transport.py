"""Hardened HTTP transport primitives for the Novin Python SDK."""
from __future__ import annotations

import asyncio
import random
import re
import time
import uuid
from collections.abc import Generator, Mapping
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit
from weakref import WeakKeyDictionary

import httpx

SDK_VERSION = "1.0.0"
MAX_ERROR_DETAIL_CHARS = 512
MAX_RETRIES_CEILING = 5
RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 502, 503, 504})

_BEARER_RE = re.compile(r"(?i)\bbearer\s+\S+")
_WS_RE = re.compile(r"[\r\n\t]+")
_TOKEN_VAULT: WeakKeyDictionary[_BearerAuth, str] = WeakKeyDictionary()


def _sanitize_detail(raw: Any, fallback: str = "") -> str:
    text = str(raw if raw is not None else fallback or "").strip()
    if not text:
        text = str(fallback or "")
    text = _WS_RE.sub(" ", text).strip()
    text = _BEARER_RE.sub("Bearer [REDACTED]", text)
    if len(text) > MAX_ERROR_DETAIL_CHARS:
        return text[: MAX_ERROR_DETAIL_CHARS - 3] + "..."
    return text


class NovinApiError(Exception):
    """Raised when the Novin API returns an error status, blocked redirect, or transport failure."""

    def __init__(
        self,
        status_code: int,
        detail: str,
        *,
        error_code: str = "",
        request_id: str = "",
        body: Any = None,
    ) -> None:
        safe_detail = _sanitize_detail(detail, f"HTTP {int(status_code)}")
        self.status_code = int(status_code)
        self.detail = safe_detail
        self.error_code = str(error_code or "").strip()[:128]
        self.request_id = str(request_id or "").strip()[:128]
        self.body = body
        super().__init__(f"Novin API HTTP {self.status_code}: {safe_detail}")


class _BearerAuth(httpx.Auth):
    """Private httpx.Auth storing the API token out-of-band with redacted repr."""

    def __init__(self, api_key: str) -> None:
        token = str(api_key or "").strip()
        if token:
            _TOKEN_VAULT[self] = token

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        token = _TOKEN_VAULT.get(self, "")
        if token and "authorization" not in request.headers:
            request.headers["Authorization"] = f"Bearer {token}"
        yield request

    def __repr__(self) -> str:
        if self in _TOKEN_VAULT:
            return "<_BearerAuth token=[REDACTED]>"
        return "<_BearerAuth unauthenticated>"


def validate_base_url(
    base_url: str,
    *,
    allow_insecure_http: bool = False,
    has_custom_transport: bool = False,
) -> str:
    """Validate and normalize the API base URL, enforcing HTTPS by default."""
    cleaned = str(base_url or "").strip().rstrip("/")
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("base_url must be a valid https:// URL")
    if parsed.username or parsed.password:
        raise ValueError("base_url must not embed credentials")
    if scheme == "http" and not (allow_insecure_http or has_custom_transport):
        raise ValueError(
            "Insecure http:// base_url is disabled by default; use https:// or pass allow_insecure_http=True"
        )
    return cleaned


def default_headers() -> dict[str, str]:
    return {
        "Accept": "application/json",
        "User-Agent": f"novin-sdk-python/{SDK_VERSION}",
    }


def _prepare_request_headers(
    method: str, headers: Mapping[str, str] | None
) -> dict[str, str] | None:
    out = dict(headers) if headers else {}
    if method.upper() == "POST" and not any(k.lower() == "idempotency-key" for k in out):
        out["Idempotency-Key"] = str(uuid.uuid4())
    return out or None


def _extract_request_id(resp: httpx.Response, data: Any) -> str:
    rid = resp.headers.get("x-request-id") or resp.headers.get("request-id") or ""
    if not rid and isinstance(data, dict):
        rid = str(data.get("request_id") or "")
    return rid.strip()[:128]


def _extract_error_code(data: Any) -> str:
    if not isinstance(data, dict):
        return ""
    raw = data.get("error_code") or data.get("code")
    if not raw and isinstance(data.get("error"), str):
        raw = data.get("error")
    return str(raw or "").strip()[:128]


def parse_retry_after(header_value: str | None) -> float | None:
    """Parse Retry-After seconds or HTTP-date into non-negative seconds."""
    raw = str(header_value or "").strip()
    if not raw:
        return None
    try:
        return max(0.0, float(raw))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, delta)
    except (TypeError, ValueError):
        return None


def compute_retry_delay(
    attempt: int,
    retry_after_header: str | None,
    *,
    base_backoff_sec: float = 0.25,
    max_backoff_sec: float = 10.0,
) -> float:
    """Compute bounded exponential backoff with jitter, honoring Retry-After."""
    retry_after = parse_retry_after(retry_after_header)
    if retry_after is not None:
        return min(retry_after, max_backoff_sec)
    exp = min(max_backoff_sec, max(0.0, base_backoff_sec) * (2 ** max(0, attempt)))
    jitter = random.uniform(0.0, exp * 0.25)
    return min(max_backoff_sec, exp + jitter)


def handle_response(resp: httpx.Response) -> Any:
    """Decode JSON/text response and raise sanitized NovinApiError on 3xx/4xx/5xx."""
    try:
        data: Any = resp.json() if resp.content else {}
    except ValueError:
        data = resp.text

    request_id = _extract_request_id(resp, data)
    if 300 <= resp.status_code < 400:
        raise NovinApiError(
            resp.status_code,
            "HTTP redirects are disabled to prevent credential leakage",
            error_code="redirect_blocked",
            request_id=request_id,
        )
    if resp.status_code >= 400:
        if isinstance(data, dict):
            raw_detail = (
                data.get("detail")
                or data.get("message")
                or data.get("error")
                or resp.reason_phrase
            )
        else:
            raw_detail = data or resp.reason_phrase or f"HTTP {resp.status_code}"
        raise NovinApiError(
            resp.status_code,
            _sanitize_detail(raw_detail, f"HTTP {resp.status_code}"),
            error_code=_extract_error_code(data),
            request_id=request_id,
            body=data if isinstance(data, dict) else None,
        )
    return data


def _clamp_retries(max_retries: int) -> int:
    return max(0, min(int(max_retries), MAX_RETRIES_CEILING))


class SyncTransport:
    """Synchronous HTTP transport with Bearer auth, redirect blocking, and bounded retries."""

    def __init__(
        self,
        base_url: str,
        *,
        api_key: str = "",
        timeout: float = 15.0,
        max_retries: int = 2,
        retry_backoff_sec: float = 0.25,
        max_backoff_sec: float = 10.0,
        allow_insecure_http: bool = False,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.allow_insecure_http = bool(allow_insecure_http)
        self.base_url = validate_base_url(
            base_url,
            allow_insecure_http=allow_insecure_http,
            has_custom_transport=transport is not None,
        )
        self.max_retries = _clamp_retries(max_retries)
        self.retry_backoff_sec = float(retry_backoff_sec)
        self.max_backoff_sec = float(max_backoff_sec)
        self._auth = _BearerAuth(api_key)
        self._client = httpx.Client(
            base_url=self.base_url,
            headers=default_headers(),
            auth=self._auth,
            timeout=timeout,
            follow_redirects=False,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Any = None,
        content: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        skip_auth: bool = False,
    ) -> Any:
        if content is not None and json_body is not None:
            raise ValueError("pass either json_body or content, not both")
        req_headers = _prepare_request_headers(method, headers)
        req_params = dict(params) if params else None
        req_kwargs: dict[str, Any] = {
            "params": req_params,
            "headers": req_headers,
        }
        if content is not None:
            req_kwargs["content"] = content
        elif json_body is not None:
            req_kwargs["json"] = json_body
        if skip_auth:
            req_kwargs["auth"] = None

        for attempt in range(self.max_retries + 1):
            try:
                resp = self._client.request(method, path, **req_kwargs)
            except httpx.TransportError as exc:
                if attempt >= self.max_retries:
                    raise NovinApiError(
                        0,
                        _sanitize_detail(str(exc) or exc.__class__.__name__, "transport error"),
                        error_code="transport_error",
                    ) from exc
                time.sleep(
                    compute_retry_delay(
                        attempt,
                        None,
                        base_backoff_sec=self.retry_backoff_sec,
                        max_backoff_sec=self.max_backoff_sec,
                    )
                )
                continue

            if resp.status_code in RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                time.sleep(
                    compute_retry_delay(
                        attempt,
                        resp.headers.get("retry-after"),
                        base_backoff_sec=self.retry_backoff_sec,
                        max_backoff_sec=self.max_backoff_sec,
                    )
                )
                continue
            return handle_response(resp)
        raise NovinApiError(0, "request retry loop exhausted", error_code="transport_error")

    def __repr__(self) -> str:
        return f"<SyncTransport base_url={self.base_url!r} auth={self._auth!r}>"


class AsyncTransport:
    """Asynchronous HTTP transport with Bearer auth, redirect blocking, and bounded retries."""

    def __init__(
        self,
        base_url: str,
        *,
        api_key: str = "",
        timeout: float = 15.0,
        max_retries: int = 2,
        retry_backoff_sec: float = 0.25,
        max_backoff_sec: float = 10.0,
        allow_insecure_http: bool = False,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.allow_insecure_http = bool(allow_insecure_http)
        self.base_url = validate_base_url(
            base_url,
            allow_insecure_http=allow_insecure_http,
            has_custom_transport=transport is not None,
        )
        self.max_retries = _clamp_retries(max_retries)
        self.retry_backoff_sec = float(retry_backoff_sec)
        self.max_backoff_sec = float(max_backoff_sec)
        self._auth = _BearerAuth(api_key)
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            headers=default_headers(),
            auth=self._auth,
            timeout=timeout,
            follow_redirects=False,
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Any = None,
        content: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        skip_auth: bool = False,
    ) -> Any:
        if content is not None and json_body is not None:
            raise ValueError("pass either json_body or content, not both")
        req_headers = _prepare_request_headers(method, headers)
        req_params = dict(params) if params else None
        req_kwargs: dict[str, Any] = {
            "params": req_params,
            "headers": req_headers,
        }
        if content is not None:
            req_kwargs["content"] = content
        elif json_body is not None:
            req_kwargs["json"] = json_body
        if skip_auth:
            req_kwargs["auth"] = None

        for attempt in range(self.max_retries + 1):
            try:
                resp = await self._client.request(method, path, **req_kwargs)
            except httpx.TransportError as exc:
                if attempt >= self.max_retries:
                    raise NovinApiError(
                        0,
                        _sanitize_detail(str(exc) or exc.__class__.__name__, "transport error"),
                        error_code="transport_error",
                    ) from exc
                await asyncio.sleep(
                    compute_retry_delay(
                        attempt,
                        None,
                        base_backoff_sec=self.retry_backoff_sec,
                        max_backoff_sec=self.max_backoff_sec,
                    )
                )
                continue

            if resp.status_code in RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                await asyncio.sleep(
                    compute_retry_delay(
                        attempt,
                        resp.headers.get("retry-after"),
                        base_backoff_sec=self.retry_backoff_sec,
                        max_backoff_sec=self.max_backoff_sec,
                    )
                )
                continue
            return handle_response(resp)
        raise NovinApiError(0, "request retry loop exhausted", error_code="transport_error")

    def __repr__(self) -> str:
        return f"<AsyncTransport base_url={self.base_url!r} auth={self._auth!r}>"

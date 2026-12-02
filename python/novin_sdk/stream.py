"""Unified SSE stream reader with Last-Event-ID auto-reconnect for Novin SDK."""
from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

import httpx

from novin_sdk.transport import (
    RETRYABLE_STATUS_CODES,
    AsyncTransport,
    NovinApiError,
    SyncTransport,
    compute_retry_delay,
)

HUMAN_ONLY_UI_WORDS: tuple[str, ...] = (
    "resolve",
    "dismiss",
    "escalate",
    "acknowledge",
    "steer",
    "recheck",
)
ALLOWED_UI_ACTIONS: frozenset[str] = frozenset(
    {
        "open_cameras",
        "open_investigation_panel",
        "highlight_evidence",
        "show_suggestion",
    }
)
MAX_UI_CAMERAS = 4


@dataclass(frozen=True)
class SseEvent:
    """One parsed Server-Sent Event frame from ``GET /api/v1/incidents/stream``."""

    id: str
    event: str
    data: Any
    raw_data: str = ""


def validate_ui_directive(action: str, camera_ids: Iterable[str] = ()) -> bool:
    """Client-side guard matching server policy: 1..4 cameras for open_cameras, 0..4 otherwise, zero human-only alarm actions."""
    act = str(action or "").strip().lower()
    if not act or act not in ALLOWED_UI_ACTIONS:
        return False
    if any(word in act for word in HUMAN_ONLY_UI_WORDS):
        return False
    cams = [str(c).strip() for c in (camera_ids or ()) if str(c).strip()]
    if act == "open_cameras" and len(cams) == 0:
        return False
    return len(cams) <= MAX_UI_CAMERAS


def parse_sse_lines(lines: Iterable[str]) -> Iterator[SseEvent]:
    """Incremental RFC 8895 SSE parser that skips comments and parses JSON payloads."""
    event_id = ""
    event_name = "message"
    data_lines: list[str] = []

    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if line == "":
            if data_lines:
                raw_data = "\n".join(data_lines)
                try:
                    parsed: Any = json.loads(raw_data)
                except ValueError:
                    parsed = raw_data
                yield SseEvent(id=event_id, event=event_name, data=parsed, raw_data=raw_data)
            event_id = ""
            event_name = "message"
            data_lines = []
            continue
        if line.startswith(":"):
            continue
        field, sep, value = line.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]
        if field == "id":
            event_id = value.strip()
        elif field == "event":
            event_name = value.strip() or "message"
        elif field == "data":
            data_lines.append(value)

    if data_lines:
        raw_data = "\n".join(data_lines)
        try:
            parsed = json.loads(raw_data)
        except ValueError:
            parsed = raw_data
        yield SseEvent(id=event_id, event=event_name, data=parsed, raw_data=raw_data)


def _stream_params(
    *,
    site_id: str | None = None,
    integration_id: str | None = None,
    events: Iterable[str] | None = None,
    max_events: int | None = None,
    keepalive_sec: float | None = None,
) -> dict[str, Any]:
    params: dict[str, Any] = {}
    if site_id:
        params["site_id"] = site_id
    if integration_id:
        params["integration_id"] = integration_id
    if events:
        joined = ",".join(str(e).strip() for e in events if str(e).strip())
        if joined:
            params["events"] = joined
    if max_events is not None and max_events > 0:
        params["max_events"] = int(max_events)
    if keepalive_sec is not None:
        params["keepalive_sec"] = float(keepalive_sec)
    return params


class SyncStreamResource:
    """Synchronous Unified SSE stream client with Last-Event-ID auto-reconnect."""

    def __init__(self, transport: SyncTransport) -> None:
        self._t = transport

    def subscribe(
        self,
        *,
        last_event_id: str = "",
        site_id: str | None = None,
        integration_id: str | None = None,
        events: Iterable[str] | None = None,
        max_events: int | None = None,
        keepalive_sec: float | None = None,
        reconnect: bool = True,
        max_reconnects: int = 5,
        reconnect_delay_sec: float = 0.5,
        headers: Mapping[str, str] | None = None,
    ) -> Iterator[SseEvent]:
        cursor = str(last_event_id or "").strip()
        params = _stream_params(
            site_id=site_id,
            integration_id=integration_id,
            events=events,
            max_events=max_events,
            keepalive_sec=keepalive_sec,
        )
        attempts = 0
        yielded = 0
        unlimited = max_reconnects < 0
        while True:
            req_headers = {"Accept": "text/event-stream"}
            if headers:
                req_headers.update(headers)
            if cursor:
                req_headers["Last-Event-ID"] = cursor
            retry_after: str | None = None
            try:
                stream_timeout = httpx.Timeout(connect=15.0, read=None, write=15.0, pool=15.0)
                with self._t._client.stream(
                    "GET",
                    "/api/v1/incidents/stream",
                    params=params or None,
                    headers=req_headers,
                    timeout=stream_timeout,
                ) as resp:
                    if 300 <= resp.status_code < 400:
                        raise NovinApiError(
                            resp.status_code,
                            "HTTP redirects are disabled to prevent credential leakage",
                            error_code="redirect_blocked",
                        )
                    if resp.status_code in RETRYABLE_STATUS_CODES:
                        if not reconnect or (not unlimited and attempts >= max_reconnects):
                            resp.read()
                            raise NovinApiError(
                                resp.status_code,
                                resp.text or f"SSE HTTP {resp.status_code}",
                            )
                        retry_after = resp.headers.get("retry-after")
                    elif resp.status_code >= 400:
                        resp.read()
                        raise NovinApiError(
                            resp.status_code,
                            resp.text or f"SSE HTTP {resp.status_code}",
                        )
                    else:
                        for ev in parse_sse_lines(resp.iter_lines()):
                            attempts = 0
                            if ev.id:
                                cursor = ev.id
                            yield ev
                            if ev.event != "ready":
                                yielded += 1
                                if max_events and yielded >= max_events:
                                    return
                        if not reconnect or (max_events and yielded >= max_events):
                            return
            except httpx.TransportError as exc:
                if not reconnect or (not unlimited and attempts >= max_reconnects):
                    raise NovinApiError(0, str(exc), error_code="stream_error") from exc
            attempts += 1
            if not unlimited and attempts > max_reconnects:
                return
            delay = compute_retry_delay(
                min(attempts - 1, 10),
                retry_after,
                base_backoff_sec=reconnect_delay_sec,
                max_backoff_sec=10.0,
            )
            time.sleep(delay)


class AsyncStreamResource:
    """Asynchronous Unified SSE stream client with Last-Event-ID auto-reconnect."""

    def __init__(self, transport: AsyncTransport) -> None:
        self._t = transport

    async def subscribe(
        self,
        *,
        last_event_id: str = "",
        site_id: str | None = None,
        integration_id: str | None = None,
        events: Iterable[str] | None = None,
        max_events: int | None = None,
        keepalive_sec: float | None = None,
        reconnect: bool = True,
        max_reconnects: int = 5,
        reconnect_delay_sec: float = 0.5,
        headers: Mapping[str, str] | None = None,
    ) -> AsyncIterator[SseEvent]:
        cursor = str(last_event_id or "").strip()
        params = _stream_params(
            site_id=site_id,
            integration_id=integration_id,
            events=events,
            max_events=max_events,
            keepalive_sec=keepalive_sec,
        )
        attempts = 0
        yielded = 0
        unlimited = max_reconnects < 0
        while True:
            req_headers = {"Accept": "text/event-stream"}
            if headers:
                req_headers.update(headers)
            if cursor:
                req_headers["Last-Event-ID"] = cursor
            retry_after: str | None = None
            try:
                stream_timeout = httpx.Timeout(connect=15.0, read=None, write=15.0, pool=15.0)
                async with self._t._client.stream(
                    "GET",
                    "/api/v1/incidents/stream",
                    params=params or None,
                    headers=req_headers,
                    timeout=stream_timeout,
                ) as resp:
                    if 300 <= resp.status_code < 400:
                        raise NovinApiError(
                            resp.status_code,
                            "HTTP redirects are disabled to prevent credential leakage",
                            error_code="redirect_blocked",
                        )
                    if resp.status_code in RETRYABLE_STATUS_CODES:
                        if not reconnect or (not unlimited and attempts >= max_reconnects):
                            await resp.aread()
                            raise NovinApiError(
                                resp.status_code,
                                resp.text or f"SSE HTTP {resp.status_code}",
                            )
                        retry_after = resp.headers.get("retry-after")
                    elif resp.status_code >= 400:
                        await resp.aread()
                        raise NovinApiError(
                            resp.status_code,
                            resp.text or f"SSE HTTP {resp.status_code}",
                        )
                    else:
                        event_id = ""
                        event_name = "message"
                        data_lines: list[str] = []
                        async for raw_line in resp.aiter_lines():
                            line = raw_line.rstrip("\r\n")
                            if line == "":
                                if data_lines:
                                    raw_data = "\n".join(data_lines)
                                    try:
                                        parsed: Any = json.loads(raw_data)
                                    except ValueError:
                                        parsed = raw_data
                                    ev = SseEvent(
                                        id=event_id,
                                        event=event_name,
                                        data=parsed,
                                        raw_data=raw_data,
                                    )
                                    attempts = 0
                                    if ev.id:
                                        cursor = ev.id
                                    yield ev
                                    if ev.event != "ready":
                                        yielded += 1
                                        if max_events and yielded >= max_events:
                                            return
                                event_id = ""
                                event_name = "message"
                                data_lines = []
                                continue
                            if line.startswith(":"):
                                continue
                            field, sep, value = line.partition(":")
                            if sep and value.startswith(" "):
                                value = value[1:]
                            if field == "id":
                                event_id = value.strip()
                            elif field == "event":
                                event_name = value.strip() or "message"
                            elif field == "data":
                                data_lines.append(value)
                        if data_lines:
                            raw_data = "\n".join(data_lines)
                            try:
                                parsed = json.loads(raw_data)
                            except ValueError:
                                parsed = raw_data
                            ev = SseEvent(
                                id=event_id,
                                event=event_name,
                                data=parsed,
                                raw_data=raw_data,
                            )
                            attempts = 0
                            if ev.id:
                                cursor = ev.id
                            yield ev
                            if ev.event != "ready":
                                yielded += 1
                                if max_events and yielded >= max_events:
                                    return
                        if not reconnect or (max_events and yielded >= max_events):
                            return
            except httpx.TransportError as exc:
                if not reconnect or (not unlimited and attempts >= max_reconnects):
                    raise NovinApiError(0, str(exc), error_code="stream_error") from exc
            attempts += 1
            if not unlimited and attempts > max_reconnects:
                return
            delay = compute_retry_delay(
                min(attempts - 1, 10),
                retry_after,
                base_backoff_sec=reconnect_delay_sec,
                max_backoff_sec=10.0,
            )
            await asyncio.sleep(delay)

"""Presigned media uploader & SDK Camera/UI Provider Bridge helpers."""
from __future__ import annotations

import asyncio
import contextlib
import inspect
from collections.abc import Awaitable, Callable, Iterable, Mapping
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlsplit

import httpx

from novin_sdk.stream import SseEvent, validate_ui_directive
from novin_sdk.transport import AsyncTransport, NovinApiError, SyncTransport

if TYPE_CHECKING:
    from novin_sdk.client import AsyncNovinClient


def _seg(value: str, label: str) -> str:
    cleaned = str(value or "").strip()
    if not cleaned:
        raise ValueError(f"{label} must be a non-empty string")
    return quote(cleaned, safe="")


def _validate_upload_url(upload_url: str, *, allow_insecure_http: bool) -> tuple[bool, str]:
    cleaned = str(upload_url or "").strip()
    if not cleaned:
        raise ValueError("upload_url must be a non-empty URL")
    if cleaned.startswith("//"):
        raise ValueError("upload_url must not be protocol-relative")
    if cleaned.startswith("/"):
        return True, cleaned
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"Unsupported upload_url scheme: {parsed.scheme or 'missing'}")
    if parsed.username or parsed.password:
        raise ValueError("upload_url must not embed credentials")
    if scheme == "http" and not allow_insecure_http:
        raise ValueError("HTTPS is required for presigned upload_url by default")
    return False, cleaned


def _strip_auth_headers(headers: Mapping[str, str] | None, *, fallback_content_type: str = "") -> dict[str, str]:
    out = {
        str(k): str(v)
        for k, v in (headers or {}).items()
        if str(k).lower() != "authorization"
    }
    if fallback_content_type and not any(k.lower() == "content-type" for k in out):
        out["Content-Type"] = fallback_content_type
    return out


def _check_upload_response(resp: httpx.Response) -> None:
    if 300 <= resp.status_code < 400:
        raise NovinApiError(
            resp.status_code,
            "HTTP redirects are disabled to prevent credential leakage",
            error_code="redirect_blocked",
        )
    if resp.status_code >= 400:
        raise NovinApiError(
            resp.status_code,
            resp.text or f"presigned upload failed HTTP {resp.status_code}",
            error_code="upload_failed",
        )


class SyncMediaResource:
    """Presigned direct media upload helper."""

    def __init__(self, transport: SyncTransport) -> None:
        self._t = transport

    def create_upload_url(
        self,
        *,
        content_type: str,
        content_length: int | None = None,
        data_region: str = "eu",
        expires_in_sec: int = 300,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "content_type": content_type,
            "data_region": data_region,
            "expires_in_sec": int(expires_in_sec),
        }
        if content_length is not None:
            body["content_length"] = int(content_length)
        return self._t.request("POST", "/api/v1/media/upload-url", json_body=body)

    def upload_bytes(
        self,
        data: bytes,
        *,
        content_type: str = "image/jpeg",
        data_region: str = "eu",
        expires_in_sec: int = 300,
    ) -> str:
        """Mint a presigned PUT URL, upload raw bytes directly, and return ``media_ref``."""
        intent = self.create_upload_url(
            content_type=content_type,
            content_length=len(data),
            data_region=data_region,
            expires_in_sec=expires_in_sec,
        )
        is_relative, upload_url = _validate_upload_url(
            str(intent["upload_url"]),
            allow_insecure_http=self._t.allow_insecure_http,
        )
        headers = _strip_auth_headers(intent.get("headers"), fallback_content_type=content_type)
        # Use direct httpx PUT without attaching Novin Bearer token to presigned URLs.
        if is_relative:
            resp = self._t._client.put(upload_url, content=data, headers=headers, auth=None)  # type: ignore[arg-type]
        else:
            with httpx.Client(follow_redirects=False, timeout=30.0) as up_client:
                resp = up_client.put(upload_url, content=data, headers=headers)
        _check_upload_response(resp)
        return str(intent["media_ref"])


class AsyncMediaResource:
    """Asynchronous presigned direct media upload helper."""

    def __init__(self, transport: AsyncTransport) -> None:
        self._t = transport

    async def create_upload_url(
        self,
        *,
        content_type: str,
        content_length: int | None = None,
        data_region: str = "eu",
        expires_in_sec: int = 300,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "content_type": content_type,
            "data_region": data_region,
            "expires_in_sec": int(expires_in_sec),
        }
        if content_length is not None:
            body["content_length"] = int(content_length)
        return await self._t.request("POST", "/api/v1/media/upload-url", json_body=body)

    async def upload_bytes(
        self,
        data: bytes,
        *,
        content_type: str = "image/jpeg",
        data_region: str = "eu",
        expires_in_sec: int = 300,
    ) -> str:
        intent = await self.create_upload_url(
            content_type=content_type,
            content_length=len(data),
            data_region=data_region,
            expires_in_sec=expires_in_sec,
        )
        is_relative, upload_url = _validate_upload_url(
            str(intent["upload_url"]),
            allow_insecure_http=self._t.allow_insecure_http,
        )
        headers = _strip_auth_headers(intent.get("headers"), fallback_content_type=content_type)
        if is_relative:
            resp = await self._t._client.put(upload_url, content=data, headers=headers, auth=None)  # type: ignore[arg-type]
        else:
            async with httpx.AsyncClient(follow_redirects=False, timeout=30.0) as up_client:
                resp = await up_client.put(upload_url, content=data, headers=headers)
        _check_upload_response(resp)
        return str(intent["media_ref"])

    async def put_presigned(
        self,
        upload_url: str,
        data: bytes,
        *,
        headers: Mapping[str, str] | None = None,
        content_type: str = "",
        upload_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        """Upload raw bytes directly to a presigned PUT URL without attaching a Bearer token."""
        is_relative, cleaned_url = _validate_upload_url(
            upload_url,
            allow_insecure_http=self._t.allow_insecure_http,
        )
        req_headers = _strip_auth_headers(headers, fallback_content_type=content_type)
        if is_relative:
            resp = await self._t._client.put(cleaned_url, content=data, headers=req_headers, auth=None)  # type: ignore[arg-type]
        else:
            async with httpx.AsyncClient(
                follow_redirects=False,
                timeout=30.0,
                transport=upload_transport,
            ) as up_client:
                resp = await up_client.put(cleaned_url, content=data, headers=req_headers)
        _check_upload_response(resp)


class SyncProviderResource:
    """Camera/RTSP/Snapshot/Clip/PTZ provider & Opt-In UI capability registration."""

    def __init__(self, transport: SyncTransport) -> None:
        self._t = transport

    def register(
        self,
        *,
        cameras: Iterable[Mapping[str, Any]],
        capabilities: Iterable[str] = ("camera.list", "camera.still"),
        site_id: str = "",
        integration_id: str = "",
        heartbeat_ttl_sec: int = 90,
        webhook_destination_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "site_id": site_id,
            "integration_id": integration_id,
            "capabilities": list(capabilities),
            "cameras": [dict(c) for c in cameras],
            "heartbeat_ttl_sec": int(heartbeat_ttl_sec),
        }
        if webhook_destination_id:
            body["webhook_destination_id"] = webhook_destination_id
        return self._t.request("PUT", "/api/v1/integrations/provider", json_body=body)

    def get(self, *, site_id: str = "") -> dict[str, Any]:
        params = {"site_id": site_id} if site_id else None
        return self._t.request("GET", "/api/v1/integrations/provider", params=params)

    def heartbeat(self, *, site_id: str = "", integration_id: str = "") -> dict[str, Any]:
        return self._t.request(
            "POST",
            "/api/v1/integrations/provider/heartbeat",
            json_body={"site_id": site_id, "integration_id": integration_id},
        )

    def submit_tool_result(
        self,
        call_id: str,
        *,
        status: str = "ok",
        data: Mapping[str, Any] | None = None,
        media_ref: str | None = None,
        captured_at: str | None = None,
        error_code: str = "",
        error_message: str = "",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "status": status,
            "data": dict(data or {}),
            "error_code": error_code,
            "error_message": error_message,
        }
        if media_ref:
            body["media_ref"] = media_ref
        if captured_at:
            body["captured_at"] = captured_at
        cid = _seg(call_id, "call_id")
        return self._t.request(
            "POST", f"/api/v1/integrations/tool-results/{cid}", json_body=body
        )

    def set_ui_capabilities(
        self,
        *,
        enabled: bool = True,
        max_cameras_on_screen: int = 4,
        actions: Iterable[str] = ("open_cameras", "open_investigation_panel", "show_suggestion"),
        mirror_to_webhooks: bool = False,
        integration_id: str = "",
    ) -> dict[str, Any]:
        return self._t.request(
            "PUT",
            "/api/v1/integrations/capabilities",
            json_body={
                "enabled": bool(enabled),
                "max_cameras_on_screen": int(max_cameras_on_screen),
                "actions": list(actions),
                "mirror_to_webhooks": bool(mirror_to_webhooks),
                "integration_id": integration_id,
            },
        )

    def get_ui_capabilities(self, *, integration_id: str = "") -> dict[str, Any]:
        params = {"integration_id": integration_id} if integration_id else None
        return self._t.request("GET", "/api/v1/integrations/capabilities", params=params)


class AsyncProviderResource:
    """Asynchronous Camera/RTSP/Snapshot/Clip/PTZ provider & UI capability bridge."""

    def __init__(self, transport: AsyncTransport) -> None:
        self._t = transport

    async def register(
        self,
        *,
        cameras: Iterable[Mapping[str, Any]],
        capabilities: Iterable[str] = ("camera.list", "camera.still"),
        site_id: str = "",
        integration_id: str = "",
        heartbeat_ttl_sec: int = 90,
        webhook_destination_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "site_id": site_id,
            "integration_id": integration_id,
            "capabilities": list(capabilities),
            "cameras": [dict(c) for c in cameras],
            "heartbeat_ttl_sec": int(heartbeat_ttl_sec),
        }
        if webhook_destination_id:
            body["webhook_destination_id"] = webhook_destination_id
        return await self._t.request("PUT", "/api/v1/integrations/provider", json_body=body)

    async def get(self, *, site_id: str = "") -> dict[str, Any]:
        params = {"site_id": site_id} if site_id else None
        return await self._t.request("GET", "/api/v1/integrations/provider", params=params)

    async def heartbeat(self, *, site_id: str = "", integration_id: str = "") -> dict[str, Any]:
        return await self._t.request(
            "POST",
            "/api/v1/integrations/provider/heartbeat",
            json_body={"site_id": site_id, "integration_id": integration_id},
        )

    async def submit_tool_result(
        self,
        call_id: str,
        *,
        status: str = "ok",
        data: Mapping[str, Any] | None = None,
        media_ref: str | None = None,
        captured_at: str | None = None,
        error_code: str = "",
        error_message: str = "",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "status": status,
            "data": dict(data or {}),
            "error_code": error_code,
            "error_message": error_message,
        }
        if media_ref:
            body["media_ref"] = media_ref
        if captured_at:
            body["captured_at"] = captured_at
        cid = _seg(call_id, "call_id")
        return await self._t.request(
            "POST", f"/api/v1/integrations/tool-results/{cid}", json_body=body
        )

    async def set_ui_capabilities(
        self,
        *,
        enabled: bool = True,
        max_cameras_on_screen: int = 4,
        actions: Iterable[str] = ("open_cameras", "open_investigation_panel", "show_suggestion"),
        mirror_to_webhooks: bool = False,
        integration_id: str = "",
    ) -> dict[str, Any]:
        return await self._t.request(
            "PUT",
            "/api/v1/integrations/capabilities",
            json_body={
                "enabled": bool(enabled),
                "max_cameras_on_screen": int(max_cameras_on_screen),
                "actions": list(actions),
                "mirror_to_webhooks": bool(mirror_to_webhooks),
                "integration_id": integration_id,
            },
        )

    async def get_ui_capabilities(self, *, integration_id: str = "") -> dict[str, Any]:
        params = {"integration_id": integration_id} if integration_id else None
        return await self._t.request("GET", "/api/v1/integrations/capabilities", params=params)

    async def dispatch_sse_event(
        self,
        event: SseEvent,
        *,
        on_tool_request: Callable[[dict[str, Any]], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
        on_ui_directive: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None,
    ) -> dict[str, Any] | None:
        """Handle one ``tool.request`` or ``ui.directive``/``ui.suggest`` SSE event cleanly."""
        if not isinstance(event.data, dict):
            return None
        if event.event in ("ui.directive", "ui.suggest") and on_ui_directive is not None:
            action = str(event.data.get("action") or "")
            cams = event.data.get("camera_ids") or []
            if not validate_ui_directive(action, cams):
                return {"ignored": True, "reason": "invalid_ui_directive"}
            res = on_ui_directive(event.data)
            if inspect.isawaitable(res):
                await res
            return {"handled": True, "event": event.event}
        if event.event == "tool.request" and on_tool_request is not None:
            call_id = str(event.data.get("call_id") or "")
            if not call_id:
                return None
            out = on_tool_request(event.data)
            if inspect.isawaitable(out):
                out = await out
            result_dict = dict(out or {})
            return await self.submit_tool_result(
                call_id,
                status=str(result_dict.get("status") or "ok"),
                data=result_dict.get("data"),
                media_ref=result_dict.get("media_ref"),
                captured_at=result_dict.get("captured_at"),
                error_code=str(result_dict.get("error_code") or ""),
                error_message=str(result_dict.get("error_message") or ""),
            )
        return None


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


class AsyncCameraBridge:
    """Turnkey async camera & UI bridge daemon automating registration, heartbeats, SSE, and tool uploads."""

    def __init__(
        self,
        client: AsyncNovinClient,
        *,
        cameras: Iterable[Mapping[str, Any]],
        capabilities: Iterable[str] | None = None,
        site_id: str = "",
        integration_id: str = "",
        heartbeat_ttl_sec: int = 90,
        heartbeat_interval_sec: float | None = None,
        webhook_destination_id: str | None = None,
        ui_capabilities: Mapping[str, Any] | None = None,
        on_capture_still: Callable[[dict[str, Any]], Awaitable[bytes | Mapping[str, Any]] | bytes | Mapping[str, Any]] | None = None,
        on_capture_clip: Callable[[dict[str, Any]], Awaitable[bytes | Mapping[str, Any]] | bytes | Mapping[str, Any]] | None = None,
        on_list_cameras: Callable[[dict[str, Any]], Awaitable[list[dict[str, Any]] | Mapping[str, Any]] | list[dict[str, Any]] | Mapping[str, Any]] | None = None,
        on_ptz: Callable[[dict[str, Any]], Awaitable[Mapping[str, Any] | None] | Mapping[str, Any] | None] | None = None,
        on_ui_directive: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None,
        on_verdict: Callable[[SseEvent], Awaitable[None] | None] | None = None,
        on_error: Callable[[Exception], Awaitable[None] | None] | None = None,
        upload_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._client = client
        self.cameras: list[dict[str, Any]] = [dict(c) for c in cameras]
        self.site_id = str(site_id or "")
        self.integration_id = str(integration_id or "")
        self.heartbeat_ttl_sec = max(15, int(heartbeat_ttl_sec))
        self.heartbeat_interval_sec = (
            max(0.01, float(heartbeat_interval_sec))
            if heartbeat_interval_sec is not None
            else max(1.0, self.heartbeat_ttl_sec / 2.0)
        )
        self.webhook_destination_id = webhook_destination_id
        self.ui_capabilities = dict(ui_capabilities) if ui_capabilities is not None else None
        self.on_capture_still = on_capture_still
        self.on_capture_clip = on_capture_clip
        self.on_list_cameras = on_list_cameras
        self.on_ptz = on_ptz
        self.on_ui_directive = on_ui_directive
        self.on_verdict = on_verdict
        self.on_error = on_error
        self._upload_transport = upload_transport
        self._stop_event = asyncio.Event()

        if capabilities is not None:
            self.capabilities: list[str] = [str(c) for c in capabilities]
        else:
            inferred: list[str] = ["camera.list"]
            if on_capture_still is not None:
                inferred.append("camera.still")
            if on_capture_clip is not None:
                inferred.append("camera.clip")
            if on_ptz is not None:
                inferred.append("camera.ptz")
            if len(inferred) == 1:
                inferred.append("camera.still")
            self.capabilities = inferred

    def stop(self) -> None:
        """Signal the running bridge to stop heartbeating and exit the SSE loop."""
        self._stop_event.set()

    async def _register_and_configure_ui(self) -> None:
        await self._client.provider.register(
            cameras=self.cameras,
            capabilities=self.capabilities,
            site_id=self.site_id,
            integration_id=self.integration_id,
            heartbeat_ttl_sec=self.heartbeat_ttl_sec,
            webhook_destination_id=self.webhook_destination_id,
        )
        if self.ui_capabilities is not None:
            ui_kwargs = dict(self.ui_capabilities)
            ui_kwargs.setdefault("integration_id", self.integration_id)
            await self._client.provider.set_ui_capabilities(**ui_kwargs)

    async def _heartbeat_loop(self) -> None:
        consecutive_errors = 0
        while not self._stop_event.is_set():
            wait_sec = (
                self.heartbeat_interval_sec
                if consecutive_errors == 0
                else min(
                    max(self.heartbeat_interval_sec, 60.0),
                    self.heartbeat_interval_sec * (2 ** min(consecutive_errors - 1, 4)),
                )
            )
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=wait_sec)
                return
            except TimeoutError:
                pass
            if self._stop_event.is_set():
                return
            try:
                await self._client.provider.heartbeat(
                    site_id=self.site_id,
                    integration_id=self.integration_id,
                )
                consecutive_errors = 0
            except NovinApiError as exc:
                if exc.status_code == 404:
                    try:
                        await self._register_and_configure_ui()
                        consecutive_errors = 0
                    except Exception as heal_exc:  # noqa: BLE001
                        consecutive_errors += 1
                        if self.on_error is not None:
                            with contextlib.suppress(Exception):
                                await _maybe_await(self.on_error(heal_exc))
                else:
                    consecutive_errors += 1
                    if self.on_error is not None:
                        with contextlib.suppress(Exception):
                            await _maybe_await(self.on_error(exc))
            except Exception as exc:  # noqa: BLE001
                consecutive_errors += 1
                if self.on_error is not None:
                    with contextlib.suppress(Exception):
                        await _maybe_await(self.on_error(exc))

    async def _upload_media_for_tool(
        self,
        req: Mapping[str, Any],
        raw_bytes: bytes,
        *,
        default_content_type: str,
    ) -> str:
        upload_url = str(req.get("upload_url") or "").strip()
        media_ref = str(req.get("media_ref") or "").strip()
        if upload_url:
            raw_headers = req.get("upload_headers")
            upload_headers = dict(raw_headers) if isinstance(raw_headers, Mapping) else None
            await self._client.media.put_presigned(
                upload_url,
                raw_bytes,
                headers=upload_headers,
                content_type=default_content_type,
                upload_transport=self._upload_transport,
            )
            return media_ref
        return await self._client.media.upload_bytes(raw_bytes, content_type=default_content_type)

    async def _handle_media_tool(
        self,
        call_id: str,
        req: dict[str, Any],
        handler: Callable[[dict[str, Any]], Awaitable[bytes | Mapping[str, Any]] | bytes | Mapping[str, Any]] | None,
        *,
        default_content_type: str,
        tool_name: str,
    ) -> dict[str, Any]:
        if handler is None:
            return await self._client.provider.submit_tool_result(
                call_id,
                status="error",
                error_code="unsupported_tool",
                error_message=f"No handler registered for {tool_name}",
            )
        result = await _maybe_await(handler(req))
        if isinstance(result, (bytes, bytearray)):
            media_ref = await self._upload_media_for_tool(
                req,
                bytes(result),
                default_content_type=default_content_type,
            )
            return await self._client.provider.submit_tool_result(
                call_id,
                status="ok",
                media_ref=media_ref or None,
            )
        if isinstance(result, Mapping):
            res_dict = dict(result)
            raw_bytes = res_dict.get("bytes")
            if raw_bytes is None:
                raw_bytes = res_dict.get("content")
            result_media_ref: str | None = str(res_dict.get("media_ref") or "") or None
            if isinstance(raw_bytes, (bytes, bytearray)):
                uploaded_ref = await self._upload_media_for_tool(
                    req,
                    bytes(raw_bytes),
                    default_content_type=str(res_dict.get("content_type") or default_content_type),
                )
                result_media_ref = result_media_ref or uploaded_ref or None
            return await self._client.provider.submit_tool_result(
                call_id,
                status=str(res_dict.get("status") or "ok"),
                data=res_dict.get("data") if isinstance(res_dict.get("data"), Mapping) else None,
                media_ref=result_media_ref,
                captured_at=str(res_dict.get("captured_at") or "") or None,
                error_code=str(res_dict.get("error_code") or ""),
                error_message=str(res_dict.get("error_message") or ""),
            )
        return await self._client.provider.submit_tool_result(
            call_id,
            status="error",
            error_code="invalid_handler_result",
            error_message=f"Handler for {tool_name} must return bytes or mapping",
        )

    async def handle_event(self, event: SseEvent) -> dict[str, Any] | None:
        """Dispatch one SSE event (tool.request, ui.directive/ui.suggest, or verdict.*)."""
        if event.event.startswith("verdict."):
            if self.on_verdict is not None:
                await _maybe_await(self.on_verdict(event))
                return {"handled": True, "event": event.event}
            return None

        if not isinstance(event.data, dict):
            return None

        if event.event in ("ui.directive", "ui.suggest"):
            action = str(event.data.get("action") or "")
            cams = event.data.get("camera_ids") or []
            if not validate_ui_directive(action, cams):
                return {"ignored": True, "reason": "invalid_ui_directive"}
            if self.on_ui_directive is not None:
                await _maybe_await(self.on_ui_directive(event.data))
                return {"handled": True, "event": event.event}
            return None

        if event.event == "tool.request":
            req = event.data
            call_id = str(req.get("call_id") or "").strip()
            if not call_id:
                return None
            tool = str(req.get("tool") or "").strip().lower()
            try:
                if tool in ("camera.still", "capture_still"):
                    return await self._handle_media_tool(
                        call_id,
                        req,
                        self.on_capture_still,
                        default_content_type="image/jpeg",
                        tool_name=tool,
                    )
                if tool in ("camera.clip", "capture_clip"):
                    return await self._handle_media_tool(
                        call_id,
                        req,
                        self.on_capture_clip,
                        default_content_type="video/mp4",
                        tool_name=tool,
                    )
                if tool in ("camera.list", "list_cameras"):
                    if self.on_list_cameras is not None:
                        listed = await _maybe_await(self.on_list_cameras(req))
                        if isinstance(listed, Mapping):
                            payload_data: dict[str, Any] = dict(listed)
                        else:
                            payload_data = {"cameras": [dict(c) for c in (listed or [])]}
                    else:
                        payload_data = {"cameras": list(self.cameras)}
                    return await self._client.provider.submit_tool_result(
                        call_id,
                        status="ok",
                        data=payload_data,
                    )
                if tool in ("camera.ptz", "ptz"):
                    if self.on_ptz is None:
                        return await self._client.provider.submit_tool_result(
                            call_id,
                            status="error",
                            error_code="unsupported_tool",
                            error_message="No handler registered for camera.ptz",
                        )
                    ptz_res = await _maybe_await(self.on_ptz(req))
                    return await self._client.provider.submit_tool_result(
                        call_id,
                        status="ok",
                        data=dict(ptz_res) if isinstance(ptz_res, Mapping) else {"ok": True},
                    )
                return await self._client.provider.submit_tool_result(
                    call_id,
                    status="error",
                    error_code="unsupported_tool",
                    error_message=f"Unsupported tool: {tool}",
                )
            except Exception as exc:  # noqa: BLE001
                if self.on_error is not None:
                    with contextlib.suppress(Exception):
                        await _maybe_await(self.on_error(exc))
                return await self._client.provider.submit_tool_result(
                    call_id,
                    status="error",
                    error_code="handler_error",
                    error_message=str(exc)[:240] or exc.__class__.__name__,
                )
        return None

    async def run(
        self,
        *,
        last_event_id: str = "",
        events: Iterable[str] | None = None,
        max_events: int | None = None,
        keepalive_sec: float | None = None,
        reconnect: bool = True,
        max_reconnects: int = -1,
        reconnect_delay_sec: float = 0.5,
    ) -> None:
        """Register provider, optionally set UI capabilities, heartbeat in background, and process SSE events."""
        self._stop_event.clear()
        await self._register_and_configure_ui()

        hb_task = asyncio.create_task(self._heartbeat_loop())
        try:
            async for ev in self._client.stream.subscribe(
                last_event_id=last_event_id,
                site_id=self.site_id or None,
                integration_id=self.integration_id or None,
                events=events,
                max_events=max_events,
                keepalive_sec=keepalive_sec,
                reconnect=reconnect,
                max_reconnects=max_reconnects,
                reconnect_delay_sec=reconnect_delay_sec,
            ):
                if self._stop_event.is_set():
                    break
                await self.handle_event(ev)
                if self._stop_event.is_set():
                    break
        finally:
            self._stop_event.set()
            hb_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await hb_task

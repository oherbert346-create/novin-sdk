"""Namespaced REST resource helpers for sync and async Novin VMS SDK clients."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any
from urllib.parse import quote

from novin_sdk.transport import AsyncTransport, SyncTransport
from novin_sdk.types import WebhookVerificationResult
from novin_sdk.webhooks import build_webhook_headers, verify_webhook_signature


def _seg(value: str, label: str) -> str:
    cleaned = str(value or "").strip()
    if not cleaned:
        raise ValueError(f"{label} must be a non-empty string")
    return quote(cleaned, safe="")


def build_incidents_params(
    *,
    limit: int = 50,
    site_id: str | None = None,
    brand_id: str | None = None,
    cursor: str | None = None,
    action: str | None = None,
    external_ref: str | None = None,
    status: str | None = None,
    since: str | None = None,
    until: str | None = None,
    camera_id: str | None = None,
) -> dict[str, Any]:
    params: dict[str, Any] = {"limit": int(limit)}
    optional: dict[str, str | None] = {
        "brand_id": brand_id,
        "site_id": site_id,
        "cursor": cursor,
        "action": action,
        "external_ref": external_ref,
        "status": status,
        "since": since,
        "until": until,
        "camera_id": camera_id,
    }
    for key, val in optional.items():
        if val:
            params[key] = val
    return params


class _WebhooksMixin:
    """Shared offline webhook signing and verification helpers on client.webhooks."""

    def verify(
        self,
        raw_body: bytes,
        headers: Mapping[str, str],
        secret: str,
        *,
        tolerance_sec: int = 300,
        now_ts: int | None = None,
        allow_legacy: bool = False,
        replay_check: Callable[[str], bool] | None = None,
    ) -> WebhookVerificationResult:
        return verify_webhook_signature(
            raw_body,
            headers,
            secret,
            tolerance_sec=tolerance_sec,
            now_ts=now_ts,
            allow_legacy=allow_legacy,
            replay_check=replay_check,
        )

    def build_headers(
        self,
        raw_body: bytes,
        *,
        secret: str,
        previous_secret: str = "",
        event_type: str = "verdict.initial",
        delivery_id: str = "",
        timestamp: int | None = None,
        loop_token: str = "",
        site_id: str = "",
        camera_id: str = "",
    ) -> dict[str, str]:
        return build_webhook_headers(
            raw_body,
            secret=secret,
            previous_secret=previous_secret,
            event_type=event_type,
            delivery_id=delivery_id,
            timestamp=timestamp,
            loop_token=loop_token,
            site_id=site_id,
            camera_id=camera_id,
        )


class SyncIngestResource:
    def __init__(self, transport: SyncTransport) -> None:
        self._t = transport

    def submit(
        self, payload: Mapping[str, Any], *, headers: Mapping[str, str] | None = None
    ) -> dict[str, Any]:
        return self._t.request("POST", "/api/v1/ingest", json_body=dict(payload), headers=headers)

    def create(
        self, payload: Mapping[str, Any], *, headers: Mapping[str, str] | None = None
    ) -> dict[str, Any]:
        return self.submit(payload, headers=headers)

    def get(self, job_id: str) -> dict[str, Any]:
        jid = _seg(job_id, "job_id")
        return self._t.request("GET", f"/api/v1/ingest/{jid}")


class SyncIncidentsResource:
    def __init__(self, transport: SyncTransport) -> None:
        self._t = transport

    def list(
        self,
        *,
        limit: int = 50,
        site_id: str | None = None,
        brand_id: str | None = None,
        cursor: str | None = None,
        action: str | None = None,
        external_ref: str | None = None,
        status: str | None = None,
        since: str | None = None,
        until: str | None = None,
        camera_id: str | None = None,
    ) -> Any:
        params = build_incidents_params(
            limit=limit,
            site_id=site_id,
            brand_id=brand_id,
            cursor=cursor,
            action=action,
            external_ref=external_ref,
            status=status,
            since=since,
            until=until,
            camera_id=camera_id,
        )
        return self._t.request("GET", "/api/v1/incidents", params=params)

    def get(self, job_id: str, *, wait_ms: int | None = None) -> dict[str, Any]:
        jid = _seg(job_id, "job_id")
        params = {"wait_ms": int(wait_ms)} if wait_ms is not None else None
        return self._t.request("GET", f"/api/v1/incidents/{jid}", params=params)

    def updates(
        self,
        identifier: str,
        *,
        since_seq: int = 0,
        limit: int = 200,
        wait_ms: int = 0,
    ) -> dict[str, Any]:
        ident = _seg(identifier, "identifier")
        params: dict[str, Any] = {"since_seq": int(since_seq), "limit": int(limit)}
        if wait_ms > 0:
            params["wait_ms"] = int(wait_ms)
        return self._t.request("GET", f"/api/v1/incidents/{ident}/updates", params=params)

    def steer(
        self,
        incident_id: str,
        *,
        message: str,
        actor: str = "",
        camera_ids: Iterable[str] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        inc = _seg(incident_id, "incident_id")
        body: dict[str, Any] = {"message": message}
        if actor:
            body["actor"] = actor
        if camera_ids:
            body["camera_ids"] = list(camera_ids)
        return self._t.request(
            "POST",
            f"/api/v1/incidents/{inc}/steer",
            json_body=body,
            headers=headers,
        )


class SyncSitesResource:
    def __init__(self, transport: SyncTransport) -> None:
        self._t = transport

    def upsert(
        self,
        site_id: str,
        payload: Mapping[str, Any],
        *,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        sid = _seg(site_id, "site_id")
        return self._t.request("PUT", f"/api/v1/sites/{sid}", json_body=dict(payload), headers=headers)

    def get(
        self,
        site_id: str,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        sid = _seg(site_id, "site_id")
        return self._t.request("GET", f"/api/v1/sites/{sid}", headers=headers)


class SyncWebhooksResource(_WebhooksMixin):
    def __init__(self, transport: SyncTransport) -> None:
        self._t = transport


class AsyncIngestResource:
    def __init__(self, transport: AsyncTransport) -> None:
        self._t = transport

    async def submit(
        self, payload: Mapping[str, Any], *, headers: Mapping[str, str] | None = None
    ) -> dict[str, Any]:
        return await self._t.request("POST", "/api/v1/ingest", json_body=dict(payload), headers=headers)

    async def create(
        self, payload: Mapping[str, Any], *, headers: Mapping[str, str] | None = None
    ) -> dict[str, Any]:
        return await self.submit(payload, headers=headers)

    async def get(self, job_id: str) -> dict[str, Any]:
        jid = _seg(job_id, "job_id")
        return await self._t.request("GET", f"/api/v1/ingest/{jid}")


class AsyncIncidentsResource:
    def __init__(self, transport: AsyncTransport) -> None:
        self._t = transport

    async def list(
        self,
        *,
        limit: int = 50,
        site_id: str | None = None,
        brand_id: str | None = None,
        cursor: str | None = None,
        action: str | None = None,
        external_ref: str | None = None,
        status: str | None = None,
        since: str | None = None,
        until: str | None = None,
        camera_id: str | None = None,
    ) -> Any:
        params = build_incidents_params(
            limit=limit,
            site_id=site_id,
            brand_id=brand_id,
            cursor=cursor,
            action=action,
            external_ref=external_ref,
            status=status,
            since=since,
            until=until,
            camera_id=camera_id,
        )
        return await self._t.request("GET", "/api/v1/incidents", params=params)

    async def get(self, job_id: str, *, wait_ms: int | None = None) -> dict[str, Any]:
        jid = _seg(job_id, "job_id")
        params = {"wait_ms": int(wait_ms)} if wait_ms is not None else None
        return await self._t.request("GET", f"/api/v1/incidents/{jid}", params=params)

    async def updates(
        self,
        identifier: str,
        *,
        since_seq: int = 0,
        limit: int = 200,
        wait_ms: int = 0,
    ) -> dict[str, Any]:
        ident = _seg(identifier, "identifier")
        params: dict[str, Any] = {"since_seq": int(since_seq), "limit": int(limit)}
        if wait_ms > 0:
            params["wait_ms"] = int(wait_ms)
        return await self._t.request("GET", f"/api/v1/incidents/{ident}/updates", params=params)

    async def steer(
        self,
        incident_id: str,
        *,
        message: str,
        actor: str = "",
        camera_ids: Iterable[str] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        inc = _seg(incident_id, "incident_id")
        body: dict[str, Any] = {"message": message}
        if actor:
            body["actor"] = actor
        if camera_ids:
            body["camera_ids"] = list(camera_ids)
        return await self._t.request(
            "POST",
            f"/api/v1/incidents/{inc}/steer",
            json_body=body,
            headers=headers,
        )


class AsyncSitesResource:
    def __init__(self, transport: AsyncTransport) -> None:
        self._t = transport

    async def upsert(
        self,
        site_id: str,
        payload: Mapping[str, Any],
        *,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        sid = _seg(site_id, "site_id")
        return await self._t.request(
            "PUT", f"/api/v1/sites/{sid}", json_body=dict(payload), headers=headers
        )

    async def get(
        self,
        site_id: str,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        sid = _seg(site_id, "site_id")
        return await self._t.request("GET", f"/api/v1/sites/{sid}", headers=headers)


class AsyncWebhooksResource(_WebhooksMixin):
    def __init__(self, transport: AsyncTransport) -> None:
        self._t = transport

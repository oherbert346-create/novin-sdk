"""Synchronous and asynchronous thin REST clients for the Novin VMS Enterprise Integration API."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

import httpx

from novin_sdk.provider import (
    AsyncMediaResource,
    AsyncProviderResource,
    SyncMediaResource,
    SyncProviderResource,
)
from novin_sdk.resources import (
    AsyncIncidentsResource,
    AsyncIngestResource,
    AsyncSitesResource,
    AsyncWebhooksResource,
    SyncIncidentsResource,
    SyncIngestResource,
    SyncSitesResource,
    SyncWebhooksResource,
)
from novin_sdk.stream import AsyncStreamResource, SyncStreamResource
from novin_sdk.transport import (
    SDK_VERSION,
    AsyncTransport,
    NovinApiError,
    SyncTransport,
)

__all__ = ["SDK_VERSION", "AsyncNovinClient", "NovinApiError", "NovinClient"]


class NovinClient:
    """Synchronous thin HTTP client for the Novin VMS Enterprise Integration API."""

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
        self._transport = SyncTransport(
            base_url,
            api_key=api_key,
            timeout=timeout,
            max_retries=max_retries,
            retry_backoff_sec=retry_backoff_sec,
            max_backoff_sec=max_backoff_sec,
            allow_insecure_http=allow_insecure_http,
            transport=transport,
        )
        self.base_url = self._transport.base_url
        self.ingest = SyncIngestResource(self._transport)
        self.incidents = SyncIncidentsResource(self._transport)
        self.media = SyncMediaResource(self._transport)
        self.provider = SyncProviderResource(self._transport)
        self.sites = SyncSitesResource(self._transport)
        self.stream = SyncStreamResource(self._transport)
        self.webhooks = SyncWebhooksResource(self._transport)

    def __repr__(self) -> str:
        return f"<NovinClient base_url={self.base_url!r} transport={self._transport!r}>"

    def __enter__(self) -> NovinClient:  # noqa: PYI034
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        self._transport.close()

    def health(self) -> dict[str, Any]:
        return self._transport.request("GET", "/health")

    def ingest_event(
        self, payload: Mapping[str, Any], *, headers: Mapping[str, str] | None = None
    ) -> dict[str, Any]:
        return self.ingest.submit(payload, headers=headers)

    def get_ingest_job(self, job_id: str) -> dict[str, Any]:
        return self.ingest.get(job_id)

    def list_incidents(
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
        return self.incidents.list(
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

    def get_incident(self, job_id: str, *, wait_ms: int | None = None) -> dict[str, Any]:
        return self.incidents.get(job_id, wait_ms=wait_ms)

    def steer_incident(
        self,
        incident_id: str,
        *,
        message: str,
        actor: str = "",
        camera_ids: Iterable[str] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        return self.incidents.steer(
            incident_id,
            message=message,
            actor=actor,
            camera_ids=camera_ids,
            headers=headers,
        )


class AsyncNovinClient:
    """Asynchronous thin HTTP client for the Novin VMS Enterprise Integration API."""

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
        self._transport = AsyncTransport(
            base_url,
            api_key=api_key,
            timeout=timeout,
            max_retries=max_retries,
            retry_backoff_sec=retry_backoff_sec,
            max_backoff_sec=max_backoff_sec,
            allow_insecure_http=allow_insecure_http,
            transport=transport,
        )
        self.base_url = self._transport.base_url
        self.ingest = AsyncIngestResource(self._transport)
        self.incidents = AsyncIncidentsResource(self._transport)
        self.media = AsyncMediaResource(self._transport)
        self.provider = AsyncProviderResource(self._transport)
        self.sites = AsyncSitesResource(self._transport)
        self.stream = AsyncStreamResource(self._transport)
        self.webhooks = AsyncWebhooksResource(self._transport)

    def __repr__(self) -> str:
        return f"<AsyncNovinClient base_url={self.base_url!r} transport={self._transport!r}>"

    async def __aenter__(self) -> AsyncNovinClient:  # noqa: PYI034
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._transport.aclose()

    async def health(self) -> dict[str, Any]:
        return await self._transport.request("GET", "/health")

    async def ingest_event(
        self, payload: Mapping[str, Any], *, headers: Mapping[str, str] | None = None
    ) -> dict[str, Any]:
        return await self.ingest.submit(payload, headers=headers)

    async def get_ingest_job(self, job_id: str) -> dict[str, Any]:
        return await self.ingest.get(job_id)

    async def list_incidents(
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
        return await self.incidents.list(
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

    async def get_incident(self, job_id: str, *, wait_ms: int | None = None) -> dict[str, Any]:
        return await self.incidents.get(job_id, wait_ms=wait_ms)

    async def steer_incident(
        self,
        incident_id: str,
        *,
        message: str,
        actor: str = "",
        camera_ids: Iterable[str] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        return await self.incidents.steer(
            incident_id,
            message=message,
            actor=actor,
            camera_ids=camera_ids,
            headers=headers,
        )

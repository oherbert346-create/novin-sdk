"""Public TypedDict definitions for the Novin Cloud VMS Enterprise Integration API and webhooks."""
from __future__ import annotations

from typing import Any, Literal, TypedDict


class HealthResponse(TypedDict, total=False):
    status: str
    service: str
    version: str


class IngestSitePayload(TypedDict, total=False):
    site_id: str
    camera_id: str
    site_name: str
    zone: str


class IngestIdentityPayload(TypedDict, total=False):
    site_uid: str
    camera_uid: str
    vendor_site_ref: str
    vendor_camera_ref: str
    connector_id: str


class IngestMediaPayload(TypedDict, total=False):
    image_b64: list[str]
    image_urls: list[str]
    image_timestamps: list[str]
    video_url: str | None
    video_file_b64: str | None
    event_bundle: dict[str, Any] | None


class KeyholderContact(TypedDict, total=False):
    """Prioritized site keyholder or escalation contact (`name` and `phone` are required)."""

    name: str
    phone: str
    email: str
    role: str
    priority: int
    channels: list[Literal["phone", "sms", "whatsapp", "email"]]
    notify_on: list[Literal["alert", "review"]]
    notes: str


class AlarmContext(TypedDict, total=False):
    """Structured ARC/VMS alarm trigger metadata."""

    event_type: str
    zone: str
    alarm_code: str
    panel_id: str
    armed_state: str
    priority: str
    triggered_at: str


class EscalationInfo(TypedDict, total=False):
    """Action-case escalation routing and prioritized keyholder contacts returned on verified verdicts."""

    required: bool
    recommended_action: Literal[
        "escalate_keyholder",
        "escalate_operator",
        "operator_review",
        "close_no_action",
    ]
    keyholders: list[KeyholderContact]
    callback_url: str | None


class SiteDestination(TypedDict, total=False):
    """Standing per-site output webhook or email destination (`url` is required)."""

    url: str
    kind: Literal["json", "email", "slack", "teams", "discord"]
    auth_header: Literal["Authorization", "X-API-Key", "X-Auth-Token"]
    auth_value: str
    live: bool


class SiteContextPayload(TypedDict, total=False):
    """Persistent site context, operating rules, keyholder roster, and output destinations."""

    site_name: str
    site_type: str
    timezone: str
    expected_hours: str
    brief: str
    cameras: list[str]
    site_policies: list[str]
    known_benign_patterns: list[str]
    high_value_zones: list[str]
    restricted_zones: list[str]
    critical_assets: list[str]
    temporary_notes: list[str]
    authorized_contractors: list[dict[str, Any]]
    keyholders: list[KeyholderContact]
    response_policy: dict[str, Any]
    webhook_url: str | None
    destinations: list[SiteDestination]


class SiteContextResponse(TypedDict, total=False):
    """Persisted site context returned by GET/PUT `/api/v1/sites/{site_id}`."""

    site_id: str
    brand_id: str
    site_name: str
    site_type: str
    timezone: str | None
    expected_hours: str | None
    brief: str | None
    cameras: list[str]
    site_policies: list[str]
    known_benign_patterns: list[str]
    high_value_zones: list[str]
    restricted_zones: list[str]
    critical_assets: list[str]
    temporary_notes: list[str]
    authorized_contractors: list[dict[str, Any]]
    keyholders: list[KeyholderContact]
    response_policy: dict[str, Any]
    webhook_url: str | None
    webhook_verified: bool
    destinations: list[dict[str, Any]]
    needs_context: bool
    updated_at: str | None


class IngestEventPayload(TypedDict, total=False):
    brand_id: str
    site: IngestSitePayload
    site_id: str
    camera_id: str
    identity: IngestIdentityPayload
    media_refs: list[str]
    media: IngestMediaPayload
    external_ref: str
    headless_mode: bool
    source_system: str
    integration_id: str
    context: dict[str, Any]
    alarm: AlarmContext
    keyholders: list[KeyholderContact]
    callback_url: str | None
    upstream_observations: dict[str, Any]
    hints: dict[str, Any]
    event_type: str
    image_b64: str
    image_url: str
    images_b64: list[str]
    image_urls: list[str]
    video_url: str
    video_file_b64: str
    timestamp: str
    zone: str
    metadata: dict[str, Any]
    deliver_to: list[str]


class IngestJobResponse(TypedDict, total=False):
    job_id: str
    status: str
    poll_url: str
    event_id: str
    verdict: dict[str, Any]
    event: dict[str, Any]
    response: dict[str, Any]
    escalation: EscalationInfo
    reasoning: dict[str, Any]
    sandbox: bool


class IncidentListResponse(TypedDict, total=False):
    incidents: list[dict[str, Any]]
    items: list[dict[str, Any]]
    next_cursor: str | None


class WebhookVerificationResult(TypedDict):
    scheme: Literal["v1_rotated", "v2", "legacy"]
    timestamp: int | None
    event: str
    delivery_id: str
    site_id: str
    camera_id: str
    payload: Any

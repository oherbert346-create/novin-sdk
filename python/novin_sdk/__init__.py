"""Thin Python SDK for the Novin Cloud VMS Enterprise Integration API and webhooks."""
from __future__ import annotations

from novin_sdk.client import SDK_VERSION, AsyncNovinClient, NovinApiError, NovinClient
from novin_sdk.provider import AsyncCameraBridge
from novin_sdk.stream import SseEvent, parse_sse_lines, validate_ui_directive
from novin_sdk.types import (
    AlarmContext,
    EscalationInfo,
    HealthResponse,
    IncidentListResponse,
    IngestEventPayload,
    IngestIdentityPayload,
    IngestJobResponse,
    IngestMediaPayload,
    IngestSitePayload,
    KeyholderContact,
    SiteContextPayload,
    SiteContextResponse,
    SiteDestination,
    WebhookVerificationResult,
)
from novin_sdk.webhooks import (
    WebhookVerificationError,
    build_webhook_headers,
    sign_v1_rotated,
    verify_webhook_signature,
)

__version__ = SDK_VERSION

__all__ = [
    "AlarmContext",
    "AsyncCameraBridge",
    "AsyncNovinClient",
    "EscalationInfo",
    "HealthResponse",
    "IncidentListResponse",
    "IngestEventPayload",
    "IngestIdentityPayload",
    "IngestJobResponse",
    "IngestMediaPayload",
    "IngestSitePayload",
    "KeyholderContact",
    "NovinApiError",
    "NovinClient",
    "SiteContextPayload",
    "SiteContextResponse",
    "SiteDestination",
    "SseEvent",
    "WebhookVerificationError",
    "WebhookVerificationResult",
    "__version__",
    "build_webhook_headers",
    "parse_sse_lines",
    "sign_v1_rotated",
    "validate_ui_directive",
    "verify_webhook_signature",
]

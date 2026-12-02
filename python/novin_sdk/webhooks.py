"""Thin HMAC webhook signing and hardened verification helpers for Novin integrations."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import Callable, Mapping
from typing import Any

from novin_sdk.types import WebhookVerificationResult


class WebhookVerificationError(ValueError):
    """Raised when a Novin webhook signature is missing, expired, malformed, inconsistent, or replayed."""


def canonical_json_bytes(payload: Mapping[str, Any] | bytes | bytearray | str) -> bytes:
    """Serialize a mapping once to compact UTF-8 JSON bytes, or preserve raw bytes/text verbatim."""
    if isinstance(payload, (bytes, bytearray)):
        return bytes(payload)
    if isinstance(payload, str):
        return payload.encode("utf-8")
    return json.dumps(dict(payload), separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _header(headers: Mapping[str, str], name: str) -> str:
    target = name.lower()
    for k, v in headers.items():
        if str(k).lower() == target:
            return str(v).strip()
    return ""


def _hmac_hex(secret: str, payload: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def sign_v1_rotated(raw_body: bytes, secret: str, timestamp: int) -> str:
    """Return the hex HMAC-SHA256 signature for ``<timestamp>.<raw_body>``."""
    signed = f"{int(timestamp)}.".encode("ascii") + bytes(raw_body)
    return _hmac_hex(secret, signed)


def build_webhook_headers(
    raw_body: bytes | str | Mapping[str, Any],
    *,
    secret: str,
    previous_secret: str = "",
    event_type: str = "verdict.initial",
    delivery_id: str = "",
    timestamp: int | None = None,
    loop_token: str = "",
    site_id: str = "",
    camera_id: str = "",
    destination_id: str = "",
) -> dict[str, str]:
    """Build outbound Novin webhook headers using ``X-Novin-Signature-256``."""
    if not str(secret or "").strip():
        raise ValueError("secret is required")
    body_bytes = canonical_json_bytes(raw_body)
    ts = int(time.time()) if timestamp is None else int(timestamp)
    sigs = [f"v1={sign_v1_rotated(body_bytes, secret, ts)}"]
    if str(previous_secret or "").strip():
        sigs.append(f"v1={sign_v1_rotated(body_bytes, previous_secret, ts)}")
    headers = {
        "Content-Type": "application/json",
        "X-Novin-Event": event_type,
        "X-Novin-Timestamp": str(ts),
        "X-Novin-Signature-256": f"t={ts}," + ",".join(sigs),
    }
    if delivery_id:
        headers["X-Novin-Delivery-Id"] = delivery_id
    if loop_token:
        headers["X-Novin-Loop-Token"] = loop_token
    if site_id:
        headers["X-Novin-Site-Id"] = site_id
    if camera_id:
        headers["X-Novin-Camera-Id"] = camera_id
    if destination_id:
        headers["X-Novin-Destination-Id"] = destination_id
    return headers


def _check_freshness(ts_val: int, *, tolerance_sec: int, now_ts: int | None) -> None:
    if tolerance_sec < 0:
        return
    current = int(time.time()) if now_ts is None else int(now_ts)
    if abs(current - ts_val) > tolerance_sec:
        raise WebhookVerificationError("webhook timestamp outside tolerance window")


def _parse_payload(raw_body: bytes) -> Any:
    if not raw_body:
        return None
    try:
        return json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None


def _extract_body_ids(payload: Any) -> tuple[str, str]:
    if not isinstance(payload, dict):
        return "", ""
    raw_event = payload.get("event")
    event_obj: dict[str, Any] = raw_event if isinstance(raw_event, dict) else {}
    site_id = str(event_obj.get("site_id") or payload.get("site_id") or "").strip()
    camera_id = str(event_obj.get("camera_id") or payload.get("camera_id") or "").strip()
    return site_id, camera_id


def _enforce_identity_consistency(headers: Mapping[str, str], payload: Any) -> tuple[str, str]:
    header_site = _header(headers, "X-Novin-Site-Id")
    header_camera = _header(headers, "X-Novin-Camera-Id")
    body_site, body_camera = _extract_body_ids(payload)
    if header_site and body_site and header_site != body_site:
        raise WebhookVerificationError("X-Novin-Site-Id header does not match signed body site_id")
    if header_camera and body_camera and header_camera != body_camera:
        raise WebhookVerificationError("X-Novin-Camera-Id header does not match signed body camera_id")
    return header_site or body_site, header_camera or body_camera


def _enforce_replay_check(
    delivery_id: str, replay_check: Callable[[str], bool] | None
) -> None:
    if replay_check is None:
        return
    if not delivery_id:
        raise WebhookVerificationError("X-Novin-Delivery-Id is required when replay_check is enabled")
    if not replay_check(delivery_id):
        raise WebhookVerificationError("duplicate webhook delivery_id (replay detected)")


def _verify_signature_scheme(
    body: bytes,
    headers: Mapping[str, str],
    secret: str,
    *,
    tolerance_sec: int,
    now_ts: int | None,
    allow_legacy: bool,
) -> tuple[str, int | None]:
    sig_256 = _header(headers, "X-Novin-Signature-256")
    if sig_256:
        ts_val: int | None = None
        v1_sigs: list[str] = []
        for part in sig_256.split(","):
            item = part.strip()
            if not item or "=" not in item:
                continue
            k, _, v = item.partition("=")
            k = k.strip()
            v = v.strip()
            if k == "t" and v.isdigit():
                ts_val = int(v)
            elif k == "v1" and v:
                v1_sigs.append(v)
        if ts_val is None or not v1_sigs:
            raise WebhookVerificationError("malformed X-Novin-Signature-256 header")
        _check_freshness(ts_val, tolerance_sec=tolerance_sec, now_ts=now_ts)
        expected = sign_v1_rotated(body, secret, ts_val)
        if not any(hmac.compare_digest(candidate, expected) for candidate in v1_sigs):
            raise WebhookVerificationError("invalid X-Novin-Signature-256")
        return "v1_rotated", ts_val

    sig_v2 = _header(headers, "X-Novin-Signature-V2")
    ts_header = _header(headers, "X-Novin-Timestamp")
    if sig_v2:
        if not ts_header.isdigit():
            raise WebhookVerificationError("X-Novin-Timestamp is required with X-Novin-Signature-V2")
        ts_val = int(ts_header)
        _check_freshness(ts_val, tolerance_sec=tolerance_sec, now_ts=now_ts)
        provided = sig_v2[len("sha256=") :] if sig_v2.lower().startswith("sha256=") else sig_v2
        expected = sign_v1_rotated(body, secret, ts_val)
        if not provided or not hmac.compare_digest(provided, expected):
            raise WebhookVerificationError("invalid X-Novin-Signature-V2")
        return "v2", ts_val

    sig_legacy = _header(headers, "X-Novin-Signature")
    if sig_legacy:
        if not allow_legacy:
            raise WebhookVerificationError(
                "legacy X-Novin-Signature is disabled by default; upgrade to X-Novin-Signature-256/V2 or set allow_legacy=True"
            )
        expected = _hmac_hex(secret, body)
        if not hmac.compare_digest(sig_legacy, expected):
            raise WebhookVerificationError("invalid X-Novin-Signature")
        ts_val = int(ts_header) if ts_header.isdigit() else None
        return "legacy", ts_val

    raise WebhookVerificationError("no supported Novin webhook signature header present")


def verify_webhook_signature(
    raw_body: bytes,
    headers: Mapping[str, str],
    secret: str,
    *,
    tolerance_sec: int = 300,
    now_ts: int | None = None,
    allow_legacy: bool = False,
    replay_check: Callable[[str], bool] | None = None,
) -> WebhookVerificationResult:
    """Verify an inbound Novin webhook using ``X-Novin-Signature-256`` or ``X-Novin-Signature-V2``.

    Legacy ``X-Novin-Signature`` is rejected unless ``allow_legacy=True``.
    When ``X-Novin-Site-Id`` or ``X-Novin-Camera-Id`` headers are present alongside
    matching fields in the signed JSON body, mismatches are rejected.
    When ``replay_check`` is supplied, it receives ``X-Novin-Delivery-Id`` after
    cryptographic verification and must return ``True`` to accept or ``False`` to reject.
    """
    if not str(secret or "").strip():
        raise WebhookVerificationError("verification secret is required")
    body = bytes(raw_body)
    event_name = _header(headers, "X-Novin-Event")
    delivery_id = _header(headers, "X-Novin-Delivery-Id")

    scheme, ts_val = _verify_signature_scheme(
        body,
        headers,
        secret,
        tolerance_sec=tolerance_sec,
        now_ts=now_ts,
        allow_legacy=allow_legacy,
    )
    payload = _parse_payload(body)
    site_id, camera_id = _enforce_identity_consistency(headers, payload)
    _enforce_replay_check(delivery_id, replay_check)

    return {
        "scheme": scheme,  # type: ignore[typeddict-item]
        "timestamp": ts_val,
        "event": event_name,
        "delivery_id": delivery_id,
        "site_id": site_id,
        "camera_id": camera_id,
        "payload": payload,
    }

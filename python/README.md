# novin-sdk (Python Thin Client)

MIT-licensed thin Python client SDK (`Python >= 3.11`) for integrating **VMS, BMS, and ARC systems** (Milestone XProtect, Genetec, Immix, Nx Witness, and custom VMS/ARC plugins) with the **Novin Cloud VMS Enterprise Integration API** (`https://api.novin.uk`).

> **Closed-Source Commercial Platform**: This package is a thin HTTP/SSE/webhook bridge with zero proprietary AI or detection logic. All API endpoints fail closed (`401`) without an API key (`nvn_live_` / `nvn_test_`) provisioned directly by Novin via **info@novin.uk** (zero self-serve key generation).

## Installation

Install directly from GitHub today (PyPI publishing is optional):

```bash
pip install "novin-sdk @ git+https://github.com/oherbert346-create/novin-sdk.git#subdirectory=python"
```

Or from a local clone:

```bash
git clone https://github.com/oherbert346-create/novin-sdk.git
pip install ./novin-sdk/python
```

## Quickstart

> See the **[End-to-End Alarm Flow, Site Context, Keyholders & Payloads Guide](../docs/guides/alarm-flow-and-payloads.mdx)** for visual architecture, sequence, and routing diagrams, required-vs-optional fields, and full JSON payloads.

```python
import os
from novin_sdk import NovinClient

with NovinClient(base_url="https://api.novin.uk", api_key=os.environ["NOVIN_API_KEY"]) as client:
    print(client.health())

    # 0. Persist site context, keyholder telephone numbers & standing webhook URL once per site
    client.sites.upsert("site-london-01", {
        "site_name": "London Logistics Hub",
        "expected_hours": "Mon-Fri 07:00-19:00",
        "timezone": "Europe/London",
        "brief": "Fenced logistics yard; no pedestrian presence after 20:00.",
        "keyholders": [
            {
                "name": "Sarah Patel",
                "phone": "+447700900123",
                "role": "primary_keyholder",
                "priority": 1,
                "notify_on": ["alert"],
                "channels": ["phone", "sms"],
            }
        ],
        "webhook_url": "https://arc.example/webhooks/novin/site-london-01",
    })

    with open("north-gate.jpg", "rb") as fh:
        media_ref = client.media.upload_bytes(fh.read(), content_type="image/jpeg", data_region="eu")

    job = client.ingest.submit({
        "brand_id": "harbor",
        "site": {"site_id": "site-london-01", "camera_id": "cam-north-gate"},
        "media_refs": [media_ref],
        "external_ref": "vms_alarm_101",
        "source_system": "arc-vms",
        "alarm": {"alarm_code": "BA", "event_type": "perimeter_intrusion", "armed_state": "armed"},
        "callback_url": "https://arc.example/webhooks/novin/alarms/vms_alarm_101",
        "headless_mode": True,
    })

    # brand_id is required on GET /api/v1/incidents
    incidents = client.incidents.list(brand_id="harbor", site_id="site-london-01", limit=20)

    # Send operator steering guidance (max 4 focus cameras, scope: incidents:steer)
    steer = client.incidents.steer(
        job["job_id"],
        message="Check east loading dock for vehicle movement",
        actor="operator-jane",
        camera_ids=["cam-east-dock", "cam-north-gate"],
    )
```

## Turnkey `AsyncCameraBridge` (Local RTSP + Opt-In 1–4 Camera UI)

Use **`AsyncCameraBridge`** with `AsyncNovinClient` to auto-register site cameras, run background heartbeats, resume the 24/7 SSE stream (`Last-Event-ID`), upload snapshots/clips over presigned `PUT`, submit tool results, and receive bounded `1–4` camera UI directives while keeping RTSP URLs and credentials strictly on-LAN:

```python
import asyncio
import os
from novin_sdk import AsyncCameraBridge, AsyncNovinClient

async def main() -> None:
    async with AsyncNovinClient(
        base_url="https://api.novin.uk",
        api_key=os.environ["NOVIN_API_KEY"],
    ) as client:
        bridge = AsyncCameraBridge(
            client,
            site_id="site-london-01",
            integration_id="milestone-xprotect-01",
            cameras=[{"camera_id": "cam-north-gate", "name": "North Gate", "zone": "perimeter"}],
            capabilities=["camera.list", "camera.still", "camera.clip"],
            on_snapshot=capture_local_jpeg,
            on_clip=capture_local_mp4,
            on_ui_directive=open_operator_cameras,
            enable_ui_bridge=True,
            max_cameras_on_screen=4,
        )
        await bridge.run()

asyncio.run(main())
```

## VMS Integration Surface (`14 paths / 17 operations`) & Security Defaults

- `client.health()` (`GET /health`)
- `client.sites.upsert(site_id, payload)` / `client.sites.get(site_id)` (`PUT/GET /api/v1/sites/{site_id}` — site context, keyholder telephone numbers & standing webhook URL)
- `client.media.create_upload_url(...)` / `client.media.upload_bytes(...)` (`POST /api/v1/media/upload-url` + presigned PUT)
- `client.ingest.submit(...)` / `get(job_id)` (`POST /api/v1/ingest`, `GET /api/v1/ingest/{job_id}`)
- `client.incidents.list(brand_id=..., ...)` / `get(job_id, wait_ms=...)` / `updates(identifier, since_seq=...)` / `steer(incident_id, message=..., actor=..., camera_ids=...)`
- `client.stream.subscribe(...)` (`GET /api/v1/incidents/stream` SSE with `Last-Event-ID` reconnect)
- `AsyncCameraBridge` + `client.provider.register(...)` / `get(...)` / `heartbeat(...)` / `submit_tool_result(...)` / `set_ui_capabilities(...)` / `get_ui_capabilities(...)`
- `client.webhooks.verify(...)` / `build_headers(...)` (offline `X-Novin-Signature-256` dual-HMAC verification/signing)
- HTTPS enforced by default (`allow_insecure_http=False`), `follow_redirects=False`, private bearer auth with redacted `repr()`, and automatic `Idempotency-Key` UUIDv4 on `POST` retries.

## Webhook Signature Verification

```python
seen: set[str] = set()

def check_replay(delivery_id: str) -> bool:
    if delivery_id in seen:
        return False
    seen.add(delivery_id)
    return True

verified = client.webhooks.verify(
    raw_body=request_bytes,
    headers=request.headers,
    secret="whsec_your_signing_secret",
    tolerance_sec=300,
    allow_legacy=False,
    replay_check=check_replay,
)
event_payload = verified["payload"]
```

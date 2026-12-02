# @novin/sdk (TypeScript Thin Client)

Zero-dependency TypeScript SDK (`Node >= 20`) built for **VMS, BMS, and ARC systems** (Milestone XProtect, Genetec, Immix, Nx Witness, and custom VMS/ARC plugins) to submit alarms, stream adjacent cameras locally, and receive verified cases back inside your own operator UI via the **Novin Cloud VMS Enterprise Integration API** (`https://api.novin.uk`).

> **Closed-Source Commercial Platform**: This package is a thin HTTP/SSE/webhook bridge with zero proprietary AI or detection logic. All API endpoints fail closed (`401`) without an API key (`nvn_live_` / `nvn_test_`) provisioned directly by Novin via **info@novin.uk** (zero self-serve key generation).

## Requirements

- Node.js >= 20 (native `fetch` and `node:crypto`, zero runtime npm dependencies)
- Strict ESM (`"type": "module"`)

## Installation

Install directly from GitHub today — `npm install` automatically compiles `dist/` via `"prepare": "npm run build"`:

```bash
git clone https://github.com/oherbert346-create/novin-sdk.git && npm install ./novin-sdk/typescript
```

## Quickstart

> See the **[End-to-End Alarm Flow, Site Context, Keyholders & Payloads Guide](../docs/guides/alarm-flow-and-payloads.mdx)** for visual architecture, sequence, and routing diagrams, required-vs-optional fields, and full JSON payloads.

```ts
import { readFile } from "node:fs/promises";
import { NovinClient } from "@novin/sdk";

const client = new NovinClient({
  baseUrl: "https://api.novin.uk",
  apiKey: process.env.NOVIN_API_KEY!,
});

const health = await client.health();

// 0. Persist site context, keyholder telephone numbers & standing webhook URL once per site
await client.sites.upsert("site-london-01", {
  site_name: "London Logistics Hub",
  expected_hours: "Mon-Fri 07:00-19:00",
  timezone: "Europe/London",
  brief: "Fenced logistics yard; no pedestrian presence after 20:00.",
  keyholders: [
    {
      name: "Sarah Patel",
      phone: "+447700900123",
      role: "primary_keyholder",
      priority: 1,
      notify_on: ["alert"],
      channels: ["phone", "sms"],
    },
  ],
  webhook_url: "https://arc.example/webhooks/novin/site-london-01",
});

const mediaRef = await client.media.uploadBytes(
  await readFile("north-gate.jpg"),
  "image/jpeg",
  { dataRegion: "eu" }
);

const job = await client.ingest.submit({
  brand_id: "harbor",
  site: { site_id: "site-london-01", camera_id: "cam-north-gate" },
  media_refs: [mediaRef],
  external_ref: "vms_alarm_101",
  source_system: "arc-vms",
  alarm: { alarm_code: "BA", event_type: "perimeter_intrusion", armed_state: "armed" },
  callback_url: "https://arc.example/webhooks/novin/alarms/vms_alarm_101",
  headless_mode: true,
});

// brandId is required on GET /api/v1/incidents
const incidents = await client.incidents.list({
  brandId: "harbor",
  siteId: "site-london-01",
  limit: 20,
});

// Send operator steering guidance (max 4 focus cameras, scope: incidents:steer)
await client.incidents.steer(job.job_id, {
  message: "Check east loading dock for vehicle movement",
  actor: "operator-jane",
  cameraIds: ["cam-east-dock", "cam-north-gate"],
});
```

## Turnkey `CameraBridge` (Local RTSP + Opt-In 1–4 Camera UI)

Use **`CameraBridge`** to auto-register local site cameras, maintain heartbeats, resume the 24/7 SSE stream (`Last-Event-ID`), upload snapshots/clips over presigned `PUT`, submit tool results, and receive bounded `1–4` camera UI directives without exposing RTSP URLs or credentials:

```ts
import { CameraBridge, NovinClient } from "@novin/sdk";

const client = new NovinClient({
  baseUrl: "https://api.novin.uk",
  apiKey: process.env.NOVIN_API_KEY!,
});

const bridge = new CameraBridge(client, {
  siteId: "site-london-01",
  integrationId: "nx-witness-01",
  cameras: [{ camera_id: "cam-north-gate", name: "North Gate", zone: "perimeter" }],
  capabilities: ["camera.list", "camera.still", "camera.clip"],
  enableUiBridge: true,
  maxCamerasOnScreen: 4,
  onSnapshot: async (req) => captureLocalJpeg(req.camera_id),
  onClip: async (req) => captureLocalMp4(req.camera_id),
  onUiDirective: async (dir) => openOperatorCameras(dir.camera_ids),
});

await bridge.run(abortController.signal);
```

## VMS Integration Surface (`14 paths / 17 operations`)

- `client.health()` (`GET /health`)
- `client.sites.upsert(siteId, payload)` / `client.sites.get(siteId)` (`PUT/GET /api/v1/sites/{site_id}` — site context, keyholder telephone numbers & standing webhook URL)
- `client.media.createUploadUrl(params)` / `uploadBytes(bytes, contentType)` (`POST /api/v1/media/upload-url` + presigned PUT)
- `client.ingest.submit(payload)` / `get(jobId)` (`POST /api/v1/ingest`, `GET /api/v1/ingest/{job_id}`)
- `client.incidents.list({ brandId, ... })` / `get(jobId, { waitMs })` / `updates(identifier, { sinceSeq })` / `steer(incidentId, { message, actor, cameraIds })`
- `client.stream.subscribe(options)` (`GET /api/v1/incidents/stream` Unified SSE async iterator with `Last-Event-ID` resume)
- `CameraBridge` + `client.provider.register(params)` / `get(siteId)` / `heartbeat(params)` / `submitToolResult(callId, params)` / `setUiCapabilities(params)` / `getUiCapabilities()` / `dispatchSseEvent(event, handlers)`
- `client.webhooks.verify(rawBody, headers, secret, options)` / `buildHeaders(...)` (offline `X-Novin-Signature-256` dual-HMAC verification/signing)

## Security Defaults

- **HTTPS enforced by default**: `http://` URLs are rejected unless `allowInsecureHttp: true` is passed (or a custom `fetchImpl` is supplied for tests).
- **Redirects blocked**: requests use `redirect: "error"` so Bearer credentials are never forwarded across hosts.
- **Secret isolation**: API keys live in private `#apiKey` class fields and are redacted in `util.inspect` and `JSON.stringify`.
- **Automatic idempotency**: `POST` requests automatically attach a stable `Idempotency-Key` UUIDv4 across transient retries (`429`, `502`, `503`, `504`, network errors).
- **Strict webhook verification**: `verifyWebhookSignature` uses `crypto.timingSafeEqual`, rejects legacy `X-Novin-Signature` by default (`allowLegacy: false`), enforces `X-Novin-Site-Id` and `X-Novin-Camera-Id` consistency with the signed JSON payload, and supports `replayCheck` on `X-Novin-Delivery-Id`.

## Testing

```bash
npm test
```

# Novin VMS Enterprise Integration SDK

[![Novin SDK CI](https://github.com/oherbert346-create/novin-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/oherbert346-create/novin-sdk/actions/workflows/ci.yml)

Thin, MIT-licensed client SDKs (`C# (.NET 8 + netstandard2.0)`, `Python`, `TypeScript`, `Go`), OpenAPI 3.1 contract, and cross-language conformance vectors built for **VMS, BMS, and ARC engineering teams** — including **Milestone XProtect, Genetec Security Center, Immix, Nx Witness**, and custom VMS plugins — to submit alarms, stream adjacent cameras locally, and receive verified cases back inside your own operator console.

> **Open-Source Thin SDK Bridge Only**
> This repository contains the MIT-licensed HTTP/SSE/webhook thin client SDKs and public VMS integration documentation only. It contains **zero** proprietary AI, detection, vision, prompt, or backend source code, and exposes **zero** internal AI models.
>
> **Enterprise Commercial Service**
> The Novin Cloud VMS API (`https://api.novin.uk`) is a **closed-source commercial service**. All endpoints **fail closed (`401`)** without a Novin-provisioned API key (`nvn_live_...` or `nvn_test_...`) issued directly to paid enterprise customers and vetted VMS/ARC integration partners via **[info@novin.uk](mailto:info@novin.uk)**. There is **zero self-serve key generation**.

- **Interactive Documentation**: [`https://novin.uk/docs`](https://novin.uk/docs)
- **End-to-End Alarm Flow, Site Context, Keyholders & Payloads Guide**: [`./docs/guides/alarm-flow-and-payloads.mdx`](./docs/guides/alarm-flow-and-payloads.mdx)
- **GitHub Docs Index**: [`./docs/index.mdx`](./docs/index.mdx)
- **OpenAPI 3.1 Spec (14 paths / 17 operations)**: [`./openapi/novin-v1.openapi.json`](./openapi/novin-v1.openapi.json)
- **Conformance Suite**: [`./spec/conformance.json`](./spec/conformance.json)
- **Security Policy**: [`./SECURITY.md`](./SECURITY.md)

---

## 5-Step Autonomous VMS & ARC Integration Bridge

Novin's autonomous pipeline owns alarm verification and multi-camera investigation internally, while exposing a clean, bounded **14-path / 17-operation** bridge for site context & keyholders, alarm ingest, case verdicts, operator steering, local-RTSP camera tools, and opt-in 1–4 camera UI directives:

![Novin 5-Step Autonomous VMS & ARC Integration Bridge](./docs/diagrams/integration-architecture.svg)

0. **Site Context, Keyholders & Standing Webhook (`PUT /api/v1/sites/{site_id}`)**: Persist per-site operating hours (`expected_hours`, `timezone`), natural-language `brief`, `site_policies`, `restricted_zones`, `known_benign_patterns`, `response_policy`, prioritized `keyholders[]` (E.164 phone numbers), and standing `webhook_url` / `destinations[]` once per site (or override keyholders & `callback_url` dynamically per alarm). See the **[End-to-End Alarm Flow, Site Context, Keyholders & Payloads Guide](./docs/guides/alarm-flow-and-payloads.mdx)** for architecture, sequence, and keyholder routing flow diagrams plus annotated JSON payloads.
1. **Presigned Media Upload & Alarm Ingest**: Mint a short-lived upload intent (`POST /api/v1/media/upload-url`), PUT snapshot/clip bytes directly to storage without sending Bearer tokens, and submit the alarm (`POST /api/v1/ingest` with `brand_id`, `site`, `media_refs`, `alarm`, optional per-event `keyholders`, optional `callback_url`, `source_system`, and `headless_mode: true`).
2. **Turnkey 24/7 Self-Healing Local-RTSP Camera Bridge**: Use **`NovinCameraBridge`** (C# `.NET 8` + `.NET Framework 4.7.2/4.8` `netstandard2.0`), **`AsyncCameraBridge`** (Python), **`CameraBridge`** (TypeScript), or **`CameraBridge`** (Go) to auto-register local cameras (`PUT /api/v1/integrations/provider`), maintain heartbeats (with automatic `PUT` re-registration if a heartbeat receives `404` after a prolonged WAN drop), hold an unlimited-reconnect 24/7 SSE stream (`Last-Event-ID`), upload snapshots/clips via presigned PUT, and submit `camera.list`, `camera.still`, `camera.clip`, and optional `camera.ptz` tool results — all RTSP URLs and camera credentials stay strictly inside your LAN/VMS.
3. **Structured Action Case Writeback (`escalation.keyholders` & `headless_mode`)**: Receive verified verdicts and matched escalation contacts (`escalation.recommended_action` + `escalation.keyholders[]`) back inside your own VMS/ARC case queue over `X-Novin-Signature-256` dual-HMAC signed webhooks or the resumable Unified SSE stream (`GET /api/v1/incidents/stream` with `Last-Event-ID`).
4. **Opt-In 1–4 Camera UI Directives**: Optionally enable UI bridge directives (`PUT /api/v1/integrations/capabilities`, capped at `1–4` cameras on screen). Human-only alarm dispositions (`resolve`, `dismiss`, `escalate`, `acknowledge`) always remain strictly under operator control.
5. **Single-Call Operator Steering**: Send operator guidance and up to 4 optional focus `camera_ids` directly to an active case (`POST /api/v1/incidents/{incident_id}/steer`, scope `incidents:steer`) — Novin's autonomous pipeline routes steering internally without requiring external integrators to manage internal execution lifecycles.

---

## Direct Installation & Prebuilt Release Assets (Working Today)

NuGet, PyPI, and npm registry publishing are optional — **every SDK installs directly from this repository or from prebuilt [GitHub Release assets](https://github.com/oherbert346-create/novin-sdk/releases) today**:

| Language | Runtime & Capabilities | Direct Repo Install / Usage | Package Docs |
|---|---|---|---|
| **C# (`Novin.Sdk`)** *(Recommended for Windows VMS / ARC Hosts)* | **`.NET 8.0`** *(zero NuGet deps)* + **`netstandard2.0`** *(`.NET Framework 4.7.2 / 4.8`)* · 24/7 self-healing `NovinCameraBridge` | `git clone https://github.com/oherbert346-create/novin-sdk.git` & `<ProjectReference Include="path/to/novin-sdk/csharp/Novin.Sdk/Novin.Sdk.csproj" />` (or download `Novin.Sdk.1.0.0.nupkg` from GitHub Releases) | [`./csharp/README.md`](./csharp/README.md) |
| **Python (`novin-sdk`)** | `Python >= 3.11` · Sync/Async clients + 24/7 self-healing `AsyncCameraBridge` | `pip install "novin-sdk @ git+https://github.com/oherbert346-create/novin-sdk.git#subdirectory=python"` (or install `.whl` from GitHub Releases) | [`./python/README.md`](./python/README.md) |
| **TypeScript / Node.js (`@novin/sdk`)** | `Node >= 20` (zero runtime deps) · 24/7 self-healing `CameraBridge` | `git clone https://github.com/oherbert346-create/novin-sdk.git && npm install ./novin-sdk/typescript` *(or install `.tgz` from GitHub Releases)* | [`./typescript/README.md`](./typescript/README.md) |
| **Go (`novin-sdk/go`)** | `Go >= 1.22` (stdlib only) · Full enterprise parity: typed models, presigned `UploadMediaBytes`, 24/7 self-healing `CameraBridge`, full conformance webhooks | `go get github.com/oherbert346-create/novin-sdk/go@v1.0.0` | [`./go/README.md`](./go/README.md) |

### Prebuilt GitHub Release Artifacts (`v1.0.0`)

Each tagged release on [`oherbert346-create/novin-sdk/releases`](https://github.com/oherbert346-create/novin-sdk/releases) publishes verified, zero-leak build artifacts:

- **`Novin.Sdk.1.0.0.nupkg`** — Dual-TFM NuGet package bundling both `lib/net8.0/Novin.Sdk.dll` and `lib/netstandard2.0/Novin.Sdk.dll` (+ XML docs) for local NuGet feeds and air-gapped ARC/VMS environments.
- **`novin_sdk-1.0.0-py3-none-any.whl` & `novin_sdk-1.0.0.tar.gz`** — Python wheel and source distribution (`pip install ./novin_sdk-1.0.0-py3-none-any.whl`).
- **`novin-sdk-1.0.0.tgz`** — Compiled TypeScript ESM package with strict `.d.ts` declarations (`npm install ./novin-sdk-1.0.0.tgz`).
- **`novin-v1.openapi.json`** — Canonical OpenAPI 3.1 contract (`14 paths / 17 operations`).

---

## Turnkey C# Example (Windows VMS / ARC `.NET 8` & `.NET Framework 4.7.2/4.8`)

```csharp
using Novin.Sdk;

using var client = new NovinClient(new NovinClientOptions(
    BaseUrl: "https://api.novin.uk",
    ApiKey: Environment.GetEnvironmentVariable("NOVIN_API_KEY")!
));

// 0. Persist site context, keyholder telephone numbers & standing webhook URL once per site
await client.Sites.UpsertAsync("site-london-01", new SiteContextRequest(
    SiteName: "London Logistics Hub",
    ExpectedHours: "Mon-Fri 07:00-19:00",
    Timezone: "Europe/London",
    Brief: "Fenced logistics yard; no pedestrian presence after 20:00.",
    Keyholders: new[]
    {
        new KeyholderContact("Sarah Patel", "+447700900123", Role: "primary_keyholder", Priority: 1)
    },
    WebhookUrl: "https://arc.example/webhooks/novin/site-london-01"
));

// 1. Upload trigger snapshot via presigned PUT and submit alarm with alarm metadata & callback URL
var mediaRef = (await client.Media.UploadBytesAsync(jpegBytes, contentType: "image/jpeg", dataRegion: "eu")).MediaRef;
var verdict = await client.Ingest.SubmitAsync(new IngestEventRequest(
    BrandId: "harbor",
    Site: new SitePlacement(SiteId: "site-london-01", CameraId: "cam-north-gate"),
    MediaRefs: new[] { mediaRef },
    ExternalRef: "arc-alarm-101",
    SourceSystem: "arc-vms",
    Alarm: new AlarmContext(AlarmCode: "BA", EventType: "perimeter_intrusion", ArmedState: "armed"),
    CallbackUrl: "https://arc.example/webhooks/novin/alarms/arc-alarm-101",
    HeadlessMode: true
));

// 2. Run 24/7 turnkey camera & 1-4 camera UI bridge (RTSP creds stay on-LAN)
await using var bridge = new NovinCameraBridge(client, new CameraBridgeOptions(
    SiteId: "site-london-01",
    IntegrationId: "arc-connector-01",
    Cameras: new[] { new CameraDescriptor("cam-north-gate", "North Gate", Zone: "perimeter") },
    Capabilities: new[] { "camera.list", "camera.still", "camera.clip" },
    EnableUiBridge: true,
    MaxCamerasOnScreen: 4
));
bridge.OnSnapshotRequested = async (req, ct) => await CaptureLocalJpegAsync(req.CameraId, ct);
bridge.OnUiDirective = async (dir, ct) => await OpenOperatorCamerasAsync(dir.CameraIds, ct);
await bridge.RunAsync(cancellationToken);
```

---

## VMS Enterprise API Surface (`14 paths / 17 operations`)

All endpoints authenticate via `Authorization: Bearer <nvn_live_...|nvn_test_...>` (except `GET /health`). See [`./openapi/novin-v1.openapi.json`](./openapi/novin-v1.openapi.json) and [`./docs/guides/alarm-flow-and-payloads.mdx`](./docs/guides/alarm-flow-and-payloads.mdx) for full request/response schemas and visual architecture and sequence flow diagrams.

| Category | Method & Path | Scope | Summary | Guide |
|---|---|---|---|---|
| **System** | `GET /health` | *(public)* | Service Health Check | [`./docs/guides/quickstart.mdx`](./docs/guides/quickstart.mdx) |
| **Site Context & Keyholders** | `GET /api/v1/sites/{site_id}` | `sites:read` | Get Site Context, Keyholders & Output URLs | [`./docs/guides/alarm-flow-and-payloads.mdx`](./docs/guides/alarm-flow-and-payloads.mdx) |
| **Site Context & Keyholders** | `PUT /api/v1/sites/{site_id}` | `sites:write` | Upsert Site Context, Keyholders & Output URLs | [`./docs/guides/alarm-flow-and-payloads.mdx`](./docs/guides/alarm-flow-and-payloads.mdx) |
| **Media** | `POST /api/v1/media/upload-url` | `ingest:write` \| `media:provide` | Create Presigned Media Upload URL (+ direct PUT) | [`./docs/guides/alarm-flow-and-payloads.mdx`](./docs/guides/alarm-flow-and-payloads.mdx) |
| **Alarms & Ingest** | `POST /api/v1/ingest` | `ingest:write` | Submit Alarm Event, Media, Keyholders & Callback URL | [`./docs/guides/alarm-flow-and-payloads.mdx`](./docs/guides/alarm-flow-and-payloads.mdx) |
| **Alarms & Ingest** | `GET /api/v1/ingest/{job_id}` | `ingest:write` \| `incidents:read` | Get Ingest Job Status | [`./docs/guides/quickstart.mdx`](./docs/guides/quickstart.mdx) |
| **Cases & Operator Steer** | `GET /api/v1/incidents` | `incidents:read` | List Cases & Verdicts (`?brand_id=` required) | [`./docs/guides/quickstart.mdx`](./docs/guides/quickstart.mdx) |
| **Cases & Operator Steer** | `GET /api/v1/incidents/{job_id}` | `incidents:read` | Get Case & Verdict (`?wait_ms=0..10000`) | [`./docs/guides/quickstart.mdx`](./docs/guides/quickstart.mdx) |
| **Cases & Operator Steer** | `GET /api/v1/incidents/{identifier}/updates` | `incidents:read` | List Case Updates (`?since_seq=N`) | [`./docs/guides/webhooks-and-sse.mdx`](./docs/guides/webhooks-and-sse.mdx) |
| **Cases & Operator Steer** | `POST /api/v1/incidents/{incident_id}/steer` | `incidents:steer` | Send Operator Guidance (Steer Case, max 4 cameras) | [`./docs/guides/investigations-and-ui-bridge.mdx`](./docs/guides/investigations-and-ui-bridge.mdx) |
| **Real-Time Stream** | `GET /api/v1/incidents/stream` | `incidents:read` \| `ui:bridge` \| `media:provide` | Stream Case & Tool Events (SSE + `Last-Event-ID`) | [`./docs/guides/webhooks-and-sse.mdx`](./docs/guides/webhooks-and-sse.mdx) |
| **VMS Camera & UI Bridge** | `GET /api/v1/integrations/capabilities` | `ui:bridge` \| `incidents:read` | Get UI Bridge Capabilities | [`./docs/guides/investigations-and-ui-bridge.mdx`](./docs/guides/investigations-and-ui-bridge.mdx) |
| **VMS Camera & UI Bridge** | `PUT /api/v1/integrations/capabilities` | `ui:bridge` | Set UI Bridge Capabilities (1–4 cameras) | [`./docs/guides/investigations-and-ui-bridge.mdx`](./docs/guides/investigations-and-ui-bridge.mdx) |
| **VMS Camera & UI Bridge** | `GET /api/v1/integrations/provider` | `media:provide` \| `incidents:read` | Get Camera Provider Registration | [`./docs/guides/camera-tool-provider.mdx`](./docs/guides/camera-tool-provider.mdx) |
| **VMS Camera & UI Bridge** | `PUT /api/v1/integrations/provider` | `media:provide` | Register Camera Provider | [`./docs/guides/camera-tool-provider.mdx`](./docs/guides/camera-tool-provider.mdx) |
| **VMS Camera & UI Bridge** | `POST /api/v1/integrations/provider/heartbeat` | `media:provide` | Send Camera Provider Heartbeat | [`./docs/guides/camera-tool-provider.mdx`](./docs/guides/camera-tool-provider.mdx) |
| **VMS Camera & UI Bridge** | `POST /api/v1/integrations/tool-results/{call_id}` | `media:provide` | Submit Camera Tool Result | [`./docs/guides/camera-tool-provider.mdx`](./docs/guides/camera-tool-provider.mdx) |

---

## Documentation Guides

- [Overview & Architecture](./docs/index.mdx)
- [Quickstart (C#, Python, TypeScript, Go, curl)](./docs/guides/quickstart.mdx)
- **[End-to-End Alarm Flow, Site Context, Keyholders & Payloads](./docs/guides/alarm-flow-and-payloads.mdx)** *(visual flow diagrams, contract matrix & full JSON payloads)*
- [Authentication & Provisioned Keys](./docs/guides/authentication.mdx)
- [Webhooks (`X-Novin-Signature-256`) & Unified SSE](./docs/guides/webhooks-and-sse.mdx)
- [Operator Steering & Opt-In UI Bridge](./docs/guides/investigations-and-ui-bridge.mdx)
- [Camera & Media Tool-Plane Provider](./docs/guides/camera-tool-provider.mdx)
- [RFC 7807 Errors, Retries & Idempotency](./docs/guides/errors-and-idempotency.mdx)
- [Changelog](./docs/guides/changelog.mdx)
- [OpenAPI 3.1 Specification](./openapi/novin-v1.openapi.json)

## Security & Partner Access

- For integration onboarding and provisioned API keys (`nvn_live_` / `nvn_test_`), contact **[info@novin.uk](mailto:info@novin.uk)**.
- For vulnerability disclosure and integrator security controls, see [`./SECURITY.md`](./SECURITY.md).

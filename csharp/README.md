# Novin SDK for C# (`.NET 8` & `.NET Framework 4.7.2/4.8` `netstandard2.0`)

Thin, multi-targeted C# SDK built for **Milestone XProtect, Genetec Security Center, Immix, and enterprise VMS/BMS/ARC integrators** to submit alarms, stream adjacent cameras locally via the turnkey **`NovinCameraBridge`**, and receive verified cases back inside your own operator UI via the **Novin Cloud VMS Enterprise Integration API** (`https://api.novin.uk`).

- **Multi-Targeted**: Builds for **`net8.0`** (zero external NuGet dependencies) **and `netstandard2.0`** (seamless drop-in compatibility with legacy **`.NET Framework 4.7.2` / `4.8`** Windows VMS and ARC hosts).
- **Turnkey 24/7 Self-Healing `NovinCameraBridge`**: Auto-registers site cameras, maintains background heartbeats (automatically re-registering provider & UI capabilities if a heartbeat returns `404` after an extended site WAN drop), holds an unlimited-reconnect resumable SSE loop (`MaxReconnects = -1` by default, `Last-Event-ID`), uploads local snapshots/clips directly via presigned `PUT`, submits camera tool results, and enforces bounded `1–4` camera UI directives.

> **Closed-Source Commercial Platform**: This library is a thin HTTP/SSE/webhook bridge with zero proprietary AI or detection logic. All API endpoints fail closed (`401`) without an API key (`nvn_live_` / `nvn_test_`) provisioned directly by Novin Technologies Ltd. via **info@novin.uk** (zero self-serve key generation).

## Direct Installation (Working Today)

### Option 1: Install Prebuilt Dual-TFM `.nupkg` from GitHub Releases (Local NuGet Feed)

Download **`Novin.Sdk.1.0.0.nupkg`** (contains both `net8.0` and `netstandard2.0` assemblies + XML docs) from [`github.com/oherbert346-create/novin-sdk/releases`](https://github.com/oherbert346-create/novin-sdk/releases), drop it into a local directory or internal Artifactory/NuGet feed, and install it directly:

```bash
mkdir -p ./local-nuget-feed
# Place downloaded Novin.Sdk.1.0.0.nupkg in ./local-nuget-feed
dotnet add YourVmsPlugin.csproj package Novin.Sdk --version 1.0.0 --source ./local-nuget-feed
```

*(For Visual Studio / `.NET Framework 4.7.2/4.8` solutions, add `./local-nuget-feed` under **Tools → NuGet Package Manager → Package Sources** and install `Novin.Sdk` `1.0.0`.)*

### Option 2: Direct `<ProjectReference>` from Source

**`.NET 8` and `.NET Framework 4.7.2/4.8` Windows VMS and ARC teams can also reference or pack the project directly from GitHub**:

```bash
git clone https://github.com/oherbert346-create/novin-sdk.git
dotnet add YourVmsPlugin.csproj reference ./novin-sdk/csharp/Novin.Sdk/Novin.Sdk.csproj
```

Or add directly in your `.csproj` (or build your own dual-TFM `.nupkg` with `dotnet pack ./novin-sdk/csharp/Novin.Sdk/Novin.Sdk.csproj -c Release`):

```xml
<ItemGroup>
  <ProjectReference Include="..\novin-sdk\csharp\Novin.Sdk\Novin.Sdk.csproj" />
</ItemGroup>
```

## Quickstart: Site Context, Presigned Media, Alarm Ingest & Operator Steering

> See the **[End-to-End Alarm Flow, Site Context, Keyholders & Payloads Guide](../docs/guides/alarm-flow-and-payloads.mdx)** for visual architecture, sequence, and routing diagrams, required-vs-optional fields, and full JSON payloads.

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
        new KeyholderContact(
            Name: "Sarah Patel",
            Phone: "+447700900123",
            Role: "primary_keyholder",
            Priority: 1,
            NotifyOn: new[] { "alert" },
            Channels: new[] { "phone", "sms" }
        )
    },
    WebhookUrl: "https://arc.example/webhooks/novin/site-london-01"
));

// 1. Upload snapshot bytes directly via presigned PUT (no Bearer token sent to storage)
var jpegBytes = File.ReadAllBytes("north-gate.jpg");
var mediaRef = (await client.Media.UploadBytesAsync(
    jpegBytes,
    contentType: "image/jpeg",
    dataRegion: "eu"
)).MediaRef;

// 2. Submit alarm event with required brand_id, site placement, structured alarm & callback URL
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
Console.WriteLine($"Job {verdict.JobId}: {verdict.Status} -> {verdict.Escalation?.RecommendedAction}");

// 3. List recent cases (brandId is required by GET /api/v1/incidents)
var incidents = await client.Incidents.ListAsync(brandId: "harbor", siteId: "site-london-01", limit: 20);

// 4. Send operator steering guidance (max 4 focus cameras, scope: incidents:steer)
var steerAck = await client.Incidents.SteerAsync(
    incidentId: verdict.JobId,
    message: "Check east loading dock and rear perimeter gate for vehicle movement",
    actor: "operator-jane",
    cameraIds: new[] { "cam-east-dock", "cam-rear-gate" }
);
```

## Turnkey 24/7 Self-Healing `NovinCameraBridge` (Local RTSP + Opt-In 1–4 Camera UI)

Keep every RTSP URL and camera credential strictly inside your LAN/VMS while letting Novin request adjacent stills/clips on demand. `NovinCameraBridge` is built for unattended 24/7 ARC Windows services:

- **Unlimited 24/7 SSE Reconnects**: When `StreamOptions` is omitted, `NovinCameraBridge` defaults to `MaxReconnects = -1` (unlimited reconnects with `Last-Event-ID` resume and jittered exponential backoff across WAN blips or cloud deploys).
- **Self-Healing Heartbeat `404` Recovery**: If a background `/heartbeat` receives `HTTP 404` (e.g., provider TTL expired during a prolonged site ISP outage), the bridge automatically re-registers via `PUT /api/v1/integrations/provider` (and re-applies `PUT /api/v1/integrations/capabilities` if UI bridge is enabled) without restarting your service.

```csharp
await using var bridge = new NovinCameraBridge(client, new CameraBridgeOptions(
    SiteId: "site-london-01",
    IntegrationId: "arc-connector-01",
    Cameras: new[]
    {
        new CameraDescriptor("cam-north-gate", "North Gate", Zone: "perimeter"),
        new CameraDescriptor("cam-east-dock", "East Loading Dock", Zone: "loading")
    },
    Capabilities: new[] { "camera.list", "camera.still", "camera.clip" },
    HeartbeatInterval: TimeSpan.FromSeconds(30),
    EnableUiBridge: true,
    MaxCamerasOnScreen: 4
));

bridge.OnSnapshotRequested = async (request, ct) =>
    await MyVmsConnector.CaptureJpegAsync(request.CameraId, ct);

bridge.OnClipRequested = async (request, ct) =>
    await MyVmsConnector.ExportMp4ClipAsync(request.CameraId, request.DurationSec, ct);

bridge.OnUiDirective = async (directive, ct) =>
    await MyOperatorWall.ShowCamerasAsync(directive.CameraIds, directive.Action, ct);

// Auto-registers provider, runs background heartbeats, resumes 24/7 SSE via Last-Event-ID,
// uploads stills/clips over presigned PUT, and submits tool results automatically.
await bridge.RunAsync(cancellationToken);
```

## Real-Time SSE Stream & Webhook Verification

```csharp
// Subscribe to resumable Unified SSE events
await foreach (var ev in client.Stream.SubscribeAsync(
    siteId: "site-london-01",
    events: new[] { "verdict.initial", "verdict.updated", "ui.directive" },
    cancellationToken: ct))
{
    Console.WriteLine($"{ev.Id} [{ev.Event}] {ev.RawData}");
}

// Verify dual-HMAC X-Novin-Signature-256 webhook deliveries offline
var check = client.Webhooks.Verify(
    rawBody: requestBodyBytes,
    headers: requestHeaders,
    secret: Environment.GetEnvironmentVariable("NOVIN_WEBHOOK_SECRET")!,
    toleranceSec: 300,
    replayCheck: deliveryId => seenDeliveries.TryAdd(deliveryId, 0)
);
if (!check.Ok) throw new UnauthorizedAccessException(check.ErrorCategory);
```

## VMS Integration Surface (`14 paths / 17 operations`)

- **Health**: `client.HealthAsync` (`GET /health`)
- **Site Context & Keyholders**: `client.Sites.UpsertAsync`, `client.Sites.GetAsync` (`PUT/GET /api/v1/sites/{site_id}` — operating hours, brief, policies, keyholders, standing webhook URL)
- **Presigned Media & Ingest**: `client.Media.CreateUploadUrlAsync`, `client.Media.UploadBytesAsync` (`POST /api/v1/media/upload-url` + presigned PUT), `client.Ingest.SubmitAsync` (`POST /api/v1/ingest` with `Alarm`, `Keyholders`, `CallbackUrl`), `client.Ingest.GetAsync` (`GET /api/v1/ingest/{job_id}`)
- **Cases & Operator Steer**: `client.Incidents.ListAsync` (`GET /api/v1/incidents?brand_id=...`), `client.Incidents.GetAsync` (`GET /api/v1/incidents/{job_id}?wait_ms=0..10000`), `client.Incidents.UpdatesAsync` (`GET /api/v1/incidents/{identifier}/updates`), `client.Incidents.SteerAsync` (`POST /api/v1/incidents/{incident_id}/steer`)
- **Real-Time Stream**: `client.Stream.SubscribeAsync` (`GET /api/v1/incidents/stream` SSE with `Last-Event-ID` resume)
- **VMS Camera & UI Bridge**: `NovinCameraBridge`, `client.Provider.RegisterAsync`, `client.Provider.GetAsync`, `client.Provider.HeartbeatAsync`, `client.Provider.SubmitToolResultAsync`, `client.Provider.GetUiCapabilitiesAsync`, `client.Provider.SetUiCapabilitiesAsync`
- **Offline Webhooks & SSE Helpers**: `client.Webhooks.Verify`, `WebhookSecurity.SignV1Rotated`, `WebhookSecurity.VerifySignature` (`X-Novin-Signature-256`), `WebhookSecurity.ParseSseLines`, `WebhookSecurity.ValidateUiDirective`

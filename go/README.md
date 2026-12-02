# Novin SDK for Go

Zero-dependency Go `1.22+` client SDK (`net/http` stdlib only) with **100% enterprise parity** alongside C#, Python, and TypeScript — built for **VMS, BMS, and ARC systems** (Milestone XProtect, Genetec, Immix, Nx Witness, and custom VMS/ARC connectors) to submit alarms, stream adjacent cameras locally via the turnkey 24/7 self-healing **`CameraBridge`**, and receive verified cases back inside your own operator UI via the **Novin Cloud VMS Enterprise Integration API** (`https://api.novin.uk`).

- **Zero External Dependencies**: Pure Go standard library (`net/http`, `crypto/hmac`, `encoding/json`) with three isolated HTTP clients (REST, infinite-timeout SSE, and unauthenticated presigned `PUT` that never sends `Authorization: Bearer` to storage URLs).
- **Turnkey 24/7 Self-Healing `CameraBridge`**: Auto-registers local cameras, validates against accidental RTSP/credential leaks before network I/O (`ValidateCameras`), runs background heartbeats with automatic `PUT /api/v1/integrations/provider` re-registration on heartbeat `404`, holds an unlimited-reconnect resumable SSE loop (`Last-Event-ID`), fulfills `camera.still` / `camera.clip` / `camera.list` / `camera.ptz` within `deadline_ms`, and enforces bounded `1–4` camera UI directives.
- **Full Webhook Conformance**: Passes all signing and verification vectors in `spec/conformance.json` (`X-Novin-Signature-256` dual-HMAC rotation, `X-Novin-Signature-V2`, opt-in legacy, nested + flat `X-Novin-Site-Id` / `X-Novin-Camera-Id` anti-spoofing, and post-crypto fail-closed `ReplayCheck`).

> **Closed-Source Commercial Platform**: This module is a thin HTTP/SSE/webhook bridge with zero proprietary AI or detection logic. All API endpoints fail closed (`401`) without an API key (`nvn_live_` / `nvn_test_`) provisioned directly by Novin Technologies Ltd. via **info@novin.uk** (zero self-serve key generation).

## Direct Installation (Working Today)

```bash
go get github.com/oherbert346-create/novin-sdk/go@v1.0.0
```

Or from a local clone via `go.mod` `replace`:

```bash
git clone https://github.com/oherbert346-create/novin-sdk.git
```

## Quickstart: Site Context, Presigned Media, Typed Ingest & Operator Steering

> See the **[End-to-End Alarm Flow, Site Context, Keyholders & Payloads Guide](../docs/guides/alarm-flow-and-payloads.mdx)** for visual architecture, sequence, and routing diagrams, required-vs-optional fields, and full JSON payloads.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	novin "github.com/oherbert346-create/novin-sdk/go"
)

func main() {
	ctx := context.Background()
	client, err := novin.NewClient(novin.ClientOptions{
		BaseURL: "https://api.novin.uk",
		APIKey:  os.Getenv("NOVIN_API_KEY"),
	})
	if err != nil {
		log.Fatal(err)
	}

	// 0. Persist site context, keyholder telephone numbers & standing webhook URL once per site
	if _, err := client.UpsertSite(ctx, "site-london-01", novin.SiteContextRequest{
		SiteName:      "London Logistics Hub",
		ExpectedHours: "Mon-Fri 07:00-19:00",
		Timezone:      "Europe/London",
		Brief:         "Fenced logistics yard; no pedestrian presence after 20:00.",
		Keyholders: []novin.KeyholderContact{
			{
				Name:     "Sarah Patel",
				Phone:    "+447700900123",
				Role:     "primary_keyholder",
				Priority: 1,
				NotifyOn: []string{"alert"},
				Channels: []string{"phone", "sms"},
			},
		},
		WebhookURL: "https://arc.example/webhooks/novin/site-london-01",
	}); err != nil {
		log.Fatal(err)
	}

	jpegBytes, err := os.ReadFile("north-gate.jpg")
	if err != nil {
		log.Fatal(err)
	}

	// 1. One-call presigned media upload (mints upload_url and PUTs bytes with zero Bearer token leak)
	intent, err := client.UploadMediaBytes(ctx, jpegBytes, "image/jpeg", &novin.UploadMediaOptions{
		DataRegion: "eu",
	})
	if err != nil {
		log.Fatal(err)
	}

	// 2. Submit typed alarm event with required brand_id, site placement, alarm metadata & callback URL
	verdict, err := client.Ingest(ctx, novin.IngestEventRequest{
		BrandID:      "harbor",
		Site:         &novin.SitePlacement{SiteID: "site-london-01", CameraID: "cam-north-gate"},
		MediaRefs:    []string{intent.MediaRef},
		ExternalRef:  "vms_alarm_101",
		SourceSystem: "arc-vms",
		Alarm:        &novin.AlarmContext{AlarmCode: "BA", EventType: "perimeter_intrusion", ArmedState: "armed"},
		CallbackURL:  "https://arc.example/webhooks/novin/alarms/vms_alarm_101",
		HeadlessMode: novin.BoolPtr(true),
	})
	if err != nil {
		log.Fatal(err)
	}

	// 3. List recent cases with typed query filters (BrandID is required by GET /api/v1/incidents)
	incidents, err := client.ListIncidentsWithQuery(ctx, novin.ListIncidentsQuery{
		BrandID: "harbor",
		SiteID:  "site-london-01",
		Status:  "completed",
		Limit:   20,
	})
	if err != nil {
		log.Fatal(err)
	}

	// 4. Send operator steering guidance (max 4 focus cameras, scope: incidents:steer)
	_, err = client.SteerIncident(ctx, verdict.JobID, novin.SteerIncidentRequest{
		Message:   "Check east loading dock for vehicle movement",
		Actor:     "operator-jane",
		CameraIDs: []string{"cam-east-dock", "cam-north-gate"},
	})
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(incidents["incidents"])
}
```

## Turnkey 24/7 Self-Healing `CameraBridge` (Local RTSP + Opt-In 1–4 Camera UI)

Keep every RTSP URL and camera credential strictly inside your LAN/VMS while letting Novin request adjacent stills/clips on demand. `CameraBridge` validates camera metadata locally via `ValidateCameras`, holds an unlimited-reconnect SSE loop (`MaxReconnects: -1`), and automatically re-registers via `PUT /api/v1/integrations/provider` (and re-applies `UICapabilities` if configured) if a background heartbeat receives `HTTP 404` after an extended site WAN drop:

```go
cameras := []novin.CameraMetadata{
	{CameraID: "cam-north-gate", Name: "North Gate", Zone: "perimeter"},
	{CameraID: "cam-east-dock", Name: "East Loading Dock", Zone: "loading"},
}
if err := novin.ValidateCameras(cameras); err != nil {
	log.Fatal(err)
}

bridge, err := novin.NewCameraBridge(client, novin.CameraBridgeOptions{
	SiteID:        "site-london-01",
	IntegrationID: "arc-connector-01",
	Cameras:       cameras,
	Capabilities:  []string{"camera.list", "camera.still", "camera.clip"},
	UICapabilities: &novin.UICapabilitiesRequest{
		IntegrationID:      "arc-connector-01",
		Enabled:            true,
		MaxCamerasOnScreen: 4,
		Actions:            []string{"open_cameras", "open_investigation_panel", "show_suggestion"},
	},
	OnCaptureStill: func(ctx context.Context, req novin.ToolRequestPayload) (*novin.ToolCaptureResult, error) {
		jpg, err := captureLocalJpeg(ctx, req.CameraID)
		if err != nil {
			return nil, err
		}
		return &novin.ToolCaptureResult{Bytes: jpg, ContentType: "image/jpeg"}, nil
	},
	OnUIDirective: func(ctx context.Context, dir novin.UIDirectivePayload) error {
		return openOperatorCameras(ctx, dir.CameraIDs, dir.Action)
	},
})
if err != nil {
	log.Fatal(err)
}

// Auto-registers cameras, maintains heartbeats (with 404 self-healing), resumes 24/7 SSE via Last-Event-ID,
// uploads stills/clips via presigned PUT without Bearer tokens, and submits tool results automatically.
if err := bridge.Run(ctx); err != nil {
	log.Fatal(err)
}
```

## 24/7 Resumable SSE Stream & Full-Conformance Webhook Verification

```go
// Subscribe to resumable 24/7 Unified SSE events (MaxReconnects: -1 = unlimited reconnects)
err = client.SubscribeIncidents(ctx, novin.StreamOptions{
	SiteID:        "site-london-01",
	Events:        []string{"verdict.initial", "verdict.updated", "ui.directive"},
	Reconnect:     true,
	MaxReconnects: -1,
}, func(ev novin.SSEEvent) error {
	fmt.Printf("%s [%s] %s\n", ev.ID, ev.Event, ev.RawData)
	return nil
})

// Verify dual-HMAC X-Novin-Signature-256 / v2 webhooks with header-vs-body anti-spoofing & ReplayCheck
result := novin.VerifyWebhook(rawBody, req.Header, []string{os.Getenv("NOVIN_WEBHOOK_SECRET")}, &novin.VerifyWebhookOptions{
	ToleranceSec: 300,
	ReplayCheck: func(deliveryID string) (bool, error) {
		return wasDeliveryAlreadyProcessed(deliveryID), nil
	},
})
if !result.OK {
	http.Error(w, result.ErrorCategory, http.StatusUnauthorized)
	return
}
```

## VMS Integration Surface (`14 paths / 17 operations`)

- **Health**: `Health` (`GET /health`)
- **Site Context & Keyholders**: `UpsertSite`, `GetSite` (`PUT/GET /api/v1/sites/{site_id}` — operating hours, brief, policies, keyholder telephone numbers & standing webhook URL)
- **Presigned Media & Ingest**: `CreateMediaUploadURL`, `UploadMediaBytes` (`POST /api/v1/media/upload-url` + unauthenticated presigned `PUT`), `Ingest` / `IngestEvent` (`POST /api/v1/ingest` with `Alarm`, `Keyholders`, `CallbackURL`), `GetIngestJob` / `GetIngestJobTyped` (`GET /api/v1/ingest/{job_id}`)
- **Cases & Operator Steer**: `ListIncidents`, `ListIncidentsWithQuery` (`GET /api/v1/incidents?brand_id=...`), `GetIncident`, `GetIncidentWithWait` (`GET /api/v1/incidents/{job_id}?wait_ms=0..10000`), `GetIncidentUpdates`, `GetIncidentUpdatesWithQuery` (`GET /api/v1/incidents/{identifier}/updates`), `SteerIncident` (`POST /api/v1/incidents/{incident_id}/steer`)
- **Real-Time Stream**: `SubscribeIncidents`, `StreamIncidents`, `DispatchSSEEvent` (`GET /api/v1/incidents/stream` 24/7 SSE with `Last-Event-ID` resume & `MaxReconnects < 0` unlimited mode)
- **VMS Camera & UI Bridge**: `NewCameraBridge` / `CameraBridge.Run`, `ValidateCameras`, `RegisterProvider`, `GetProvider`, `HeartbeatProvider`, `SubmitToolResult`, `GetUICapabilities`, `SetUICapabilities`
- **Offline Webhooks & SSE Helpers**: `BuildWebhookHeaders`, `SignV1Rotated`, `VerifyWebhook`, `VerifyWebhookStrict`, `VerifyWebhookSignature`, `ParseSSELines`, `NewStreamReader`, `ValidateUIDirective`

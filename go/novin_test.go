package novin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// =========================================================================
// 1. Dynamic spec/conformance.json Runner
// =========================================================================

type conformanceDoc struct {
	Version             string                      `json:"version"`
	SigningVectors      []conformanceSigningVector  `json:"signing_vectors"`
	VerificationVectors []conformanceVerifyVector   `json:"verification_vectors"`
	SSEVectors          []conformanceSSEVector      `json:"sse_vectors"`
	UIDirectiveVectors  []conformanceDirectiveVec   `json:"ui_directive_vectors"`
	ToolBridgeVectors   []conformanceToolBridgeVec  `json:"tool_bridge_vectors"`
}

type conformanceSigningVector struct {
	ID                   string `json:"id"`
	RawBody              string `json:"raw_body"`
	Secret               string `json:"secret"`
	PreviousSecret       string `json:"previous_secret"`
	EventType            string `json:"event_type"`
	DeliveryID           string `json:"delivery_id"`
	Timestamp            int64  `json:"timestamp"`
	ExpectedSignature256 string `json:"expected_signature_256"`
	ExpectedTimestamp    string `json:"expected_timestamp"`
}

type conformanceVerifyVector struct {
	ID                    string            `json:"id"`
	Description           string            `json:"description"`
	RawBody               string            `json:"raw_body"`
	Headers               map[string]string `json:"headers"`
	Secret                string            `json:"secret"`
	NowTs                 int64             `json:"now_ts"`
	ToleranceSec          int64             `json:"tolerance_sec"`
	AllowLegacy           bool              `json:"allow_legacy"`
	ReplaySeenIDs         []string          `json:"replay_seen_ids"`
	ExpectedOK            bool              `json:"expected_ok"`
	ExpectedScheme        string            `json:"expected_scheme"`
	ExpectedEvent         string            `json:"expected_event"`
	ExpectedDeliveryID    string            `json:"expected_delivery_id"`
	ExpectedErrorCategory string            `json:"expected_error_category"`
}

type conformanceSSEExpected struct {
	ID    string         `json:"id"`
	Event string         `json:"event"`
	Data  map[string]any `json:"data"`
}

type conformanceSSEVector struct {
	ID                  string                   `json:"id"`
	RawLines            []string                 `json:"raw_lines"`
	ExpectedEvents      []conformanceSSEExpected `json:"expected_events"`
	ExpectedLastEventID string                   `json:"expected_last_event_id"`
}

type conformanceDirectiveVec struct {
	ID            string   `json:"id"`
	Action        string   `json:"action"`
	CameraIDs     []string `json:"camera_ids"`
	ExpectedValid bool     `json:"expected_valid"`
}

type conformanceToolBridgeVec struct {
	ID                 string         `json:"id"`
	Request            map[string]any `json:"request"`
	ExpectedResultPath string         `json:"expected_result_path"`
}

func loadConformanceSpec(t *testing.T) conformanceDoc {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "spec", "conformance.json"),
		filepath.Join("..", "..", "spec", "conformance.json"),
	}
	var raw []byte
	var err error
	for _, p := range candidates {
		raw, err = os.ReadFile(p)
		if err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("failed to load spec/conformance.json: %v", err)
	}
	var doc conformanceDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("failed to parse conformance.json: %v", err)
	}
	return doc
}

func TestConformanceSigningVectors(t *testing.T) {
	doc := loadConformanceSpec(t)
	if len(doc.SigningVectors) == 0 {
		t.Fatal("expected signing_vectors in conformance.json")
	}
	for _, vec := range doc.SigningVectors {
		t.Run(vec.ID, func(t *testing.T) {
			hdrs, err := BuildWebhookHeaders(BuildWebhookHeadersOptions{
				RawBody:        []byte(vec.RawBody),
				Secret:         vec.Secret,
				PreviousSecret: vec.PreviousSecret,
				EventType:      vec.EventType,
				DeliveryID:     vec.DeliveryID,
				Timestamp:      vec.Timestamp,
			})
			if err != nil {
				t.Fatalf("BuildWebhookHeaders failed: %v", err)
			}
			if got := hdrs.Get("X-Novin-Signature-256"); got != vec.ExpectedSignature256 {
				t.Fatalf("X-Novin-Signature-256 mismatch:\n got: %s\nwant: %s", got, vec.ExpectedSignature256)
			}
			if got := hdrs.Get("X-Novin-Timestamp"); got != vec.ExpectedTimestamp {
				t.Fatalf("X-Novin-Timestamp mismatch: got=%s want=%s", got, vec.ExpectedTimestamp)
			}
			if got := hdrs.Get("X-Novin-Event"); got != vec.EventType {
				t.Fatalf("X-Novin-Event mismatch: got=%s want=%s", got, vec.EventType)
			}
			if got := hdrs.Get("X-Novin-Delivery-Id"); got != vec.DeliveryID {
				t.Fatalf("X-Novin-Delivery-Id mismatch: got=%s want=%s", got, vec.DeliveryID)
			}
		})
	}
}

func TestConformanceVerificationVectors(t *testing.T) {
	doc := loadConformanceSpec(t)
	if len(doc.VerificationVectors) < 19 {
		t.Fatalf("expected at least 19 verification vectors, got %d", len(doc.VerificationVectors))
	}

	for _, vec := range doc.VerificationVectors {
		t.Run(vec.ID, func(t *testing.T) {
			// Populate raw map keys directly (without canonicalization) to guarantee
			// case-insensitive lookup even for uncanonicalized http.Header maps.
			hdrs := http.Header{}
			for k, v := range vec.Headers {
				hdrs[k] = []string{v}
			}

			opts := &VerifyWebhookOptions{
				ToleranceSec:  vec.ToleranceSec,
				NowTs:         vec.NowTs,
				AllowLegacyV1: vec.AllowLegacy,
			}

			replayCalled := false
			if vec.ReplaySeenIDs != nil {
				seenSet := make(map[string]bool, len(vec.ReplaySeenIDs))
				for _, id := range vec.ReplaySeenIDs {
					seenSet[id] = true
				}
				opts.ReplayCheck = func(deliveryID string) (bool, error) {
					replayCalled = true
					return seenSet[deliveryID], nil
				}
			}

			res := VerifyWebhook([]byte(vec.RawBody), hdrs, []string{vec.Secret}, opts)
			if res.OK != vec.ExpectedOK {
				t.Fatalf("OK mismatch: got=%v want=%v (res=%+v)", res.OK, vec.ExpectedOK, res)
			}
			if vec.ExpectedOK {
				if res.Scheme != vec.ExpectedScheme {
					t.Fatalf("Scheme mismatch: got=%q want=%q", res.Scheme, vec.ExpectedScheme)
				}
				if res.Event != vec.ExpectedEvent {
					t.Fatalf("Event mismatch: got=%q want=%q", res.Event, vec.ExpectedEvent)
				}
				if res.DeliveryID != vec.ExpectedDeliveryID {
					t.Fatalf("DeliveryID mismatch: got=%q want=%q", res.DeliveryID, vec.ExpectedDeliveryID)
				}
				if vec.ReplaySeenIDs != nil && !replayCalled {
					t.Fatalf("expected ReplayCheck to be invoked on valid delivery")
				}
				if strictRes, err := VerifyWebhookStrict([]byte(vec.RawBody), hdrs, []string{vec.Secret}, opts); err != nil || !strictRes.OK {
					t.Fatalf("VerifyWebhookStrict unexpected failure: %v", err)
				}
			} else {
				if res.ErrorCategory != vec.ExpectedErrorCategory {
					t.Fatalf("ErrorCategory mismatch: got=%q want=%q (res=%+v)", res.ErrorCategory, vec.ExpectedErrorCategory, res)
				}
				if res.Reason != vec.ExpectedErrorCategory {
					t.Fatalf("Reason mismatch: got=%q want=%q", res.Reason, vec.ExpectedErrorCategory)
				}
				_, err := VerifyWebhookStrict([]byte(vec.RawBody), hdrs, []string{vec.Secret}, opts)
				var whErr *WebhookVerificationError
				if !errors.As(err, &whErr) || whErr.ErrorCategory != vec.ExpectedErrorCategory {
					t.Fatalf("VerifyWebhookStrict expected *WebhookVerificationError(%s), got %v", vec.ExpectedErrorCategory, err)
				}
			}
		})
	}
}

func TestWebhookPostCryptoReplayInvariantsAndNestedAntiSpoofing(t *testing.T) {
	body := []byte(`{"site":{"site_id":"site-west","camera_id":"cam-west-1"},"incident":{"site_id":"site-west","camera_id":"cam-west-1"}}`)
	ts := int64(1760000100)
	hdrs, err := BuildWebhookHeaders(BuildWebhookHeadersOptions{
		RawBody:        body,
		Secret:         "whsec_new",
		PreviousSecret: "whsec_old",
		EventType:      "verdict.updated",
		DeliveryID:     "deliv-nested-1",
		DestinationID:  "dest-1",
		Timestamp:      ts,
		SiteID:         "site-west",
		CameraID:       "cam-west-1",
	})
	if err != nil {
		t.Fatalf("BuildWebhookHeaders failed: %v", err)
	}
	if hdrs.Get("X-Novin-Destination-Id") != "dest-1" {
		t.Fatalf("expected X-Novin-Destination-Id header")
	}

	// 1. Multi-secret verification passes with previous secret in slice.
	res := VerifyWebhook(body, hdrs, []string{"whsec_other", "whsec_old"}, &VerifyWebhookOptions{NowTs: ts + 5})
	if !res.OK || res.Scheme != "v1_rotated" {
		t.Fatalf("expected valid multi-secret verification, got %+v", res)
	}

	// 2. Post-crypto invariant: ReplayCheck MUST NOT be called when signature fails.
	replayCalled := false
	badSigRes := VerifyWebhook(body, hdrs, []string{"whsec_wrong"}, &VerifyWebhookOptions{
		NowTs: ts + 5,
		ReplayCheck: func(deliveryID string) (bool, error) {
			replayCalled = true
			return false, nil
		},
	})
	if badSigRes.OK || badSigRes.ErrorCategory != "invalid_signature" || replayCalled {
		t.Fatalf("expected invalid_signature without invoking ReplayCheck, got res=%+v replayCalled=%v", badSigRes, replayCalled)
	}

	// 3. ReplayCheck returning error fails closed with replay_check_error.
	errRes := VerifyWebhook(body, hdrs, []string{"whsec_new"}, &VerifyWebhookOptions{
		NowTs: ts + 5,
		ReplayCheck: func(deliveryID string) (bool, error) {
			return false, errors.New("replay store unavailable")
		},
	})
	if errRes.OK || errRes.ErrorCategory != "replay_check_error" || errRes.Reason != "replay_check_error" {
		t.Fatalf("expected replay_check_error, got %+v", errRes)
	}

	// 4. Nested site.site_id mismatch must be rejected BEFORE ReplayCheck runs.
	spoofHdrs := hdrs.Clone()
	spoofHdrs.Set("X-Novin-Site-Id", "site-spoofed")
	replayCalled = false
	spoofRes := VerifyWebhook(body, spoofHdrs, []string{"whsec_new"}, &VerifyWebhookOptions{
		NowTs: ts + 5,
		ReplayCheck: func(deliveryID string) (bool, error) {
			replayCalled = true
			return false, nil
		},
	})
	if spoofRes.OK || spoofRes.ErrorCategory != "header_body_mismatch" || replayCalled {
		t.Fatalf("expected header_body_mismatch before ReplayCheck, got res=%+v replayCalled=%v", spoofRes, replayCalled)
	}

	// 5. Backwards-compatible VerifyWebhookSignature supports replayCheck(id) bool (true=fresh, false=dup).
	if compat := VerifyWebhookSignature(body, hdrs, "whsec_new", 300, ts+5, func(id string) bool { return true }); !compat.OK {
		t.Fatalf("expected VerifyWebhookSignature fresh accepted, got %+v", compat)
	}
	if compat := VerifyWebhookSignature(body, hdrs, "whsec_new", 300, ts+5, func(id string) bool { return false }); compat.OK || compat.ErrorCategory != "replay_detected" {
		t.Fatalf("expected VerifyWebhookSignature replay rejected, got %+v", compat)
	}
}

func TestConformanceSSEVectors(t *testing.T) {
	doc := loadConformanceSpec(t)
	if len(doc.SSEVectors) == 0 {
		t.Fatal("expected sse_vectors in conformance.json")
	}
	for _, vec := range doc.SSEVectors {
		t.Run(vec.ID, func(t *testing.T) {
			events := ParseSSELines(vec.RawLines)
			if len(events) != len(vec.ExpectedEvents) {
				t.Fatalf("event count mismatch: got=%d want=%d", len(events), len(vec.ExpectedEvents))
			}
			lastID := ""
			for i, exp := range vec.ExpectedEvents {
				got := events[i]
				if got.ID != exp.ID || got.Event != exp.Event {
					t.Fatalf("event[%d] mismatch: got=(%q,%q) want=(%q,%q)", i, got.ID, got.Event, exp.ID, exp.Event)
				}
				if got.ID != "" {
					lastID = got.ID
				}
				if !reflect.DeepEqual(got.Data, exp.Data) {
					t.Fatalf("event[%d] data mismatch: got=%#v want=%#v", i, got.Data, exp.Data)
				}
			}
			if lastID != vec.ExpectedLastEventID {
				t.Fatalf("last_event_id mismatch: got=%q want=%q", lastID, vec.ExpectedLastEventID)
			}

			// Verify incremental ParseSSEStream produces identical events.
			rawStream := strings.Join(vec.RawLines, "\n") + "\n"
			var streamed []SSEEvent
			if err := ParseSSEStream(context.Background(), strings.NewReader(rawStream), func(ev SSEEvent) error {
				streamed = append(streamed, ev)
				return nil
			}); err != nil {
				t.Fatalf("ParseSSEStream failed: %v", err)
			}
			if !reflect.DeepEqual(streamed, events) {
				t.Fatalf("ParseSSEStream mismatch:\n got=%#v\nwant=%#v", streamed, events)
			}
		})
	}
}

func TestConformanceUIDirectiveVectors(t *testing.T) {
	doc := loadConformanceSpec(t)
	if len(doc.UIDirectiveVectors) < 5 {
		t.Fatalf("expected at least 5 ui_directive_vectors, got %d", len(doc.UIDirectiveVectors))
	}
	for _, vec := range doc.UIDirectiveVectors {
		t.Run(vec.ID, func(t *testing.T) {
			got := ValidateUIDirective(vec.Action, vec.CameraIDs)
			if got != vec.ExpectedValid {
				t.Fatalf("ValidateUIDirective(%q, %v) = %v, want %v", vec.Action, vec.CameraIDs, got, vec.ExpectedValid)
			}
		})
	}
	if ValidateUIDirective("open_cameras", []string{"   "}) {
		t.Fatalf("expected open_cameras with blank camera IDs rejected")
	}
	if !ValidateUIDirective("show_suggestion", []string{}) {
		t.Fatalf("expected non-camera UI action with 0 cameras allowed")
	}
}

func TestConformanceToolBridgeVectors(t *testing.T) {
	doc := loadConformanceSpec(t)
	if len(doc.ToolBridgeVectors) == 0 {
		t.Fatal("expected tool_bridge_vectors in conformance.json")
	}
	for _, vec := range doc.ToolBridgeVectors {
		t.Run(vec.ID, func(t *testing.T) {
			raw, _ := json.Marshal(vec.Request)
			var captured ToolRequestPayload
			handled, err := DispatchSSEEvent(context.Background(), SSEEvent{
				ID:      "ev_tool_1",
				Event:   "tool.request",
				Data:    vec.Request,
				RawData: string(raw),
			}, SSEEventHandlers{
				OnToolRequest: func(ctx context.Context, req ToolRequestPayload) error {
					captured = req
					return nil
				},
			})
			if err != nil || !handled {
				t.Fatalf("DispatchSSEEvent failed: handled=%v err=%v", handled, err)
			}
			if captured.ResultEndpoint != vec.ExpectedResultPath {
				t.Fatalf("result_endpoint mismatch: got=%q want=%q", captured.ResultEndpoint, vec.ExpectedResultPath)
			}
			if captured.CallID == "" || captured.Tool != "camera.still" || captured.UploadURL == "" {
				t.Fatalf("unexpected decoded ToolRequestPayload: %+v", captured)
			}
		})
	}
}

// =========================================================================
// 2. Surface & Security Guards
// =========================================================================

func TestVMSSurfaceAndRemovedAdminMethodsAbsent(t *testing.T) {
	clientType := reflect.TypeOf(&Client{})
	kept := []string{
		"Health",
		"HealthStatus",
		"IngestEvent",
		"Ingest",
		"GetIngestJob",
		"GetIngestJobTyped",
		"CreateMediaUploadURL",
		"CreateUploadURL",
		"UploadMediaBytes",
		"PutPresigned",
		"ListIncidents",
		"ListIncidentsWithQuery",
		"GetIncident",
		"GetIncidentWithWait",
		"GetIncidentUpdates",
		"GetIncidentUpdatesWithQuery",
		"SteerIncident",
		"Steer",
		"UpsertSite",
		"GetSite",
		"StreamIncidents",
		"SubscribeIncidents",
		"GetUICapabilities",
		"GetUICapabilitiesForIntegration",
		"SetUICapabilities",
		"SetUICapabilitiesTyped",
		"GetProvider",
		"GetProviderForSite",
		"RegisterProvider",
		"RegisterProviderTyped",
		"HeartbeatProvider",
		"HeartbeatProviderTyped",
		"SubmitToolResult",
		"SubmitToolResultTyped",
		"DispatchSSEEvent",
		"NewCameraBridge",
	}
	for _, name := range kept {
		if _, ok := clientType.MethodByName(name); !ok {
			t.Fatalf("expected VMS method %s on *Client", name)
		}
	}

	removed := []string{
		"TriggerInvestigation",
		"ListInvestigations",
		"GetInvestigation",
		"SteerInvestigation",
		"ControlInvestigation",
		"ListAPIKeys",
		"CreateAPIKey",
		"RotateAPIKey",
		"RevokeAPIKey",
		"ListSites",
		"DeleteSite",
		"ListDestinations",
		"CreateDestination",
		"UpdateDestination",
		"DeleteDestination",
		"RotateDestinationSecret",
		"TestDestination",
		"DispatchDestinations",
		"ListDeliveries",
		"DeliveryHealth",
		"ReplayDelivery",
		"SubmitFeedback",
		"SendIncidentCommand",
		"PostArcDisposition",
		"PostHubIngress",
	}
	for _, name := range removed {
		if _, ok := clientType.MethodByName(name); ok {
			t.Fatalf("removed method %s must not exist on *Client", name)
		}
	}
}

func TestURLValidationAndHTTPSGuard(t *testing.T) {
	badURLs := []string{
		"",
		"http://api.novin.uk",
		"//api.novin.uk",
		"https://user:pass@api.novin.uk",
		"ftp://api.novin.uk",
	}
	for _, raw := range badURLs {
		if _, err := NewClient(ClientOptions{BaseURL: raw, APIKey: "nvn_test_1"}); err == nil {
			t.Fatalf("expected NewClient to reject BaseURL %q", raw)
		}
	}

	httpsClient, err := NewClient(ClientOptions{BaseURL: "https://api.novin.uk", APIKey: "nvn_test_1"})
	if err != nil {
		t.Fatalf("expected valid https BaseURL to succeed: %v", err)
	}
	badUploads := []string{
		"",
		"//evil.example.invalid/upload",
		"http://insecure.example.invalid/upload",
		"https://user:pass@uploads.novin.example/upload",
		"/api/v1/media/uploads/../../escape",
	}
	for _, u := range badUploads {
		if err := httpsClient.PutPresigned(context.Background(), u, []byte("jpeg"), nil, "image/jpeg"); err == nil {
			t.Fatalf("expected PutPresigned to reject %q", u)
		}
	}
}

func TestRedirectBlockingAndBearerSanitization(t *testing.T) {
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/incidents", "/api/v1/incidents/stream", "/presigned-redirect":
			http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusTemporaryRedirect)
		case "/api/v1/ingest":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Request-ID", "req-leak-1")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"invalid header Authorization: Bearer nvn_live_top_secret_999","error_code":"auth_failed"}`))
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientOptions{
		BaseURL:           srv.URL,
		APIKey:            "nvn_live_top_secret_999",
		AllowInsecureHTTP: true,
		MaxRetries:        2,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	// 1. REST redirect blocked
	_, err = client.ListIncidents(context.Background(), "harbor", 10)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.ErrorCode != "redirect_blocked" || apiErr.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("expected redirect_blocked APIError on REST, got %v", err)
	}

	// 2. SSE redirect blocked
	err = client.SubscribeIncidents(context.Background(), StreamOptions{Reconnect: true, MaxReconnects: -1}, nil)
	if !errors.As(err, &apiErr) || apiErr.ErrorCode != "redirect_blocked" {
		t.Fatalf("expected redirect_blocked APIError on SSE, got %v", err)
	}

	// 3. Presigned PUT redirect blocked
	err = client.PutPresigned(context.Background(), srv.URL+"/presigned-redirect", []byte("abc"), nil, "image/jpeg")
	if !errors.As(err, &apiErr) || apiErr.ErrorCode != "redirect_blocked" {
		t.Fatalf("expected redirect_blocked APIError on presigned PUT, got %v", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target must never be contacted; hits=%d", targetHits.Load())
	}

	// 4. Bearer token redacted in APIError.Detail, APIError.Body, and Error()
	_, err = client.IngestEvent(context.Background(), map[string]any{"brand_id": "harbor"})
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized || apiErr.RequestID != "req-leak-1" {
		t.Fatalf("expected 401 APIError, got %v", err)
	}
	if strings.Contains(apiErr.Error(), "nvn_live_top_secret_999") || strings.Contains(apiErr.Body, "nvn_live_top_secret_999") {
		t.Fatalf("Bearer secret leaked in APIError: detail=%q body=%q", apiErr.Detail, apiErr.Body)
	}
	if !strings.Contains(apiErr.Detail, "Bearer [REDACTED]") {
		t.Fatalf("expected redacted marker in APIError.Detail: %q", apiErr.Detail)
	}
}

// =========================================================================
// 3. All 15 Public VMS Operations & Transport Retries
// =========================================================================

func TestAll15PublicOperationsEndToEnd(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	var healthHadAuth bool
	var uploadHadAuth bool

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Method + " " + r.URL.Path
		mu.Lock()
		seen[key] = true
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/health":
			healthHadAuth = r.Header.Get("Authorization") != ""
			_, _ = w.Write([]byte(`{"status":"ok","service":"novin-cloud","version":"1.0.0"}`))

		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/media/upload-url":
			_, _ = fmt.Fprintf(w, `{"media_ref":"mref_123","upload_url":"%s/presigned/mref_123","method":"PUT","headers":{"Content-Type":"image/jpeg"},"content_type":"image/jpeg","max_bytes":10485760,"expires_at":"2030-01-01T00:00:00Z"}`, srv.URL)

		case r.Method == http.MethodPut && r.URL.Path == "/presigned/mref_123":
			uploadHadAuth = r.Header.Get("Authorization") != ""
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/ingest":
			_, _ = w.Write([]byte(`{"job_id":"job_1","status":"completed","event_id":"evt_1"}`))

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/ingest/job_1":
			_, _ = w.Write([]byte(`{"job_id":"job_1","status":"completed","event_id":"evt_1"}`))

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/incidents":
			if r.URL.Query().Get("brand_id") != "harbor" {
				t.Errorf("expected brand_id=harbor, got %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"incidents":[{"job_id":"job_1","event_id":"evt_1","brand_id":"harbor","site_id":"site-1","status":"completed","action":"alert"}],"next_cursor":"cur_2"}`))

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/incidents/job_1":
			_, _ = w.Write([]byte(`{"job_id":"job_1","status":"completed","wait_ms":"` + r.URL.Query().Get("wait_ms") + `"}`))

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/incidents/job_1/updates":
			_, _ = w.Write([]byte(`{"identifier":"job_1","latest_seq":3,"updates":[{"seq":3,"event":"verdict.updated"}]}`))

		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/incidents/job_1/steer":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":true,"incident_id":"job_1","message_id":"msg_1","sequence":1,"delivered":"live","camera_ids":["cam-1"]}`))

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/incidents/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("id: ev_1\nevent: verdict.initial\ndata: {\"action\":\"alert\"}\n\n"))

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/integrations/capabilities":
			_, _ = w.Write([]byte(`{"capabilities":{"enabled":true,"max_cameras_on_screen":4,"actions":["open_cameras"]},"allowed_actions":["open_cameras"]}`))

		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/integrations/capabilities":
			_, _ = w.Write([]byte(`{"capabilities":{"enabled":true,"max_cameras_on_screen":3,"actions":["open_cameras"]},"allowed_actions":["open_cameras"]}`))

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/integrations/provider":
			_, _ = w.Write([]byte(`{"brand_id":"harbor","count":1,"providers":[{"site_id":"site-1","online":true}]}`))

		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/integrations/provider":
			_, _ = w.Write([]byte(`{"provider":{"site_id":"site-1","online":true},"supported_tools":["camera.still"]}`))

		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/integrations/provider/heartbeat":
			_, _ = w.Write([]byte(`{"ok":true,"provider":{"site_id":"site-1","online":true}}`))

		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/integrations/tool-results/tc_1":
			_, _ = w.Write([]byte(`{"ok":true,"accepted":true,"call_id":"tc_1","status":"ok"}`))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientOptions{
		BaseURL:           srv.URL,
		APIKey:            "nvn_test_all_15",
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	ctx := context.Background()

	// 1. Health
	health, err := client.HealthStatus(ctx)
	if err != nil || health.Status != "ok" || healthHadAuth {
		t.Fatalf("HealthStatus failed: health=%+v err=%v authSent=%v", health, err, healthHadAuth)
	}

	// 2. Media upload-url + presigned PUT
	intent, err := client.UploadMediaBytes(ctx, []byte{0xFF, 0xD8, 0xFF, 0xD9}, "image/jpeg")
	if err != nil || intent.MediaRef != "mref_123" || uploadHadAuth {
		t.Fatalf("UploadMediaBytes failed: intent=%+v err=%v authSent=%v", intent, err, uploadHadAuth)
	}

	// 3. Ingest
	ing, err := client.Ingest(ctx, IngestEventRequest{
		BrandID:   "harbor",
		Site:      &SitePlacement{SiteID: "site-1", CameraID: "cam-1"},
		MediaRefs: []string{intent.MediaRef},
	})
	if err != nil || ing.JobID != "job_1" {
		t.Fatalf("Ingest failed: %+v err=%v", ing, err)
	}

	// 4. Get ingest job
	job, err := client.GetIngestJobTyped(ctx, "job_1")
	if err != nil || job.Status != "completed" {
		t.Fatalf("GetIngestJobTyped failed: %+v err=%v", job, err)
	}

	// 5. List incidents with query
	list, err := client.ListIncidentsWithQuery(ctx, ListIncidentsQuery{
		BrandID:  "harbor",
		SiteID:   "site-1",
		CameraID: "cam-1",
		Action:   "alert",
		Limit:    25,
	})
	if err != nil || len(list.Incidents) != 1 || list.NextCursor != "cur_2" {
		t.Fatalf("ListIncidentsWithQuery failed: %+v err=%v", list, err)
	}

	// 6. Get incident with wait
	inc, err := client.GetIncidentWithWait(ctx, "job_1", 1500)
	if err != nil || inc["wait_ms"] != "1500" {
		t.Fatalf("GetIncidentWithWait failed: %+v err=%v", inc, err)
	}

	// 7. Get incident updates with query
	upd, err := client.GetIncidentUpdatesWithQuery(ctx, "job_1", IncidentUpdatesQuery{SinceSeq: 1, Limit: 50, WaitMs: 500})
	if err != nil || upd.LatestSeq != 3 || len(upd.Updates) != 1 {
		t.Fatalf("GetIncidentUpdatesWithQuery failed: %+v err=%v", upd, err)
	}

	// 8. Steer incident
	steer, err := client.Steer(ctx, "job_1", SteerIncidentRequest{
		Message:   "Check loading bay",
		Actor:     "op-1",
		CameraIDs: []string{"cam-1"},
	})
	if err != nil || !steer.Accepted || steer.Sequence != 1 {
		t.Fatalf("Steer failed: %+v err=%v", steer, err)
	}

	// 9. Stream incidents
	var sawStreamEvent bool
	if err := client.StreamIncidents(ctx, "", func(ev SSEEvent) error {
		sawStreamEvent = ev.ID == "ev_1" && ev.Event == "verdict.initial"
		return nil
	}); err != nil || !sawStreamEvent {
		t.Fatalf("StreamIncidents failed: saw=%v err=%v", sawStreamEvent, err)
	}

	// 10-11. UI Capabilities GET + PUT
	if _, err := client.GetUICapabilitiesForIntegration(ctx, "arc-connector-01"); err != nil {
		t.Fatalf("GetUICapabilitiesForIntegration failed: %v", err)
	}
	if _, err := client.SetUICapabilitiesTyped(ctx, UICapabilitiesRequest{
		IntegrationID:      "arc-connector-01",
		Enabled:            true,
		Actions:            []string{"open_cameras"},
		MaxCamerasOnScreen: 3,
	}); err != nil {
		t.Fatalf("SetUICapabilitiesTyped failed: %v", err)
	}

	// 12-15. Provider GET + PUT + Heartbeat + ToolResult
	if _, err := client.GetProviderForSite(ctx, "site-1"); err != nil {
		t.Fatalf("GetProviderForSite failed: %v", err)
	}
	if _, err := client.RegisterProviderTyped(ctx, RegisterProviderRequest{
		SiteID:       "site-1",
		Capabilities: []string{"camera.still"},
		Cameras:      []CameraMetadata{{CameraID: "cam-1", Name: "North Gate", SiteID: "site-1"}},
	}); err != nil {
		t.Fatalf("RegisterProviderTyped failed: %v", err)
	}
	if _, err := client.HeartbeatProviderTyped(ctx, ProviderHeartbeatRequest{SiteID: "site-1"}); err != nil {
		t.Fatalf("HeartbeatProviderTyped failed: %v", err)
	}
	if _, err := client.SubmitToolResultTyped(ctx, "tc_1", SubmitToolResultRequest{
		Status:   "ok",
		MediaRef: "mref_123",
	}); err != nil {
		t.Fatalf("SubmitToolResultTyped failed: %v", err)
	}

	expectedOps := []string{
		"GET /health",
		"POST /api/v1/media/upload-url",
		"POST /api/v1/ingest",
		"GET /api/v1/ingest/job_1",
		"GET /api/v1/incidents",
		"GET /api/v1/incidents/job_1",
		"GET /api/v1/incidents/job_1/updates",
		"POST /api/v1/incidents/job_1/steer",
		"GET /api/v1/incidents/stream",
		"GET /api/v1/integrations/capabilities",
		"PUT /api/v1/integrations/capabilities",
		"GET /api/v1/integrations/provider",
		"PUT /api/v1/integrations/provider",
		"POST /api/v1/integrations/provider/heartbeat",
		"POST /api/v1/integrations/tool-results/tc_1",
	}
	for _, op := range expectedOps {
		if !seen[op] {
			t.Fatalf("expected operation %q to be invoked", op)
		}
	}
}

func TestSitesUpsertGetAndIngestAlarmEscalation(t *testing.T) {
	var mu sync.Mutex
	var putBody map[string]any
	var postBody map[string]any
	var putIdemKey string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		rawPath := r.URL.EscapedPath()
		switch {
		case r.Method == http.MethodPut && rawPath == "/api/v1/sites/site%2Fwest":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			putBody = body
			putIdemKey = r.Header.Get("Idempotency-Key")
			mu.Unlock()
			_, _ = w.Write([]byte(`{
				"site_id": "site/west",
				"brand_id": "harbor",
				"site_name": "London Logistics Hub",
				"site_type": "warehouse",
				"expected_hours": "Mon-Fri 07:00-19:00",
				"timezone": "Europe/London",
				"brief": "Loading bay locked after 19:00.",
				"cameras": ["cam-gate-1", "cam-yard-2"],
				"site_policies": ["No foot traffic in yard after 20:00"],
				"critical_assets": ["Copper store"],
				"restricted_zones": ["Loading bay"],
				"high_value_zones": ["Main vault"],
				"known_benign_patterns": ["Waste truck Tuesdays 03:00-03:30"],
				"authorized_contractors": [{"name": "Sam Patel", "company": "NorthGrid HVAC"}],
				"keyholders": [
					{
						"name": "Alex Morgan",
						"phone": "+447700900123",
						"role": "primary_keyholder",
						"priority": 1,
						"notify_on": ["alert", "review"],
						"channels": ["phone", "sms"],
						"email": "alex@harbor.example",
						"notes": "Confirm site passphrase"
					}
				],
				"response_policy": {"after_hours_people": "escalate", "loiter_minutes": 3},
				"temporary_notes": ["Scaffolding on north wall until Friday"],
				"webhook_url": "https://arc.harbor.example/novin/cases",
				"webhook_verified": true,
				"destinations": [{"url": "https://arc.harbor.example/novin/cases", "kind": "json", "live": true}],
				"needs_context": false,
				"updated_at": "2026-12-02T18:00:00Z"
			}`))

		case r.Method == http.MethodGet && rawPath == "/api/v1/sites/site%2Fwest":
			_, _ = w.Write([]byte(`{
				"site_id": "site/west",
				"brand_id": "harbor",
				"site_name": "London Logistics Hub",
				"expected_hours": "Mon-Fri 07:00-19:00",
				"keyholders": [
					{
						"name": "Alex Morgan",
						"phone": "+447700900123",
						"role": "primary_keyholder",
						"priority": 1,
						"notify_on": ["alert"],
						"channels": ["phone"]
					}
				],
				"response_policy": {"after_hours_people": "escalate"},
				"webhook_url": "https://arc.harbor.example/novin/cases",
				"webhook_verified": true,
				"needs_context": false
			}`))

		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/ingest":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			postBody = body
			mu.Unlock()
			_, _ = w.Write([]byte(`{
				"status": "completed",
				"job_id": "job_alarm_1",
				"event_id": "evt_alarm_1",
				"brand_id": "harbor",
				"site_id": "site/west",
				"camera_id": "cam-gate-1",
				"response": {"action": "alert", "threat_level": "high", "confidence": 0.94, "summary": "Forced entry at loading bay"},
				"reasoning": {"decision_basis": "after_hours_intrusion", "explanation": "Person crossed locked perimeter gate after 19:00."},
				"escalation": {
					"required": true,
					"recommended_action": "escalate_keyholder",
					"callback_url": "https://arc.harbor.example/callbacks/evt-alarm-1",
					"keyholders": [
						{
							"name": "Alex Morgan",
							"phone": "+447700900123",
							"role": "primary_keyholder",
							"priority": 1,
							"notify_on": ["alert", "review"],
							"channels": ["phone", "sms"]
						}
					]
				}
			}`))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientOptions{
		BaseURL:           srv.URL,
		APIKey:            "nvn_test_sites_key",
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	ctx := context.Background()

	kh := KeyholderContact{
		Name:     "Alex Morgan",
		Phone:    "+447700900123",
		Role:     "primary_keyholder",
		Priority: 1,
		NotifyOn: []string{"alert", "review"},
		Channels: []string{"phone", "sms"},
		Email:    "alex@harbor.example",
		Notes:    "Confirm site passphrase",
	}

	upserted, err := client.UpsertSite(ctx, "site/west", SiteContextRequest{
		SiteName:            "London Logistics Hub",
		SiteType:            "warehouse",
		ExpectedHours:       "Mon-Fri 07:00-19:00",
		Timezone:            "Europe/London",
		Brief:               "Loading bay locked after 19:00.",
		Cameras:             []string{"cam-gate-1", "cam-yard-2"},
		SitePolicies:        []string{"No foot traffic in yard after 20:00"},
		CriticalAssets:      []string{"Copper store"},
		RestrictedZones:     []string{"Loading bay"},
		HighValueZones:      []string{"Main vault"},
		KnownBenignPatterns: []string{"Waste truck Tuesdays 03:00-03:30"},
		AuthorizedContractors: []map[string]any{
			{"name": "Sam Patel", "company": "NorthGrid HVAC"},
		},
		Keyholders:     []KeyholderContact{kh},
		ResponsePolicy: map[string]any{"after_hours_people": "escalate", "loiter_minutes": 3},
		TemporaryNotes: []string{"Scaffolding on north wall until Friday"},
		WebhookURL:     "https://arc.harbor.example/novin/cases",
		Destinations: []SiteDestination{
			{
				URL:        "https://arc.harbor.example/novin/cases",
				Kind:       "json",
				AuthHeader: "Authorization",
				AuthValue:  "Bearer dest-token",
				Live:       BoolPtr(true),
			},
		},
	}, "idem-site-upsert")
	if err != nil {
		t.Fatalf("UpsertSite failed: %v", err)
	}
	if upserted.SiteID != "site/west" || upserted.SiteName != "London Logistics Hub" || upserted.ExpectedHours != "Mon-Fri 07:00-19:00" {
		t.Fatalf("unexpected UpsertSite response: %+v", upserted)
	}
	if !upserted.WebhookVerified || len(upserted.Keyholders) != 1 || upserted.Keyholders[0].Phone != "+447700900123" {
		t.Fatalf("unexpected UpsertSite keyholders/webhook: %+v", upserted)
	}

	fetched, err := client.GetSite(ctx, "site/west")
	if err != nil {
		t.Fatalf("GetSite failed: %v", err)
	}
	if fetched.SiteID != "site/west" || fetched.WebhookURL != "https://arc.harbor.example/novin/cases" || len(fetched.Keyholders) != 1 {
		t.Fatalf("unexpected GetSite response: %+v", fetched)
	}

	ing, err := client.Ingest(ctx, IngestEventRequest{
		BrandID:       "harbor",
		Site:          &SitePlacement{SiteID: "site/west", CameraID: "cam-gate-1", Zone: "loading-bay"},
		ExternalRef:   "arc-alarm-42",
		MediaRefs:     []string{"mref_1"},
		SourceSystem:  "arc-vms",
		IntegrationID: "arc-connector-01",
		Alarm: &AlarmContext{
			AlarmCode:   "BA",
			EventType:   "perimeter_intrusion",
			Zone:        "Loading Bay West",
			PanelID:     "panel-01",
			ArmedState:  "armed",
			Priority:    "high",
			TriggeredAt: "2026-12-02T22:15:00Z",
		},
		Keyholders:  []KeyholderContact{kh},
		CallbackURL: "https://arc.harbor.example/callbacks/evt-alarm-1",
		DeliverTo:   []string{"https://arc.harbor.example/backup-sink"},
		UpstreamObservations: map[string]any{
			"summary":          "Person detected near roller door",
			"upstream_verdict": "motion_person",
		},
		Hints: map[string]any{
			"suspected_threat_class":    "intrusion",
			"operator_confidence_floor": 0.75,
		},
	})
	if err != nil {
		t.Fatalf("Ingest with alarm/keyholders failed: %v", err)
	}
	if ing.Escalation == nil || !ing.Escalation.Required || ing.Escalation.RecommendedAction != "escalate_keyholder" {
		t.Fatalf("expected parsed Escalation on IngestJobResponse, got %+v", ing.Escalation)
	}
	if ing.Escalation.CallbackURL != "https://arc.harbor.example/callbacks/evt-alarm-1" {
		t.Fatalf("unexpected Escalation.CallbackURL: %q", ing.Escalation.CallbackURL)
	}
	if len(ing.Escalation.Keyholders) != 1 || ing.Escalation.Keyholders[0].Name != "Alex Morgan" || ing.Escalation.Keyholders[0].Phone != "+447700900123" {
		t.Fatalf("unexpected Escalation.Keyholders: %+v", ing.Escalation.Keyholders)
	}
	if ing.Reasoning["decision_basis"] != "after_hours_intrusion" {
		t.Fatalf("unexpected Reasoning: %+v", ing.Reasoning)
	}

	mu.Lock()
	defer mu.Unlock()
	if putIdemKey != "idem-site-upsert" {
		t.Fatalf("expected Idempotency-Key=idem-site-upsert, got %q", putIdemKey)
	}
	if putBody["expected_hours"] != "Mon-Fri 07:00-19:00" || putBody["webhook_url"] != "https://arc.harbor.example/novin/cases" {
		t.Fatalf("unexpected PUT body: %+v", putBody)
	}
	alarmMap, _ := postBody["alarm"].(map[string]any)
	if alarmMap["alarm_code"] != "BA" || postBody["callback_url"] != "https://arc.harbor.example/callbacks/evt-alarm-1" {
		t.Fatalf("unexpected POST /api/v1/ingest body: %+v", postBody)
	}

	// Blank site_id must be rejected locally without hitting the network.
	if _, err := client.GetSite(ctx, "   "); err == nil {
		t.Fatalf("expected GetSite to reject blank site_id")
	}
	if _, err := client.UpsertSite(ctx, "", SiteContextRequest{SiteName: "Blank"}); err == nil {
		t.Fatalf("expected UpsertSite to reject blank site_id")
	}
}

func TestRetryWithStableIdempotencyKeyAndRetryAfter(t *testing.T) {
	var attempts atomic.Int32
	var mu sync.Mutex
	var idemKeys []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		mu.Lock()
		idemKeys = append(idemKeys, r.Header.Get("Idempotency-Key"))
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/incidents" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"detail":[{"loc":["query","brand_id"],"msg":"field required"}]}`))
			return
		}
		if n == 1 {
			w.Header().Set("Retry-After", "0.02")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"detail":"rate limited"}`))
			return
		}
		if n == 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"detail":"temporarily unavailable"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"job_id":"job_retry_ok","status":"completed"}`))
	}))
	defer srv.Close()

	client, err := NewClient(ClientOptions{
		BaseURL:           srv.URL,
		APIKey:            "nvn_test_retry",
		AllowInsecureHTTP: true,
		MaxRetries:        3,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	res, err := client.Ingest(context.Background(), IngestEventRequest{BrandID: "harbor"})
	if err != nil || res.JobID != "job_retry_ok" {
		t.Fatalf("expected retry success, got res=%+v err=%v", res, err)
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts.Load())
	}
	if idemKeys[0] == "" || idemKeys[0] != idemKeys[1] || idemKeys[1] != idemKeys[2] {
		t.Fatalf("expected identical non-empty Idempotency-Key across retries, got %v", idemKeys)
	}

	// Non-retryable 422 must fail immediately without retry and parse structured validation detail array.
	before := attempts.Load()
	_, err = client.ListIncidents(context.Background(), "", 10)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnprocessableEntity || apiErr.ErrorCode != "validation_error" {
		t.Fatalf("expected 422 validation_error, got %v", err)
	}
	if attempts.Load()-before != 1 {
		t.Fatalf("expected 0 retries on 422, got %d requests", attempts.Load()-before)
	}
}

func TestUploadMediaBytesZeroAuthorizationLeakExternalAndRelative(t *testing.T) {
	var extAuthHeader string
	var extBody []byte
	var extCT string
	externalR2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		extAuthHeader = r.Header.Get("Authorization")
		extCT = r.Header.Get("Content-Type")
		extBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer externalR2.Close()

	var relAuthHeader string
	var relBody []byte
	useRelative := false
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/media/upload-url":
			if r.Header.Get("Authorization") != "Bearer nvn_test_upload" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			u := externalR2.URL + "/bucket/frame.jpg"
			if useRelative {
				u = "/api/v1/media/uploads/signed_tok_123"
			}
			// Deliberately include an Authorization header in headers map to verify SDK strips it.
			_, _ = fmt.Fprintf(w, `{"media_ref":"mref_u1","upload_url":%q,"method":"PUT","headers":{"Content-Type":"image/jpeg","Authorization":"Bearer must-be-stripped","X-Custom":"ok"},"content_type":"image/jpeg","max_bytes":10485760,"expires_at":"2030-01-01T00:00:00Z"}`, u)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/media/uploads/signed_tok_123":
			relAuthHeader = r.Header.Get("Authorization")
			relBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apiSrv.Close()

	client, err := NewClient(ClientOptions{
		BaseURL:           apiSrv.URL,
		APIKey:            "nvn_test_upload",
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	payload := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9}
	intent, err := client.UploadMediaBytes(context.Background(), payload, "image/jpeg")
	if err != nil || intent.MediaRef != "mref_u1" {
		t.Fatalf("external UploadMediaBytes failed: %+v err=%v", intent, err)
	}
	if extAuthHeader != "" {
		t.Fatalf("external presigned PUT leaked Authorization header: %q", extAuthHeader)
	}
	if extCT != "image/jpeg" || !bytes.Equal(extBody, payload) {
		t.Fatalf("external PUT content mismatch: ct=%q len=%d", extCT, len(extBody))
	}

	useRelative = true
	intent, err = client.UploadMediaBytes(context.Background(), payload, "image/jpeg")
	if err != nil || intent.MediaRef != "mref_u1" {
		t.Fatalf("relative UploadMediaBytes failed: %+v err=%v", intent, err)
	}
	if relAuthHeader != "" {
		t.Fatalf("relative presigned PUT must not send Authorization header: %q", relAuthHeader)
	}
	if !bytes.Equal(relBody, payload) {
		t.Fatalf("relative PUT body mismatch")
	}
}

// =========================================================================
// 4. Local Zero-Credential & UI Cap Validation (Zero Network I/O)
// =========================================================================

func TestLocalCameraCredentialRefusalBeforeNetwork(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client, err := NewClient(ClientOptions{
		BaseURL:           srv.URL,
		APIKey:            "nvn_test_cred",
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	badCameras := []CameraMetadata{
		{CameraID: "cam-1", Name: "rtsp://admin:pass@192.168.1.10/stream1"},
		{CameraID: "cam-2", Zone: "rtmp://10.0.0.5/live"},
		{CameraID: "cam-3", Name: "https://nvr.local/cam/3"},
		{CameraID: "cam-4", Status: "password=supersecret"},
		{CameraID: "cam-5", Capabilities: []string{"user:pass@10.0.0.2"}},
	}
	for _, cam := range badCameras {
		if _, err := client.RegisterProviderTyped(context.Background(), RegisterProviderRequest{
			SiteID:  "site-1",
			Cameras: []CameraMetadata{cam},
		}); err == nil {
			t.Fatalf("expected RegisterProviderTyped to reject camera %+v", cam)
		}
		if _, err := client.NewCameraBridge(CameraBridgeOptions{
			SiteID:  "site-1",
			Cameras: []CameraMetadata{cam},
		}); err == nil {
			t.Fatalf("expected NewCameraBridge to reject camera %+v", cam)
		}
	}

	// Map-based payload with forbidden key must also be rejected locally.
	if _, err := client.RegisterProvider(context.Background(), map[string]any{
		"site_id": "site-1",
		"cameras": []map[string]any{{"camera_id": "cam-1", "rtsp_url": "rtsp://10.0.0.1/live"}},
	}); err == nil {
		t.Fatalf("expected map RegisterProvider to reject rtsp_url key")
	}

	// UI capabilities outside 1..4 or human-only actions rejected locally.
	if _, err := client.SetUICapabilitiesTyped(context.Background(), UICapabilitiesRequest{
		Enabled:            true,
		Actions:            []string{"open_cameras"},
		MaxCamerasOnScreen: 5,
	}); err == nil {
		t.Fatalf("expected SetUICapabilitiesTyped to reject max_cameras_on_screen=5")
	}
	if _, err := client.SetUICapabilitiesTyped(context.Background(), UICapabilitiesRequest{
		Enabled:            true,
		Actions:            []string{"resolve_alarm"},
		MaxCamerasOnScreen: 2,
	}); err == nil {
		t.Fatalf("expected SetUICapabilitiesTyped to reject human-only action")
	}

	if hits.Load() != 0 {
		t.Fatalf("validation failures must not hit the network; hits=%d", hits.Load())
	}
}

// =========================================================================
// 5. Resumable 24/7 SSE Client
// =========================================================================

func TestSSEReaderFlushesTrailingEventWithoutBlankLineAtEOF(t *testing.T) {
	raw := ": keepalive\n\nretry: 1200\nid: ev_eof_1\nevent: verdict.updated\ndata: {\"line\":1}\ndata: {\"line\":2}"
	var events []SSEEvent
	if err := ParseSSEStream(context.Background(), strings.NewReader(raw), func(ev SSEEvent) error {
		events = append(events, ev)
		return nil
	}); err != nil {
		t.Fatalf("ParseSSEStream failed: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 flushed EOF event, got %d", len(events))
	}
	if events[0].ID != "ev_eof_1" || events[0].Event != "verdict.updated" || events[0].RetryMs != 1200 {
		t.Fatalf("unexpected EOF event metadata: %+v", events[0])
	}
	if events[0].RawData != "{\"line\":1}\n{\"line\":2}" {
		t.Fatalf("unexpected multi-line data: %q", events[0].RawData)
	}
}

func TestSubscribeIncidentsLastEventIDResumeAndBackoff(t *testing.T) {
	var attempt atomic.Int32
	var mu sync.Mutex
	var lastEventIDs []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempt.Add(1)
		mu.Lock()
		lastEventIDs = append(lastEventIDs, r.Header.Get("Last-Event-ID"))
		mu.Unlock()

		switch n {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"detail":"booting"}`))
		case 2:
			w.Header().Set("Retry-After", "0.02")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"detail":"busy"}`))
		case 3:
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: ready\ndata: {\"ok\":true}\n\nid: ev_1\nevent: verdict.initial\ndata: {\"seq\":1}"))
			// Close immediately without trailing blank line to test EOF flush + reconnect.
		default:
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("id: ev_2\nevent: verdict.updated\ndata: {\"seq\":2}\n\n"))
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientOptions{
		BaseURL:           srv.URL,
		APIKey:            "nvn_test_sse",
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	var received []SSEEvent
	err = client.SubscribeIncidents(context.Background(), StreamOptions{
		SiteID:             "site-1",
		Events:             []string{"verdict.initial", "verdict.updated"},
		MaxEvents:          2,
		Reconnect:          true,
		MaxReconnects:      -1,
		ReconnectBaseDelay: 10 * time.Millisecond,
		ReconnectMaxDelay:  50 * time.Millisecond,
	}, func(ev SSEEvent) error {
		received = append(received, ev)
		return nil
	})
	if err != nil {
		t.Fatalf("SubscribeIncidents failed: %v", err)
	}
	if len(received) != 3 { // ready + ev_1 + ev_2
		t.Fatalf("expected 3 events (ready, ev_1, ev_2), got %d: %+v", len(received), received)
	}
	if received[1].ID != "ev_1" || received[2].ID != "ev_2" {
		t.Fatalf("unexpected event IDs: %+v", received)
	}
	if len(lastEventIDs) < 4 || lastEventIDs[3] != "ev_1" {
		t.Fatalf("expected reconnect to send Last-Event-ID=ev_1, got %v", lastEventIDs)
	}
}

func TestSubscribeIncidentsFailFastOnAuthAndClientErrors(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity} {
		t.Run(fmt.Sprintf("status_%d", code), func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(code)
				_, _ = w.Write([]byte(`{"detail":"fatal"}`))
			}))
			defer srv.Close()

			client, _ := NewClient(ClientOptions{BaseURL: srv.URL, APIKey: "nvn_test_ff", AllowInsecureHTTP: true})
			err := client.SubscribeIncidents(context.Background(), StreamOptions{
				Reconnect:          true,
				MaxReconnects:      -1,
				ReconnectBaseDelay: 5 * time.Millisecond,
			}, nil)
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != code {
				t.Fatalf("expected APIError(%d), got %v", code, err)
			}
			if hits.Load() != 1 {
				t.Fatalf("expected fail-fast (1 attempt), got %d", hits.Load())
			}
		})
	}
}

// =========================================================================
// 6. Turnkey Self-Healing CameraBridge
// =========================================================================

func TestCameraBridgeEndToEndToolUploadUIDirectivesAndVerdicts(t *testing.T) {
	var presignedAuth string
	var presignedBytes []byte
	presignedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		presignedAuth = r.Header.Get("Authorization")
		presignedBytes, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer presignedSrv.Close()

	var mu sync.Mutex
	var registered bool
	var uiSet bool
	toolResults := map[string]map[string]any{}
	var bridge *CameraBridge

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/integrations/provider":
			mu.Lock()
			registered = true
			mu.Unlock()
			_, _ = w.Write([]byte(`{"provider":{"site_id":"site-arc","online":true},"supported_tools":["camera.list","camera.still","camera.ptz"]}`))

		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/integrations/capabilities":
			mu.Lock()
			uiSet = true
			mu.Unlock()
			_, _ = w.Write([]byte(`{"capabilities":{"enabled":true,"max_cameras_on_screen":4},"allowed_actions":["open_cameras"]}`))

		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/integrations/provider/heartbeat":
			_, _ = w.Write([]byte(`{"ok":true,"provider":{"site_id":"site-arc","online":true}}`))

		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/integrations/tool-results/"):
			callID := strings.TrimPrefix(r.URL.Path, "/api/v1/integrations/tool-results/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			toolResults[callID] = body
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"ok":true,"accepted":true,"call_id":%q,"status":"ok"}`, callID)

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/incidents/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)

			frames := []string{
				// 1. Valid camera.still tool request with external presigned PUT URL
				fmt.Sprintf("id: ev_1\nevent: tool.request\ndata: {\"call_id\":\"tc_still_1\",\"tool\":\"camera.still\",\"camera_id\":\"cam-1\",\"deadline_ms\":5000,\"upload_url\":\"%s/still.jpg\",\"upload_headers\":{\"Content-Type\":\"image/jpeg\"},\"media_ref\":\"mref_still_1\"}\n\n", presignedSrv.URL),
				// 2. Valid camera.list tool request
				"id: ev_2\nevent: tool.request\ndata: {\"call_id\":\"tc_list_1\",\"tool\":\"camera.list\",\"deadline_ms\":5000}\n\n",
				// 3. Valid camera.ptz tool request
				"id: ev_3\nevent: tool.request\ndata: {\"call_id\":\"tc_ptz_1\",\"tool\":\"camera.ptz\",\"camera_id\":\"cam-1\",\"args\":{\"preset\":\"gate\"},\"deadline_ms\":5000}\n\n",
				// 4. Valid UI directive (2 cameras <= 4)
				"id: ev_4\nevent: ui.directive\ndata: {\"directive_id\":\"d1\",\"action\":\"open_cameras\",\"camera_ids\":[\"cam-1\",\"cam-2\"]}\n\n",
				// 5. Invalid UI directive (5 cameras > 4) — must be dropped!
				"id: ev_5\nevent: ui.directive\ndata: {\"directive_id\":\"d2\",\"action\":\"open_cameras\",\"camera_ids\":[\"c1\",\"c2\",\"c3\",\"c4\",\"c5\"]}\n\n",
				// 6. Invalid human-only UI directive — must be dropped!
				"id: ev_6\nevent: ui.directive\ndata: {\"directive_id\":\"d3\",\"action\":\"resolve_alarm\",\"camera_ids\":[\"cam-1\"]}\n\n",
				// 7. Verdict update
				"id: ev_7\nevent: verdict.updated\ndata: {\"event\":{\"event_id\":\"evt-9\"},\"response\":{\"action\":\"alert\"}}\n\n",
			}
			for _, f := range frames {
				_, _ = w.Write([]byte(f))
				if flusher != nil {
					flusher.Flush()
				}
			}
			// Keep connection open until client cancels after receiving verdict.updated.
			<-r.Context().Done()
		}
	}))
	defer apiSrv.Close()

	client, err := NewClient(ClientOptions{
		BaseURL:           apiSrv.URL,
		APIKey:            "nvn_test_bridge",
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	jpegBytes := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x01, 0x02, 0xFF, 0xD9}
	var gotDirectives []UIDirectivePayload
	var gotVerdicts []SSEEvent

	bridge, err = client.NewCameraBridge(CameraBridgeOptions{
		SiteID:        "site-arc",
		IntegrationID: "arc-connector-01",
		Cameras: []CameraMetadata{
			{CameraID: "cam-1", Name: "North Gate", SiteID: "site-arc", HasRTSP: BoolPtr(true), HasPTZ: BoolPtr(true)},
		},
		UICapabilities: &UICapabilitiesRequest{
			Enabled:            true,
			Actions:            []string{"open_cameras", "show_suggestion"},
			MaxCamerasOnScreen: 4,
		},
		HeartbeatInterval: 25 * time.Millisecond,
		OnCaptureStill: func(ctx context.Context, req ToolRequestPayload) (*ToolCaptureResult, error) {
			return &ToolCaptureResult{Bytes: jpegBytes, ContentType: "image/jpeg"}, nil
		},
		OnPTZ: func(ctx context.Context, req ToolRequestPayload) (map[string]any, error) {
			return map[string]any{"moved": true, "preset": req.Args["preset"]}, nil
		},
		OnUIDirective: func(ctx context.Context, directive UIDirectivePayload) error {
			mu.Lock()
			gotDirectives = append(gotDirectives, directive)
			mu.Unlock()
			return nil
		},
		OnVerdict: func(ctx context.Context, ev SSEEvent) error {
			mu.Lock()
			gotVerdicts = append(gotVerdicts, ev)
			mu.Unlock()
			bridge.Stop()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewCameraBridge failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	runErr := bridge.Run(ctx)
	if runErr != nil && !errors.Is(runErr, context.Canceled) {
		t.Fatalf("CameraBridge.Run returned unexpected error: %v", runErr)
	}

	mu.Lock()
	defer mu.Unlock()
	if !registered || !uiSet {
		t.Fatalf("expected provider and UI capabilities registered: registered=%v uiSet=%v", registered, uiSet)
	}
	if presignedAuth != "" {
		t.Fatalf("presigned PUT from CameraBridge leaked Authorization: %q", presignedAuth)
	}
	if !bytes.Equal(presignedBytes, jpegBytes) {
		t.Fatalf("presigned JPEG bytes mismatch")
	}
	if res := toolResults["tc_still_1"]; res["status"] != "ok" || res["media_ref"] != "mref_still_1" {
		t.Fatalf("unexpected tc_still_1 result: %+v", res)
	}
	if res := toolResults["tc_list_1"]; res["status"] != "ok" {
		t.Fatalf("unexpected tc_list_1 result: %+v", res)
	}
	if res := toolResults["tc_ptz_1"]; res["status"] != "ok" {
		t.Fatalf("unexpected tc_ptz_1 result: %+v", res)
	}
	if len(gotDirectives) != 1 || gotDirectives[0].DirectiveID != "d1" {
		t.Fatalf("expected only valid directive d1 to reach callback, got %+v", gotDirectives)
	}
	if len(gotVerdicts) != 1 || gotVerdicts[0].Event != "verdict.updated" {
		t.Fatalf("expected verdict.updated callback, got %+v", gotVerdicts)
	}
}

func TestCameraBridgeToolTimeoutAndErrorFallback(t *testing.T) {
	var mu sync.Mutex
	results := map[string]map[string]any{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/integrations/tool-results/") {
			callID := strings.TrimPrefix(r.URL.Path, "/api/v1/integrations/tool-results/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			results[callID] = body
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"call_id":"` + callID + `"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client, _ := NewClient(ClientOptions{BaseURL: srv.URL, APIKey: "nvn_test_err", AllowInsecureHTTP: true})
	bridge, err := client.NewCameraBridge(CameraBridgeOptions{
		SiteID:  "site-1",
		Cameras: []CameraMetadata{{CameraID: "cam-1"}},
		OnCaptureStill: func(ctx context.Context, req ToolRequestPayload) (*ToolCaptureResult, error) {
			if req.CallID == "tc_slow" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return nil, errors.New("camera offline: Authorization: Bearer nvn_live_secret_xyz")
		},
	})
	if err != nil {
		t.Fatalf("NewCameraBridge failed: %v", err)
	}

	// 1. Timeout exceeds deadline_ms -> status="error", error_code="timeout"
	if err := bridge.HandleToolRequest(context.Background(), ToolRequestPayload{
		CallID:     "tc_slow",
		Tool:       "camera.still",
		DeadlineMs: 40,
	}); err != nil {
		t.Fatalf("HandleToolRequest(tc_slow) failed: %v", err)
	}

	// 2. Handler error -> status="error", error_code="camera_error", Bearer redacted
	if err := bridge.HandleToolRequest(context.Background(), ToolRequestPayload{
		CallID:     "tc_fail",
		Tool:       "camera.still",
		DeadlineMs: 1000,
	}); err != nil {
		t.Fatalf("HandleToolRequest(tc_fail) failed: %v", err)
	}

	// 3. Missing clip handler -> status="error", error_code="unsupported_tool"
	if err := bridge.HandleToolRequest(context.Background(), ToolRequestPayload{
		CallID:     "tc_clip",
		Tool:       "camera.clip",
		DeadlineMs: 1000,
	}); err != nil {
		t.Fatalf("HandleToolRequest(tc_clip) failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if results["tc_slow"]["status"] != "error" || results["tc_slow"]["error_code"] != "timeout" {
		t.Fatalf("expected timeout error result, got %+v", results["tc_slow"])
	}
	if results["tc_fail"]["status"] != "error" || results["tc_fail"]["error_code"] != "camera_error" {
		t.Fatalf("expected camera_error result, got %+v", results["tc_fail"])
	}
	errMsg, _ := results["tc_fail"]["error_message"].(string)
	if strings.Contains(errMsg, "nvn_live_secret_xyz") {
		t.Fatalf("Bearer token leaked in tool error_message: %q", errMsg)
	}
	if results["tc_clip"]["status"] != "error" || results["tc_clip"]["error_code"] != "unsupported_tool" {
		t.Fatalf("expected unsupported_tool result, got %+v", results["tc_clip"])
	}
}

func TestCameraBridgeHeartbeat404SelfHealingReRegistration(t *testing.T) {
	var registerCount atomic.Int32
	var uiCapCount atomic.Int32
	var heartbeatCount atomic.Int32
	healedCh := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/integrations/provider":
			registerCount.Add(1)
			_, _ = w.Write([]byte(`{"provider":{"site_id":"site-heal","online":true},"supported_tools":["camera.list"]}`))

		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/integrations/capabilities":
			uiCapCount.Add(1)
			_, _ = w.Write([]byte(`{"capabilities":{"enabled":true,"max_cameras_on_screen":4},"allowed_actions":["open_cameras"]}`))

		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/integrations/provider/heartbeat":
			hb := heartbeatCount.Add(1)
			if hb == 1 {
				// Simulate provider TTL eviction after extended ISP outage!
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"detail":"provider registration not found","error_code":"not_found"}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true,"provider":{"site_id":"site-heal","online":true}}`))
			if registerCount.Load() >= 2 && uiCapCount.Load() >= 2 {
				select {
				case healedCh <- struct{}{}:
				default:
				}
			}

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/incidents/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			_, _ = w.Write([]byte("event: ready\ndata: {\"ok\":true}\n\n"))
			if flusher != nil {
				flusher.Flush()
			}
			<-r.Context().Done()
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientOptions{
		BaseURL:           srv.URL,
		APIKey:            "nvn_test_heal",
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	var bridgeErrors atomic.Int32
	bridge, err := client.NewCameraBridge(CameraBridgeOptions{
		SiteID:            "site-heal",
		IntegrationID:     "arc-connector-heal",
		Cameras:           []CameraMetadata{{CameraID: "cam-1", Name: "Entrance", SiteID: "site-heal"}},
		HeartbeatInterval: 20 * time.Millisecond,
		UICapabilities: &UICapabilitiesRequest{
			Enabled:            true,
			Actions:            []string{"open_cameras"},
			MaxCamerasOnScreen: 4,
		},
		OnError: func(err error) {
			bridgeErrors.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewCameraBridge failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- bridge.Run(ctx)
	}()

	select {
	case <-healedCh:
		bridge.Stop()
	case <-ctx.Done():
		t.Fatalf("timed out waiting for heartbeat 404 self-healing (reg=%d ui=%d hb=%d)",
			registerCount.Load(), uiCapCount.Load(), heartbeatCount.Load())
	}

	runErr := <-done
	if runErr != nil && !errors.Is(runErr, context.Canceled) {
		t.Fatalf("bridge.Run exited with unexpected error: %v", runErr)
	}
	if registerCount.Load() < 2 {
		t.Fatalf("expected automatic re-registration on heartbeat 404; registerCount=%d", registerCount.Load())
	}
	if uiCapCount.Load() < 2 {
		t.Fatalf("expected automatic UI capability re-registration on heartbeat 404; uiCapCount=%d", uiCapCount.Load())
	}
	if heartbeatCount.Load() < 2 {
		t.Fatalf("expected heartbeat loop to continue after self-healing; heartbeatCount=%d", heartbeatCount.Load())
	}
	if bridgeErrors.Load() != 0 {
		t.Fatalf("expected zero unhandled bridge errors during self-healing, got %d", bridgeErrors.Load())
	}
}

// =========================================================================
// 7. Live Origin/Main Round-Trip Smoke Test (Skips Cleanly When Unset)
// =========================================================================

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func TestLiveOriginMainRoundTrip_WhenConfigured(t *testing.T) {
	baseURL := firstEnv("NOVIN_LIVE_TEST_URL", "NOVIN_LIVE_ROUNDTRIP_URL")
	if baseURL == "" {
		t.Skip("skipping live origin/main round-trip test (NOVIN_LIVE_TEST_URL / NOVIN_LIVE_ROUNDTRIP_URL not set)")
	}
	apiKey := firstEnv("NOVIN_LIVE_TEST_KEY", "NOVIN_LIVE_ROUNDTRIP_KEY")
	siteID := firstEnv("NOVIN_LIVE_TEST_SITE_ID", "NOVIN_LIVE_ROUNDTRIP_SITE")
	cameraID := firstEnv("NOVIN_LIVE_TEST_CAMERA_ID")
	if cameraID == "" {
		cameraID = "cam-live-1"
	}
	brandID := firstEnv("NOVIN_LIVE_TEST_BRAND", "NOVIN_LIVE_ROUNDTRIP_BRAND")
	if apiKey == "" || siteID == "" {
		t.Fatalf("NOVIN_LIVE_TEST_KEY and NOVIN_LIVE_TEST_SITE_ID must be set when %s is configured", baseURL)
	}

	allowHTTP := strings.HasPrefix(strings.ToLower(baseURL), "http://")
	client, err := NewClient(ClientOptions{
		BaseURL:           baseURL,
		APIKey:            apiKey,
		AllowInsecureHTTP: allowHTTP,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Health
	health, err := client.HealthStatus(ctx)
	if err != nil || strings.TrimSpace(health.Status) == "" {
		t.Fatalf("HealthStatus failed: health=%+v err=%v", health, err)
	}

	// 2. Presigned media upload (minimal valid JPEG SOI/EOI)
	jpegBytes := []byte{
		0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00,
		0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xFF, 0xD9,
	}
	upload, err := client.UploadMediaBytes(ctx, jpegBytes, "image/jpeg")
	if err != nil || strings.TrimSpace(upload.MediaRef) == "" {
		t.Fatalf("UploadMediaBytes failed: upload=%+v err=%v", upload, err)
	}

	// 3. Optional Ingest + Steer when brand_id is configured
	if brandID != "" {
		ing, err := client.Ingest(ctx, IngestEventRequest{
			BrandID:      brandID,
			Site:         &SitePlacement{SiteID: siteID, CameraID: cameraID},
			ExternalRef:  "go-live-" + newUUIDv4()[:8],
			MediaRefs:    []string{upload.MediaRef},
			SourceSystem: "go-sdk-live-test",
		})
		if err != nil || strings.TrimSpace(ing.JobID) == "" {
			t.Fatalf("Ingest failed: ing=%+v err=%v", ing, err)
		}
		steer, err := client.Steer(ctx, ing.JobID, SteerIncidentRequest{
			Message:   "Go SDK live smoke check",
			Actor:     "sdk-ci",
			CameraIDs: []string{cameraID},
		})
		if err != nil || !steer.Accepted {
			t.Fatalf("Steer failed: steer=%+v err=%v", steer, err)
		}
	}

	// 4. Provider registration + Heartbeat + UI Capabilities
	integrationID := "go-live-" + newUUIDv4()[:12]
	if _, err := client.RegisterProviderTyped(ctx, RegisterProviderRequest{
		SiteID:        siteID,
		IntegrationID: integrationID,
		Capabilities:  []string{"camera.list", "camera.still"},
		Cameras: []CameraMetadata{
			{CameraID: cameraID, Name: "Live Go Test Camera", SiteID: siteID, Zone: "zone-a", HasRTSP: BoolPtr(true), HasPTZ: BoolPtr(false)},
		},
		HeartbeatTTLSec: 60,
	}); err != nil {
		t.Fatalf("RegisterProviderTyped failed: %v", err)
	}
	if _, err := client.HeartbeatProviderTyped(ctx, ProviderHeartbeatRequest{
		SiteID:        siteID,
		IntegrationID: integrationID,
	}); err != nil {
		t.Fatalf("HeartbeatProviderTyped failed: %v", err)
	}
	if _, err := client.SetUICapabilitiesTyped(ctx, UICapabilitiesRequest{
		IntegrationID:      integrationID,
		Enabled:            true,
		Actions:            []string{"open_cameras", "show_suggestion"},
		MaxCamerasOnScreen: 4,
	}); err != nil {
		t.Fatalf("SetUICapabilitiesTyped failed: %v", err)
	}

	// 5. CameraBridge SSE round-trip smoke
	bridge, err := client.NewCameraBridge(CameraBridgeOptions{
		SiteID:        siteID,
		IntegrationID: integrationID,
		Cameras:       []CameraMetadata{{CameraID: cameraID, Name: "Live Go Test Camera", SiteID: siteID}},
		OnCaptureStill: func(ctx context.Context, req ToolRequestPayload) (*ToolCaptureResult, error) {
			return &ToolCaptureResult{Bytes: jpegBytes, ContentType: "image/jpeg"}, nil
		},
		OnUIDirective: func(ctx context.Context, directive UIDirectivePayload) error { return nil },
		OnVerdict:     func(ctx context.Context, ev SSEEvent) error { return nil },
	})
	if err != nil {
		t.Fatalf("NewCameraBridge failed: %v", err)
	}

	sseCtx, sseCancel := context.WithTimeout(ctx, 4*time.Second)
	defer sseCancel()
	sawAny := false
	_ = client.SubscribeIncidents(sseCtx, StreamOptions{
		SiteID:        siteID,
		IntegrationID: integrationID,
		MaxEvents:     1,
		KeepaliveSec:  1.0,
		Reconnect:     false,
	}, func(ev SSEEvent) error {
		sawAny = true
		_, _ = bridge.HandleEvent(sseCtx, ev)
		sseCancel()
		return nil
	})
	if !sawAny && sseCtx.Err() == nil {
		t.Fatalf("expected SSE stream to emit an event or time out cleanly")
	}

	// 6. Webhook sign & verify round-trip
	sampleBody := []byte(fmt.Sprintf(`{"event":{"event_id":"evt-live","site_id":%q,"camera_id":%q},"response":{"action":"alert"}}`, siteID, cameraID))
	whSecret := "whsec_live_go_roundtrip"
	whHdrs, err := BuildWebhookHeaders(BuildWebhookHeadersOptions{
		RawBody:    sampleBody,
		Secret:     whSecret,
		EventType:  "verdict.ready",
		DeliveryID: "deliv-go-" + newUUIDv4()[:8],
		SiteID:     siteID,
		CameraID:   cameraID,
	})
	if err != nil {
		t.Fatalf("BuildWebhookHeaders failed: %v", err)
	}
	verified := VerifyWebhook(sampleBody, whHdrs, []string{whSecret}, nil)
	if !verified.OK || verified.Scheme != "v1_rotated" {
		t.Fatalf("VerifyWebhook failed: %+v", verified)
	}
}

// Package novin provides a zero-dependency Go client SDK for the Novin Cloud VMS Enterprise Integration API.
package novin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// SDKVersion is the semantic version of the Go SDK.
const SDKVersion = "1.0.0"

// HumanOnlyUIWords are alarm disposition verbs that remain strictly human-only
// and must never be accepted in automated UI directives.
var HumanOnlyUIWords = []string{"resolve", "dismiss", "escalate", "acknowledge", "steer", "recheck"}

// AllowedUIActions is the allowlist of opt-in VMS UI Bridge actions.
var AllowedUIActions = map[string]bool{
	"open_cameras":             true,
	"open_investigation_panel": true,
	"highlight_evidence":       true,
	"show_suggestion":          true,
}

// ClientOptions configures a Novin SDK Client.
type ClientOptions struct {
	BaseURL           string
	APIKey            string
	Timeout           time.Duration
	UploadTimeout     time.Duration
	MaxRetries        int
	AllowInsecureHTTP bool
	HTTPClient        *http.Client
	StreamHTTPClient  *http.Client
	UploadHTTPClient  *http.Client
}

// APIError represents an HTTP error or transport failure returned by the Novin API.
// Detail and Body are sanitized to redact any echoed Bearer credentials.
type APIError struct {
	StatusCode int
	Detail     string
	ErrorCode  string
	RequestID  string
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("Novin API HTTP %d: %s", e.StatusCode, e.Detail)
}

// HealthResponse represents the response from GET /health.
type HealthResponse struct {
	Status  string `json:"status"`
	Service string `json:"service,omitempty"`
	Version string `json:"version,omitempty"`
}

// CreateUploadURLRequest requests a short-lived tenant-isolated presigned upload URL.
type CreateUploadURLRequest struct {
	ContentType   string `json:"content_type"`
	ContentLength int64  `json:"content_length,omitempty"`
	DataRegion    string `json:"data_region,omitempty"`
	ExpiresInSec  int    `json:"expires_in_sec,omitempty"`
}

// PresignedUploadIntent is the response from POST /api/v1/media/upload-url.
type PresignedUploadIntent struct {
	MediaRef    string            `json:"media_ref"`
	UploadURL   string            `json:"upload_url"`
	Method      string            `json:"method"`
	Headers     map[string]string `json:"headers,omitempty"`
	ContentType string            `json:"content_type"`
	MaxBytes    int64             `json:"max_bytes"`
	DataRegion  string            `json:"data_region,omitempty"`
	ExpiresAt   string            `json:"expires_at"`
}

// MediaUploadURLResponse is an alias for PresignedUploadIntent.
type MediaUploadURLResponse = PresignedUploadIntent

// UploadMediaOptions configures optional fields for UploadMediaBytes.
type UploadMediaOptions struct {
	DataRegion     string
	ExpiresInSec   int
	IdempotencyKey string
}

// IdentityEnvelope carries optional stable VMS/ARC site and camera identifiers.
type IdentityEnvelope struct {
	SiteUID         string `json:"site_uid,omitempty"`
	CameraUID       string `json:"camera_uid,omitempty"`
	VendorSiteRef   string `json:"vendor_site_ref,omitempty"`
	VendorCameraRef string `json:"vendor_camera_ref,omitempty"`
	ConnectorID     string `json:"connector_id,omitempty"`
}

// SitePlacement identifies the site, camera, and zone for an ingested alarm event.
type SitePlacement struct {
	SiteID   string `json:"site_id"`
	CameraID string `json:"camera_id,omitempty"`
	Zone     string `json:"zone,omitempty"`
	SiteName string `json:"site_name,omitempty"`
}

// IngestSite is an alias for SitePlacement.
type IngestSite = SitePlacement

// IngestMedia carries inline or URL media when not using presigned media_refs.
type IngestMedia struct {
	ImageB64        []string       `json:"image_b64,omitempty"`
	ImageURLs       []string       `json:"image_urls,omitempty"`
	ImageTimestamps []string       `json:"image_timestamps,omitempty"`
	VideoURL        string         `json:"video_url,omitempty"`
	VideoFileB64    string         `json:"video_file_b64,omitempty"`
	EventBundle     map[string]any `json:"event_bundle,omitempty"`
}

// KeyholderContact represents a prioritized site keyholder or escalation contact.
type KeyholderContact struct {
	Name     string   `json:"name"`
	Phone    string   `json:"phone"`
	Role     string   `json:"role,omitempty"`
	Priority int      `json:"priority,omitempty"`
	NotifyOn []string `json:"notify_on,omitempty"`
	Channels []string `json:"channels,omitempty"`
	Email    string   `json:"email,omitempty"`
	Notes    string   `json:"notes,omitempty"`
}

// AlarmContext carries structured ARC/VMS alarm trigger metadata.
type AlarmContext struct {
	AlarmCode   string `json:"alarm_code,omitempty"`
	EventType   string `json:"event_type,omitempty"`
	Zone        string `json:"zone,omitempty"`
	PanelID     string `json:"panel_id,omitempty"`
	ArmedState  string `json:"armed_state,omitempty"`
	Priority    string `json:"priority,omitempty"`
	TriggeredAt string `json:"triggered_at,omitempty"`
}

// EscalationInfo describes action-case escalation routing and prioritized keyholder contacts.
type EscalationInfo struct {
	Required          bool               `json:"required"`
	RecommendedAction string             `json:"recommended_action"`
	Keyholders        []KeyholderContact `json:"keyholders"`
	CallbackURL       string             `json:"callback_url,omitempty"`
}

// SiteDestination configures a standing per-site output webhook or email destination.
type SiteDestination struct {
	URL        string `json:"url"`
	Kind       string `json:"kind,omitempty"`
	AuthHeader string `json:"auth_header,omitempty"`
	AuthValue  string `json:"auth_value,omitempty"`
	Live       *bool  `json:"live,omitempty"`
}

// SiteContextRequest is the JSON request body for PUT /api/v1/sites/{site_id}.
type SiteContextRequest struct {
	SiteName              string             `json:"site_name,omitempty"`
	SiteType              string             `json:"site_type,omitempty"`
	ExpectedHours         string             `json:"expected_hours,omitempty"`
	Timezone              string             `json:"timezone,omitempty"`
	Brief                 string             `json:"brief,omitempty"`
	Cameras               []string           `json:"cameras,omitempty"`
	SitePolicies          []string           `json:"site_policies,omitempty"`
	CriticalAssets        []string           `json:"critical_assets,omitempty"`
	RestrictedZones       []string           `json:"restricted_zones,omitempty"`
	HighValueZones        []string           `json:"high_value_zones,omitempty"`
	KnownBenignPatterns   []string           `json:"known_benign_patterns,omitempty"`
	AuthorizedContractors []map[string]any   `json:"authorized_contractors,omitempty"`
	Keyholders            []KeyholderContact `json:"keyholders,omitempty"`
	ResponsePolicy        map[string]any     `json:"response_policy,omitempty"`
	TemporaryNotes        []string           `json:"temporary_notes,omitempty"`
	WebhookURL            string             `json:"webhook_url,omitempty"`
	Destinations          []SiteDestination  `json:"destinations,omitempty"`
}

// SiteContextResponse is the typed response from GET and PUT /api/v1/sites/{site_id}.
type SiteContextResponse struct {
	SiteID                string             `json:"site_id"`
	BrandID               string             `json:"brand_id"`
	SiteName              string             `json:"site_name"`
	SiteType              string             `json:"site_type,omitempty"`
	ExpectedHours         string             `json:"expected_hours,omitempty"`
	Timezone              string             `json:"timezone,omitempty"`
	Brief                 string             `json:"brief,omitempty"`
	Cameras               []string           `json:"cameras,omitempty"`
	SitePolicies          []string           `json:"site_policies,omitempty"`
	CriticalAssets        []string           `json:"critical_assets,omitempty"`
	RestrictedZones       []string           `json:"restricted_zones,omitempty"`
	HighValueZones        []string           `json:"high_value_zones,omitempty"`
	KnownBenignPatterns   []string           `json:"known_benign_patterns,omitempty"`
	AuthorizedContractors []map[string]any   `json:"authorized_contractors,omitempty"`
	Keyholders            []KeyholderContact `json:"keyholders,omitempty"`
	ResponsePolicy        map[string]any     `json:"response_policy,omitempty"`
	TemporaryNotes        []string           `json:"temporary_notes,omitempty"`
	WebhookURL            string             `json:"webhook_url,omitempty"`
	WebhookVerified       bool               `json:"webhook_verified,omitempty"`
	Destinations          []map[string]any   `json:"destinations,omitempty"`
	NeedsContext          bool               `json:"needs_context,omitempty"`
	UpdatedAt             string             `json:"updated_at,omitempty"`
}

// IngestEventRequest represents the JSON request body for POST /api/v1/ingest.
type IngestEventRequest struct {
	BrandID              string             `json:"brand_id"`
	Site                 *SitePlacement     `json:"site,omitempty"`
	SiteID               string             `json:"site_id,omitempty"`
	CameraID             string             `json:"camera_id,omitempty"`
	Identity             *IdentityEnvelope  `json:"identity,omitempty"`
	ExternalRef          string             `json:"external_ref,omitempty"`
	MediaRefs            []string           `json:"media_refs,omitempty"`
	Media                *IngestMedia       `json:"media,omitempty"`
	HeadlessMode         *bool              `json:"headless_mode,omitempty"`
	SourceSystem         string             `json:"source_system,omitempty"`
	IntegrationID        string             `json:"integration_id,omitempty"`
	Context              map[string]any     `json:"context,omitempty"`
	Alarm                *AlarmContext      `json:"alarm,omitempty"`
	Keyholders           []KeyholderContact `json:"keyholders,omitempty"`
	CallbackURL          string             `json:"callback_url,omitempty"`
	DeliverTo            []string           `json:"deliver_to,omitempty"`
	UpstreamObservations map[string]any     `json:"upstream_observations,omitempty"`
	Hints                map[string]any     `json:"hints,omitempty"`
}

// IngestPayload is an alias for IngestEventRequest.
type IngestPayload = IngestEventRequest

// VerdictSummary represents a verified verdict payload.
type VerdictSummary struct {
	Action        string   `json:"action,omitempty"`
	ThreatLevel   string   `json:"threat_level,omitempty"`
	Confidence    float64  `json:"confidence,omitempty"`
	Summary       string   `json:"summary,omitempty"`
	ObservedFacts []string `json:"observed_facts,omitempty"`
}

// IngestJobResponse represents the 200 inline verdict or 202 async job response from POST /api/v1/ingest
// and GET /api/v1/ingest/{job_id}.
type IngestJobResponse struct {
	Status      string          `json:"status"`
	JobID       string          `json:"job_id,omitempty"`
	EventID     string          `json:"event_id,omitempty"`
	ExternalRef string          `json:"external_ref,omitempty"`
	PollURL     string          `json:"poll_url,omitempty"`
	BrandID     string          `json:"brand_id,omitempty"`
	SiteID      string          `json:"site_id,omitempty"`
	CameraID    string          `json:"camera_id,omitempty"`
	Sandbox     *bool           `json:"sandbox,omitempty"`
	Event       json.RawMessage `json:"event,omitempty"`
	Response    json.RawMessage `json:"response,omitempty"`
	Escalation  *EscalationInfo `json:"escalation,omitempty"`
	Reasoning   map[string]any  `json:"reasoning,omitempty"`
}

// IngestResponse is an alias for IngestJobResponse.
type IngestResponse = IngestJobResponse

// ListIncidentsQuery holds query parameters for GET /api/v1/incidents.
type ListIncidentsQuery struct {
	BrandID     string
	Limit       int
	SiteID      string
	CameraID    string
	Cursor      string
	Action      string
	ExternalRef string
	Status      string
	Since       string
	Until       string
}

// IncidentSummary represents one item in GET /api/v1/incidents.
type IncidentSummary struct {
	JobID       string `json:"job_id,omitempty"`
	EventID     string `json:"event_id,omitempty"`
	BrandID     string `json:"brand_id,omitempty"`
	SiteID      string `json:"site_id,omitempty"`
	CameraID    string `json:"camera_id,omitempty"`
	Status      string `json:"status,omitempty"`
	Action      string `json:"action,omitempty"`
	ExternalRef string `json:"external_ref,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"`
}

// IncidentListResponse is the typed response from GET /api/v1/incidents.
type IncidentListResponse struct {
	Incidents  []IncidentSummary `json:"incidents"`
	NextCursor string            `json:"next_cursor,omitempty"`
}

// IncidentUpdatesQuery holds query parameters for GET /api/v1/incidents/{identifier}/updates.
type IncidentUpdatesQuery struct {
	SinceSeq int
	Limit    int
	WaitMs   int
}

// IncidentUpdateEntry represents a single entry in the incident update ledger.
type IncidentUpdateEntry struct {
	Seq       int            `json:"seq"`
	Event     string         `json:"event,omitempty"`
	CreatedAt string         `json:"created_at,omitempty"`
	Snapshot  map[string]any `json:"snapshot,omitempty"`
}

// IncidentUpdatesResponse is the typed response from GET /api/v1/incidents/{identifier}/updates.
type IncidentUpdatesResponse struct {
	Identifier string                `json:"identifier,omitempty"`
	EventID    string                `json:"event_id,omitempty"`
	LatestSeq  int                   `json:"latest_seq"`
	Updates    []IncidentUpdateEntry `json:"updates"`
}

// SteerIncidentRequest is the JSON request body for POST /api/v1/incidents/{incident_id}/steer.
type SteerIncidentRequest struct {
	Message   string   `json:"message"`
	Actor     string   `json:"actor,omitempty"`
	CameraIDs []string `json:"camera_ids,omitempty"`
}

// SteerIncidentResponse is the typed response from POST /api/v1/incidents/{incident_id}/steer.
type SteerIncidentResponse struct {
	Accepted   bool     `json:"accepted"`
	IncidentID string   `json:"incident_id"`
	MessageID  string   `json:"message_id"`
	Sequence   int      `json:"sequence"`
	Delivered  string   `json:"delivered,omitempty"`
	CameraIDs  []string `json:"camera_ids,omitempty"`
}

// CameraMetadata describes a local VMS camera exposed to Novin without credentials or RTSP URLs.
type CameraMetadata struct {
	CameraID     string   `json:"camera_id"`
	Name         string   `json:"name,omitempty"`
	SiteID       string   `json:"site_id,omitempty"`
	Zone         string   `json:"zone,omitempty"`
	HasRTSP      *bool    `json:"has_rtsp,omitempty"`
	HasPTZ       *bool    `json:"has_ptz,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
	Status       string   `json:"status,omitempty"`
}

// CameraDescriptor is an alias for CameraMetadata.
type CameraDescriptor = CameraMetadata

// RegisterProviderRequest is the request body for PUT /api/v1/integrations/provider.
type RegisterProviderRequest struct {
	SiteID               string           `json:"site_id"`
	IntegrationID        string           `json:"integration_id,omitempty"`
	Capabilities         []string         `json:"capabilities,omitempty"`
	Cameras              []CameraMetadata `json:"cameras,omitempty"`
	HeartbeatTTLSec      int              `json:"heartbeat_ttl_sec,omitempty"`
	WebhookDestinationID string           `json:"webhook_destination_id,omitempty"`
}

// ProviderRegistration is an alias for RegisterProviderRequest.
type ProviderRegistration = RegisterProviderRequest

// ProviderHeartbeatRequest is the request body for POST /api/v1/integrations/provider/heartbeat.
type ProviderHeartbeatRequest struct {
	SiteID        string `json:"site_id"`
	IntegrationID string `json:"integration_id,omitempty"`
}

// SubmitToolResultRequest is the request body for POST /api/v1/integrations/tool-results/{call_id}.
type SubmitToolResultRequest struct {
	Status       string         `json:"status"`
	MediaRef     string         `json:"media_ref,omitempty"`
	CapturedAt   string         `json:"captured_at,omitempty"`
	Data         map[string]any `json:"data,omitempty"`
	ErrorCode    string         `json:"error_code,omitempty"`
	ErrorMessage string         `json:"error_message,omitempty"`
}

// ToolResultRequest is an alias for SubmitToolResultRequest.
type ToolResultRequest = SubmitToolResultRequest

// UICapabilitiesRequest is the request body for PUT /api/v1/integrations/capabilities.
type UICapabilitiesRequest struct {
	IntegrationID      string   `json:"integration_id,omitempty"`
	Enabled            bool     `json:"enabled"`
	Actions            []string `json:"actions,omitempty"`
	MaxCamerasOnScreen int      `json:"max_cameras_on_screen"`
	MirrorToWebhooks   bool     `json:"mirror_to_webhooks"`
}

// UiCapabilities is an alias for UICapabilitiesRequest.
type UiCapabilities = UICapabilitiesRequest

// SSEEvent represents a parsed Server-Sent Events frame.
type SSEEvent struct {
	ID      string
	Event   string
	Data    any
	RawData string
	RetryMs int
}

// StreamOptions configures GET /api/v1/incidents/stream subscription and reconnect behavior.
type StreamOptions struct {
	LastEventID        string
	SiteID             string
	CameraID           string
	IntegrationID      string
	Events             []string
	MaxEvents          int
	KeepaliveSec       float64
	Reconnect          bool
	MaxReconnects      int // < 0 means unlimited 24/7 reconnects; 0 defaults to 5 when Reconnect is true
	ReconnectBaseDelay time.Duration
	ReconnectMaxDelay  time.Duration
}

// UIDirectivePayload represents a ui.directive or ui.suggest SSE event payload.
type UIDirectivePayload struct {
	Action      string   `json:"action"`
	CameraIDs   []string `json:"camera_ids,omitempty"`
	DirectiveID string   `json:"directive_id,omitempty"`
	IncidentID  string   `json:"incident_id,omitempty"`
	EventID     string   `json:"event_id,omitempty"`
	SiteID      string   `json:"site_id,omitempty"`
	Reason      string   `json:"reason,omitempty"`
}

// UiDirectiveEvent is an alias for UIDirectivePayload.
type UiDirectiveEvent = UIDirectivePayload

// ToolRequestPayload represents a tool.request SSE event payload.
type ToolRequestPayload struct {
	CallID         string            `json:"call_id"`
	Tool           string            `json:"tool"`
	CameraID       string            `json:"camera_id,omitempty"`
	SiteID         string            `json:"site_id,omitempty"`
	Args           map[string]any    `json:"args,omitempty"`
	DeadlineMs     int               `json:"deadline_ms,omitempty"`
	UploadURL      string            `json:"upload_url,omitempty"`
	UploadMethod   string            `json:"upload_method,omitempty"`
	UploadHeaders  map[string]string `json:"upload_headers,omitempty"`
	MediaRef       string            `json:"media_ref,omitempty"`
	ResultEndpoint string            `json:"result_endpoint,omitempty"`
}

// CameraToolRequest is an alias for ToolRequestPayload.
type CameraToolRequest = ToolRequestPayload

// ToolCaptureResult holds captured bytes (JPEG/MP4) returned by a local camera tool handler.
type ToolCaptureResult struct {
	Bytes       []byte
	ContentType string
	CapturedAt  string
	Data        map[string]any
	MediaRef    string
}

// CameraCaptureHandler handles camera.still or camera.clip tool requests.
type CameraCaptureHandler func(ctx context.Context, req ToolRequestPayload) (*ToolCaptureResult, error)

// CameraListHandler handles camera.list tool requests.
type CameraListHandler func(ctx context.Context, req ToolRequestPayload) ([]CameraMetadata, error)

// CameraPTZHandler handles camera.ptz tool requests.
type CameraPTZHandler func(ctx context.Context, req ToolRequestPayload) (map[string]any, error)

// CameraToolHandler handles a parsed ToolRequestPayload.
type CameraToolHandler func(ctx context.Context, req ToolRequestPayload) error

// UIDirectiveHandler handles a validated UIDirectivePayload.
type UIDirectiveHandler func(ctx context.Context, directive UIDirectivePayload) error

// VerdictHandler handles verdict.initial / verdict.updated / verdict.ready / verdict.final SSE events.
type VerdictHandler func(ctx context.Context, event SSEEvent) error

// SSEEventHandlers configures callbacks for DispatchSSEEvent.
type SSEEventHandlers struct {
	OnToolRequest CameraToolHandler
	OnUIDirective UIDirectiveHandler
	OnVerdict     VerdictHandler
}

// CameraBridgeOptions configures the turnkey 24/7 self-healing CameraBridge.
type CameraBridgeOptions struct {
	SiteID               string
	Cameras              []CameraMetadata
	IntegrationID        string
	Capabilities         []string
	HeartbeatTTLSec      int
	HeartbeatInterval    time.Duration
	WebhookDestinationID string
	UICapabilities       *UICapabilitiesRequest
	StreamOptions        *StreamOptions
	DefaultToolDeadline  time.Duration

	OnCaptureStill CameraCaptureHandler
	OnCaptureClip  CameraCaptureHandler
	OnListCameras  CameraListHandler
	OnPTZ          CameraPTZHandler
	OnUIDirective  UIDirectiveHandler
	OnVerdict      VerdictHandler
	OnError        func(error)
}

// CameraBridgeConfig is an alias for CameraBridgeOptions.
type CameraBridgeConfig = CameraBridgeOptions

// BuildWebhookHeadersOptions configures BuildWebhookHeaders.
type BuildWebhookHeadersOptions struct {
	RawBody        []byte
	Secret         string
	PreviousSecret string
	EventType      string
	DeliveryID     string
	DestinationID  string
	Timestamp      int64
	SiteID         string
	CameraID       string
}

// VerifyWebhookOptions configures VerifyWebhook and VerifyWebhookStrict.
type VerifyWebhookOptions struct {
	ToleranceSec  int64
	NowTs         int64
	AllowLegacyV1 bool
	// ReplayCheck is invoked ONLY after HMAC verification, timestamp freshness, and
	// header-vs-body anti-spoofing checks succeed. Return seen=true to reject as a
	// duplicate ("replay_detected"), or err!=nil to fail closed ("replay_check_error").
	// If ReplayCheck is non-nil and X-Novin-Delivery-Id is empty, verification fails closed
	// with "missing_delivery_id".
	ReplayCheck func(deliveryID string) (seen bool, err error)
}

// WebhookVerificationResult reports the outcome of webhook signature verification.
type WebhookVerificationResult struct {
	OK            bool
	Scheme        string
	Event         string
	DeliveryID    string
	ErrorCategory string
	Reason        string
	Message       string
}

// WebhookVerificationError is returned by VerifyWebhookStrict when verification fails.
type WebhookVerificationError struct {
	ErrorCategory string
	Message       string
	Scheme        string
	Event         string
	DeliveryID    string
}

func (e *WebhookVerificationError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("webhook verification failed (%s): %s", e.ErrorCategory, e.Message)
	}
	return fmt.Sprintf("webhook verification failed: %s", e.ErrorCategory)
}

// BoolPtr is a convenience helper for optional boolean pointer fields.
func BoolPtr(v bool) *bool { return &v }

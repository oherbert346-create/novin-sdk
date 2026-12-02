package novin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client is a zero-dependency client for the Novin Cloud VMS Enterprise Integration API.
// It uses three isolated *http.Client instances:
//   - httpClient: REST requests with per-attempt timeout, redirect blocking, and retries
//   - streamClient: infinite-timeout SSE streaming with redirect blocking
//   - uploadClient: unauthenticated presigned PUT uploads with redirect blocking
type Client struct {
	baseURL           string
	apiKey            string
	timeout           time.Duration
	maxRetries        int
	allowInsecureHTTP bool
	httpClient        *http.Client
	streamClient      *http.Client
	uploadClient      *http.Client
}

// NewClient constructs a validated Novin API Client.
// HTTPS is enforced by default unless ClientOptions.AllowInsecureHTTP is explicitly true.
func NewClient(opts ClientOptions) (*Client, error) {
	trimmedBase := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	parsed, err := validateAbsoluteURL(trimmedBase, opts.AllowInsecureHTTP, "BaseURL")
	if err != nil {
		return nil, err
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultRestTimeout
	}
	uploadTimeout := opts.UploadTimeout
	if uploadTimeout <= 0 {
		uploadTimeout = defaultUploadTimeout
		if timeout > uploadTimeout {
			uploadTimeout = timeout
		}
	}

	// REST client uses per-attempt context.WithTimeout in doRaw so retries get fresh budgets.
	restClient := cloneClientWithRedirectBlock(opts.HTTPClient, 0)

	// Stream client has Timeout=0 (infinite) so 24/7 SSE streams remain open indefinitely.
	streamSrc := opts.StreamHTTPClient
	if streamSrc == nil {
		streamSrc = opts.HTTPClient
	}
	streamClient := cloneClientWithRedirectBlock(streamSrc, 0)

	// Presigned upload client is isolated, blocks redirects, and never attaches Authorization.
	uploadSrc := opts.UploadHTTPClient
	if uploadSrc == nil {
		uploadSrc = opts.HTTPClient
	}
	uploadClient := cloneClientWithRedirectBlock(uploadSrc, uploadTimeout)

	retries := opts.MaxRetries
	if retries < 0 {
		retries = 0
	} else if retries > 5 {
		retries = 5
	}

	return &Client{
		baseURL:           strings.TrimRight(parsed.String(), "/"),
		apiKey:            strings.TrimSpace(opts.APIKey),
		timeout:           timeout,
		maxRetries:        retries,
		allowInsecureHTTP: opts.AllowInsecureHTTP,
		httpClient:        restClient,
		streamClient:      streamClient,
		uploadClient:      uploadClient,
	}, nil
}

// Health calls GET /health (unauthenticated liveness probe) and returns a raw JSON map.
func (c *Client) Health(ctx context.Context) (map[string]any, error) {
	return c.doJSONWithOptions(ctx, http.MethodGet, "/health", nil, "", false)
}

// HealthStatus calls GET /health and returns a typed *HealthResponse.
func (c *Client) HealthStatus(ctx context.Context) (*HealthResponse, error) {
	var out HealthResponse
	if err := c.doTyped(ctx, http.MethodGet, "/health", nil, &out, "", false); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateMediaUploadURL calls POST /api/v1/media/upload-url and returns a raw JSON map.
func (c *Client) CreateMediaUploadURL(ctx context.Context, payload any) (map[string]any, error) {
	return c.doJSON(ctx, http.MethodPost, "/api/v1/media/upload-url", payload)
}

// IngestEvent submits an alarm event via POST /api/v1/ingest and returns a raw JSON map.
func (c *Client) IngestEvent(ctx context.Context, payload any) (map[string]any, error) {
	return c.doJSON(ctx, http.MethodPost, "/api/v1/ingest", payload)
}

// Ingest submits a typed alarm event via POST /api/v1/ingest and returns *IngestJobResponse.
func (c *Client) Ingest(ctx context.Context, req IngestEventRequest, idempotencyKey ...string) (*IngestJobResponse, error) {
	if strings.TrimSpace(req.BrandID) == "" {
		return nil, errors.New("brand_id must not be empty")
	}
	idem := ""
	if len(idempotencyKey) > 0 {
		idem = idempotencyKey[0]
	}
	var out IngestJobResponse
	if err := c.doTyped(ctx, http.MethodPost, "/api/v1/ingest", req, &out, idem, true); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetIngestJob polls GET /api/v1/ingest/{job_id} and returns a raw JSON map.
func (c *Client) GetIngestJob(ctx context.Context, jobID string) (map[string]any, error) {
	seg, err := encodePathSegment(jobID, "job_id")
	if err != nil {
		return nil, err
	}
	return c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/v1/ingest/%s", seg), nil)
}

// GetIngestJobTyped polls GET /api/v1/ingest/{job_id} and returns *IngestJobResponse.
func (c *Client) GetIngestJobTyped(ctx context.Context, jobID string) (*IngestJobResponse, error) {
	seg, err := encodePathSegment(jobID, "job_id")
	if err != nil {
		return nil, err
	}
	var out IngestJobResponse
	if err := c.doTyped(ctx, http.MethodGet, fmt.Sprintf("/api/v1/ingest/%s", seg), nil, &out, "", true); err != nil {
		return nil, err
	}
	return &out, nil
}

func buildListIncidentsQuery(query ListIncidentsQuery) (url.Values, error) {
	brandID := strings.TrimSpace(query.BrandID)
	if brandID == "" {
		return nil, errors.New("brand_id must not be empty")
	}
	limit := query.Limit
	if limit <= 0 {
		limit = 50
	}
	q := url.Values{}
	q.Set("brand_id", brandID)
	q.Set("limit", strconv.Itoa(limit))
	if v := strings.TrimSpace(query.SiteID); v != "" {
		q.Set("site_id", v)
	}
	if v := strings.TrimSpace(query.CameraID); v != "" {
		q.Set("camera_id", v)
	}
	if v := strings.TrimSpace(query.Cursor); v != "" {
		q.Set("cursor", v)
	}
	if v := strings.TrimSpace(query.Action); v != "" {
		q.Set("action", v)
	}
	if v := strings.TrimSpace(query.ExternalRef); v != "" {
		q.Set("external_ref", v)
	}
	if v := strings.TrimSpace(query.Status); v != "" {
		q.Set("status", v)
	}
	if v := strings.TrimSpace(query.Since); v != "" {
		q.Set("since", v)
	}
	if v := strings.TrimSpace(query.Until); v != "" {
		q.Set("until", v)
	}
	return q, nil
}

// ListIncidents calls GET /api/v1/incidents with brand_id and limit, returning a raw JSON map.
func (c *Client) ListIncidents(ctx context.Context, brandID string, limit int) (map[string]any, error) {
	if limit <= 0 {
		limit = 50
	}
	q := url.Values{}
	q.Set("limit", strconv.Itoa(limit))
	if trimmed := strings.TrimSpace(brandID); trimmed != "" {
		q.Set("brand_id", trimmed)
	}
	path := "/api/v1/incidents"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	return c.doJSON(ctx, http.MethodGet, path, nil)
}

// ListIncidentsWithQuery calls GET /api/v1/incidents with full filter criteria and returns *IncidentListResponse.
func (c *Client) ListIncidentsWithQuery(ctx context.Context, query ListIncidentsQuery) (*IncidentListResponse, error) {
	q, err := buildListIncidentsQuery(query)
	if err != nil {
		return nil, err
	}
	path := "/api/v1/incidents"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var out IncidentListResponse
	if err := c.doTyped(ctx, http.MethodGet, path, nil, &out, "", true); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetIncident retrieves a single case by job_id or event_id via GET /api/v1/incidents/{job_id}.
func (c *Client) GetIncident(ctx context.Context, jobID string) (map[string]any, error) {
	return c.GetIncidentWithWait(ctx, jobID, 0)
}

// GetIncidentWithWait retrieves a single case via GET /api/v1/incidents/{job_id} with optional long-poll wait_ms.
func (c *Client) GetIncidentWithWait(ctx context.Context, jobID string, waitMs int) (map[string]any, error) {
	seg, err := encodePathSegment(jobID, "job_id")
	if err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/api/v1/incidents/%s", seg)
	if waitMs > 0 {
		q := url.Values{}
		q.Set("wait_ms", strconv.Itoa(waitMs))
		path += "?" + q.Encode()
	}
	return c.doJSON(ctx, http.MethodGet, path, nil)
}

// GetIncidentUpdates retrieves committed updates for a case via GET /api/v1/incidents/{identifier}/updates.
func (c *Client) GetIncidentUpdates(ctx context.Context, identifier string, sinceSeq int) (map[string]any, error) {
	seg, err := encodePathSegment(identifier, "identifier")
	if err != nil {
		return nil, err
	}
	if sinceSeq < 0 {
		sinceSeq = 0
	}
	q := url.Values{}
	q.Set("since_seq", strconv.Itoa(sinceSeq))
	path := fmt.Sprintf("/api/v1/incidents/%s/updates", seg)
	path += "?" + q.Encode()
	return c.doJSON(ctx, http.MethodGet, path, nil)
}

// GetIncidentUpdatesWithQuery retrieves committed updates with full query options and returns *IncidentUpdatesResponse.
func (c *Client) GetIncidentUpdatesWithQuery(
	ctx context.Context,
	identifier string,
	query IncidentUpdatesQuery,
) (*IncidentUpdatesResponse, error) {
	seg, err := encodePathSegment(identifier, "identifier")
	if err != nil {
		return nil, err
	}
	sinceSeq := query.SinceSeq
	if sinceSeq < 0 {
		sinceSeq = 0
	}
	limit := query.Limit
	if limit <= 0 {
		limit = 200
	}
	q := url.Values{}
	q.Set("since_seq", strconv.Itoa(sinceSeq))
	q.Set("limit", strconv.Itoa(limit))
	if query.WaitMs > 0 {
		q.Set("wait_ms", strconv.Itoa(query.WaitMs))
	}
	path := fmt.Sprintf("/api/v1/incidents/%s/updates", seg)
	path += "?" + q.Encode()
	var out IncidentUpdatesResponse
	if err := c.doTyped(ctx, http.MethodGet, path, nil, &out, "", true); err != nil {
		return nil, err
	}
	return &out, nil
}

// StreamIncidents opens a single-shot SSE stream via GET /api/v1/incidents/stream.
// For resumable 24/7 subscriptions with filters and auto-reconnect, use SubscribeIncidents.
func (c *Client) StreamIncidents(ctx context.Context, lastEventID string, onEvent func(SSEEvent) error) error {
	return c.SubscribeIncidents(ctx, StreamOptions{
		LastEventID: lastEventID,
		Reconnect:   false,
	}, onEvent)
}

// SteerIncident sends operator steering guidance via POST /api/v1/incidents/{incident_id}/steer.
func (c *Client) SteerIncident(ctx context.Context, incidentID string, payload any) (map[string]any, error) {
	seg, err := encodePathSegment(incidentID, "incident_id")
	if err != nil {
		return nil, err
	}
	if req, ok := payload.(SteerIncidentRequest); ok {
		if strings.TrimSpace(req.Message) == "" {
			return nil, errors.New("steering message must not be empty")
		}
		if len(req.CameraIDs) > 4 {
			return nil, errors.New("at most 4 focus camera_ids may be provided")
		}
	} else if reqPtr, ok := payload.(*SteerIncidentRequest); ok && reqPtr != nil {
		if strings.TrimSpace(reqPtr.Message) == "" {
			return nil, errors.New("steering message must not be empty")
		}
		if len(reqPtr.CameraIDs) > 4 {
			return nil, errors.New("at most 4 focus camera_ids may be provided")
		}
	}
	return c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/api/v1/incidents/%s/steer", seg), payload)
}

// Steer sends typed operator steering guidance via POST /api/v1/incidents/{incident_id}/steer
// and returns *SteerIncidentResponse.
func (c *Client) Steer(
	ctx context.Context,
	incidentID string,
	req SteerIncidentRequest,
	idempotencyKey ...string,
) (*SteerIncidentResponse, error) {
	seg, err := encodePathSegment(incidentID, "incident_id")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Message) == "" {
		return nil, errors.New("steering message must not be empty")
	}
	if len(req.CameraIDs) > 4 {
		return nil, errors.New("at most 4 focus camera_ids may be provided")
	}
	idem := ""
	if len(idempotencyKey) > 0 {
		idem = idempotencyKey[0]
	}
	var out SteerIncidentResponse
	if err := c.doTyped(ctx, http.MethodPost, fmt.Sprintf("/api/v1/incidents/%s/steer", seg), req, &out, idem, true); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpsertSite persists site context, operating hours, rules, keyholders, response policy,
// and standing output webhook destinations via PUT /api/v1/sites/{site_id}.
func (c *Client) UpsertSite(
	ctx context.Context,
	siteID string,
	req SiteContextRequest,
	idempotencyKey ...string,
) (*SiteContextResponse, error) {
	seg, err := encodePathSegment(siteID, "site_id")
	if err != nil {
		return nil, err
	}
	idem := ""
	if len(idempotencyKey) > 0 {
		idem = idempotencyKey[0]
	}
	var out SiteContextResponse
	if err := c.doTyped(ctx, http.MethodPut, fmt.Sprintf("/api/v1/sites/%s", seg), req, &out, idem, true); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetSite retrieves persisted site context, keyholders, response policy, and standing
// output webhook destinations via GET /api/v1/sites/{site_id}.
func (c *Client) GetSite(ctx context.Context, siteID string) (*SiteContextResponse, error) {
	seg, err := encodePathSegment(siteID, "site_id")
	if err != nil {
		return nil, err
	}
	var out SiteContextResponse
	if err := c.doTyped(ctx, http.MethodGet, fmt.Sprintf("/api/v1/sites/%s", seg), nil, &out, "", true); err != nil {
		return nil, err
	}
	return &out, nil
}

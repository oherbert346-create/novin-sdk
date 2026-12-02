package novin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var cameraCredentialPattern = regexp.MustCompile(
	`(?i)(rtsp|rtsps|rtmp|rtmps|http|https)://|://[^\s/]*@|[^\s:@/]+:[^\s@/]+@|\b(password|passwd|pwd|secret|token|api_key)\s*=|\bbearer\s+[A-Za-z0-9._~+/=-]+`,
)

var forbiddenCameraMapKeys = map[string]bool{
	"rtsp_url":    true,
	"rtsp":        true,
	"stream_url":  true,
	"url":         true,
	"password":    true,
	"passwd":      true,
	"pwd":         true,
	"secret":      true,
	"credentials": true,
	"username":    true,
	"auth":        true,
	"token":       true,
}

func assertNoCameraSecrets(val, fieldName string) error {
	if strings.TrimSpace(val) == "" {
		return nil
	}
	if cameraCredentialPattern.MatchString(val) {
		return fmt.Errorf("camera metadata field %q must not contain raw stream URLs or credentials", fieldName)
	}
	return nil
}

// ValidateCameras enforces the client-side zero-credential guarantee BEFORE any network I/O,
// refusing raw RTSP/RTMP/HTTP/HTTPS URLs or embedded credentials in camera descriptors.
func ValidateCameras(cameras []CameraMetadata) error {
	for i, cam := range cameras {
		if strings.TrimSpace(cam.CameraID) == "" {
			return fmt.Errorf("cameras[%d].camera_id must not be empty", i)
		}
		fields := [][2]string{
			{"camera_id", cam.CameraID},
			{"name", cam.Name},
			{"site_id", cam.SiteID},
			{"zone", cam.Zone},
			{"status", cam.Status},
		}
		for _, pair := range fields {
			if err := assertNoCameraSecrets(pair[1], pair[0]); err != nil {
				return err
			}
		}
		for _, capVal := range cam.Capabilities {
			if err := assertNoCameraSecrets(capVal, "capabilities"); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateCameraMapEntry(entry map[string]any, idx int) error {
	for k, v := range entry {
		lk := strings.ToLower(strings.TrimSpace(k))
		if forbiddenCameraMapKeys[lk] {
			return fmt.Errorf("cameras[%d] contains forbidden credential or stream URL field %q", idx, k)
		}
		switch tv := v.(type) {
		case string:
			if err := assertNoCameraSecrets(tv, k); err != nil {
				return err
			}
		case []string:
			for _, item := range tv {
				if err := assertNoCameraSecrets(item, k); err != nil {
					return err
				}
			}
		case []any:
			for _, item := range tv {
				if s, ok := item.(string); ok {
					if err := assertNoCameraSecrets(s, k); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func validateProviderRegistrationPayload(payload any) error {
	switch p := payload.(type) {
	case RegisterProviderRequest:
		if strings.TrimSpace(p.SiteID) == "" {
			return errors.New("site_id must not be empty")
		}
		return ValidateCameras(p.Cameras)
	case *RegisterProviderRequest:
		if p == nil {
			return errors.New("provider registration payload must not be nil")
		}
		if strings.TrimSpace(p.SiteID) == "" {
			return errors.New("site_id must not be empty")
		}
		return ValidateCameras(p.Cameras)
	case map[string]any:
		rawCams, exists := p["cameras"]
		if !exists || rawCams == nil {
			return nil
		}
		switch cams := rawCams.(type) {
		case []CameraMetadata:
			return ValidateCameras(cams)
		case []map[string]any:
			for i, entry := range cams {
				if err := validateCameraMapEntry(entry, i); err != nil {
					return err
				}
			}
		case []any:
			for i, item := range cams {
				if entry, ok := item.(map[string]any); ok {
					if err := validateCameraMapEntry(entry, i); err != nil {
						return err
					}
				} else if cm, ok := item.(CameraMetadata); ok {
					if err := ValidateCameras([]CameraMetadata{cm}); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// ValidateUICapabilities validates opt-in UI Bridge capability settings locally,
// enforcing the hard 1..4 camera cap and disallowing human-only alarm actions.
func ValidateUICapabilities(req UICapabilitiesRequest) error {
	if req.MaxCamerasOnScreen < 1 || req.MaxCamerasOnScreen > 4 {
		return fmt.Errorf("max_cameras_on_screen must be between 1 and 4 (got %d)", req.MaxCamerasOnScreen)
	}
	for _, action := range req.Actions {
		act := strings.ToLower(strings.TrimSpace(action))
		if !AllowedUIActions[act] {
			return fmt.Errorf("unsupported or disallowed UI action: %q", action)
		}
		for _, word := range HumanOnlyUIWords {
			if strings.Contains(act, word) {
				return fmt.Errorf("human-only alarm action is disallowed in UI capabilities: %q", action)
			}
		}
	}
	return nil
}

func validateUICapabilitiesPayload(payload any) error {
	switch p := payload.(type) {
	case UICapabilitiesRequest:
		return ValidateUICapabilities(p)
	case *UICapabilitiesRequest:
		if p == nil {
			return errors.New("UI capabilities payload must not be nil")
		}
		return ValidateUICapabilities(*p)
	case map[string]any:
		if rawMax, ok := p["max_cameras_on_screen"]; ok && rawMax != nil {
			var maxCams int
			switch v := rawMax.(type) {
			case int:
				maxCams = v
			case int64:
				maxCams = int(v)
			case float64:
				maxCams = int(v)
			default:
				return fmt.Errorf("max_cameras_on_screen must be an integer between 1 and 4")
			}
			if maxCams < 1 || maxCams > 4 {
				return fmt.Errorf("max_cameras_on_screen must be between 1 and 4 (got %d)", maxCams)
			}
		}
	}
	return nil
}

// CreateUploadURL mints a short-lived tenant-isolated presigned upload intent.
func (c *Client) CreateUploadURL(
	ctx context.Context,
	req CreateUploadURLRequest,
	idempotencyKey ...string,
) (*PresignedUploadIntent, error) {
	if strings.TrimSpace(req.ContentType) == "" {
		return nil, errors.New("content_type must not be empty")
	}
	idem := ""
	if len(idempotencyKey) > 0 {
		idem = idempotencyKey[0]
	}
	var out PresignedUploadIntent
	if err := c.doTyped(ctx, http.MethodPost, "/api/v1/media/upload-url", req, &out, idem, true); err != nil {
		return nil, err
	}
	return &out, nil
}

// UploadMediaBytes mints a presigned upload URL via POST /api/v1/media/upload-url,
// uploads raw JPEG/PNG/MP4 bytes directly using the unauthenticated upload client
// (never forwarding Authorization: Bearer), and returns the PresignedUploadIntent
// containing MediaRef.
func (c *Client) UploadMediaBytes(
	ctx context.Context,
	data []byte,
	contentType string,
	opts ...UploadMediaOptions,
) (*PresignedUploadIntent, error) {
	if len(data) == 0 {
		return nil, errors.New("media payload must not be empty")
	}
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		return nil, errors.New("content_type must not be empty")
	}

	var opt UploadMediaOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	region := strings.TrimSpace(opt.DataRegion)
	if region == "" {
		region = "eu"
	}
	expiresIn := opt.ExpiresInSec
	if expiresIn <= 0 {
		expiresIn = 300
	}

	intent, err := c.CreateUploadURL(ctx, CreateUploadURLRequest{
		ContentType:   ct,
		ContentLength: int64(len(data)),
		DataRegion:    region,
		ExpiresInSec:  expiresIn,
	}, opt.IdempotencyKey)
	if err != nil {
		return nil, err
	}

	uploadCT := strings.TrimSpace(intent.ContentType)
	if uploadCT == "" {
		uploadCT = ct
	}
	if err := c.PutPresigned(ctx, intent.UploadURL, data, intent.Headers, uploadCT); err != nil {
		return nil, err
	}
	return intent, nil
}

// GetProvider reads registered VMS camera provider metadata for the authenticated brand.
func (c *Client) GetProvider(ctx context.Context) (map[string]any, error) {
	return c.GetProviderForSite(ctx, "")
}

// GetProviderForSite reads registered VMS camera provider metadata, optionally filtered by site_id.
func (c *Client) GetProviderForSite(ctx context.Context, siteID string) (map[string]any, error) {
	path := "/api/v1/integrations/provider"
	if s := strings.TrimSpace(siteID); s != "" {
		q := url.Values{}
		q.Set("site_id", s)
		path += "?" + q.Encode()
	}
	return c.doJSON(ctx, http.MethodGet, path, nil)
}

// RegisterProvider registers local site cameras and supported tools via PUT /api/v1/integrations/provider.
// It enforces client-side zero-credential validation before any network request is made.
func (c *Client) RegisterProvider(ctx context.Context, payload any) (map[string]any, error) {
	if err := validateProviderRegistrationPayload(payload); err != nil {
		return nil, err
	}
	return c.doJSON(ctx, http.MethodPut, "/api/v1/integrations/provider", payload)
}

// RegisterProviderTyped registers local site cameras using a typed RegisterProviderRequest.
func (c *Client) RegisterProviderTyped(ctx context.Context, req RegisterProviderRequest) (map[string]any, error) {
	return c.RegisterProvider(ctx, req)
}

// HeartbeatProvider refreshes provider liveness TTL via POST /api/v1/integrations/provider/heartbeat.
func (c *Client) HeartbeatProvider(ctx context.Context, payload any) (map[string]any, error) {
	return c.doJSON(ctx, http.MethodPost, "/api/v1/integrations/provider/heartbeat", payload)
}

// HeartbeatProviderTyped refreshes provider liveness using a typed ProviderHeartbeatRequest.
func (c *Client) HeartbeatProviderTyped(ctx context.Context, req ProviderHeartbeatRequest) (map[string]any, error) {
	if strings.TrimSpace(req.SiteID) == "" {
		return nil, errors.New("site_id must not be empty")
	}
	return c.HeartbeatProvider(ctx, req)
}

// SubmitToolResult submits a local camera tool response for an active tool.request.
func (c *Client) SubmitToolResult(ctx context.Context, callID string, payload any) (map[string]any, error) {
	seg, err := encodePathSegment(callID, "call_id")
	if err != nil {
		return nil, err
	}
	return c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/api/v1/integrations/tool-results/%s", seg), payload)
}

// SubmitToolResultTyped submits a local camera tool response using a typed SubmitToolResultRequest.
func (c *Client) SubmitToolResultTyped(ctx context.Context, callID string, req SubmitToolResultRequest) (map[string]any, error) {
	return c.SubmitToolResult(ctx, callID, req)
}

// GetUICapabilities reads the opt-in VMS UI Bridge capability manifest.
func (c *Client) GetUICapabilities(ctx context.Context) (map[string]any, error) {
	return c.GetUICapabilitiesForIntegration(ctx, "")
}

// GetUICapabilitiesForIntegration reads UI Bridge capabilities for an optional integration_id.
func (c *Client) GetUICapabilitiesForIntegration(ctx context.Context, integrationID string) (map[string]any, error) {
	path := "/api/v1/integrations/capabilities"
	if iid := strings.TrimSpace(integrationID); iid != "" {
		q := url.Values{}
		q.Set("integration_id", iid)
		path += "?" + q.Encode()
	}
	return c.doJSON(ctx, http.MethodGet, path, nil)
}

// SetUICapabilities updates opt-in VMS UI Bridge capabilities via PUT /api/v1/integrations/capabilities,
// locally enforcing the 1..4 camera cap.
func (c *Client) SetUICapabilities(ctx context.Context, payload any) (map[string]any, error) {
	if err := validateUICapabilitiesPayload(payload); err != nil {
		return nil, err
	}
	return c.doJSON(ctx, http.MethodPut, "/api/v1/integrations/capabilities", payload)
}

// SetUICapabilitiesTyped updates opt-in VMS UI Bridge capabilities using a typed UICapabilitiesRequest.
func (c *Client) SetUICapabilitiesTyped(ctx context.Context, req UICapabilitiesRequest) (map[string]any, error) {
	return c.SetUICapabilities(ctx, req)
}

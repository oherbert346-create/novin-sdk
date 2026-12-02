package novin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultBridgeHeartbeatTTLSec   = 90
	defaultBridgeHeartbeatInterval = 20 * time.Second
	defaultBridgeToolDeadline      = 15 * time.Second
)

var defaultBridgeStreamEvents = []string{
	"tool.request",
	"ui.directive",
	"verdict.initial",
	"verdict.updated",
}

func decodeEventPayload(ev SSEEvent, dst any) error {
	if strings.TrimSpace(ev.RawData) != "" {
		return json.Unmarshal([]byte(ev.RawData), dst)
	}
	if ev.Data == nil {
		return errors.New("empty SSE event payload")
	}
	raw, err := json.Marshal(ev.Data)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

// DispatchSSEEvent routes a single SSE event to the appropriate typed callback:
//   - tool.request -> OnToolRequest
//   - ui.directive / ui.suggest -> validates 1..4 camera bounds & allowed actions -> OnUIDirective
//   - verdict.initial / verdict.updated / verdict.ready / verdict.final -> OnVerdict
//
// Returns (true, nil) when the event matched a recognized route (and passed validation),
// or (false, nil) when ignored/rejected by UI policy.
func DispatchSSEEvent(ctx context.Context, event SSEEvent, handlers SSEEventHandlers) (bool, error) {
	evName := strings.ToLower(strings.TrimSpace(event.Event))
	switch evName {
	case "tool.request":
		var payload ToolRequestPayload
		if err := decodeEventPayload(event, &payload); err != nil {
			return false, nil
		}
		if strings.TrimSpace(payload.CallID) == "" {
			return false, nil
		}
		if handlers.OnToolRequest != nil {
			if err := handlers.OnToolRequest(ctx, payload); err != nil {
				return true, err
			}
		}
		return true, nil

	case "ui.directive", "ui.suggest":
		var directive UIDirectivePayload
		if err := decodeEventPayload(event, &directive); err != nil {
			return false, nil
		}
		if !ValidateUIDirective(directive.Action, directive.CameraIDs) {
			return false, nil
		}
		if handlers.OnUIDirective != nil {
			if err := handlers.OnUIDirective(ctx, directive); err != nil {
				return true, err
			}
		}
		return true, nil

	case "verdict.initial", "verdict.updated", "verdict.ready", "verdict.final":
		if handlers.OnVerdict != nil {
			if err := handlers.OnVerdict(ctx, event); err != nil {
				return true, err
			}
		}
		return true, nil
	}
	return false, nil
}

// DispatchSSEEvent is a convenience method delegating to package-level DispatchSSEEvent.
func (c *Client) DispatchSSEEvent(ctx context.Context, event SSEEvent, handlers SSEEventHandlers) (bool, error) {
	return DispatchSSEEvent(ctx, event, handlers)
}

// CameraBridge is a turnkey 24/7 self-healing VMS camera provider & UI bridge runner.
// It validates camera descriptors locally, registers the provider (and optional UI
// capabilities), maintains a background heartbeat goroutine that automatically
// re-registers on HTTP 404, holds an unlimited-reconnect SSE stream, executes local
// camera tools bounded by deadline_ms, uploads JPEG/MP4 bytes via unauthenticated
// presigned PUT, and dispatches validated UI directives and verdicts.
type CameraBridge struct {
	client *Client
	opts   CameraBridgeOptions

	mu     sync.Mutex
	cancel context.CancelFunc
}

// NewCameraBridge validates configuration locally (including zero-credential camera checks)
// and constructs a ready-to-run CameraBridge.
func NewCameraBridge(client *Client, opts CameraBridgeOptions) (*CameraBridge, error) {
	if client == nil {
		return nil, errors.New("client must not be nil")
	}
	if strings.TrimSpace(opts.SiteID) == "" {
		return nil, errors.New("site_id must not be empty")
	}
	if err := ValidateCameras(opts.Cameras); err != nil {
		return nil, err
	}
	if opts.UICapabilities != nil {
		if err := ValidateUICapabilities(*opts.UICapabilities); err != nil {
			return nil, err
		}
	}
	return &CameraBridge{
		client: client,
		opts:   opts,
	}, nil
}

// NewCameraBridge constructs a CameraBridge bound to this Client.
func (c *Client) NewCameraBridge(opts CameraBridgeOptions) (*CameraBridge, error) {
	return NewCameraBridge(c, opts)
}

// Stop cancels a running CameraBridge loop cleanly.
func (b *CameraBridge) Stop() {
	b.mu.Lock()
	cancel := b.cancel
	b.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (b *CameraBridge) resolveCapabilities() []string {
	if len(b.opts.Capabilities) > 0 {
		out := make([]string, len(b.opts.Capabilities))
		copy(out, b.opts.Capabilities)
		return out
	}
	inferred := []string{"camera.list"}
	if b.opts.OnCaptureStill != nil {
		inferred = append(inferred, "camera.still")
	}
	if b.opts.OnCaptureClip != nil {
		inferred = append(inferred, "camera.clip")
	}
	if b.opts.OnPTZ != nil {
		inferred = append(inferred, "camera.ptz")
	}
	return inferred
}

func (b *CameraBridge) registerProviderAndUI(ctx context.Context) error {
	if err := ValidateCameras(b.opts.Cameras); err != nil {
		return err
	}
	ttl := b.opts.HeartbeatTTLSec
	if ttl <= 0 {
		ttl = defaultBridgeHeartbeatTTLSec
	}
	regReq := RegisterProviderRequest{
		SiteID:               strings.TrimSpace(b.opts.SiteID),
		IntegrationID:        strings.TrimSpace(b.opts.IntegrationID),
		Capabilities:         b.resolveCapabilities(),
		Cameras:              b.opts.Cameras,
		HeartbeatTTLSec:      ttl,
		WebhookDestinationID: strings.TrimSpace(b.opts.WebhookDestinationID),
	}
	if _, err := b.client.RegisterProviderTyped(ctx, regReq); err != nil {
		return err
	}
	if b.opts.UICapabilities != nil {
		uiReq := *b.opts.UICapabilities
		if strings.TrimSpace(uiReq.IntegrationID) == "" {
			uiReq.IntegrationID = strings.TrimSpace(b.opts.IntegrationID)
		}
		if _, err := b.client.SetUICapabilitiesTyped(ctx, uiReq); err != nil {
			return err
		}
	}
	return nil
}

func (b *CameraBridge) heartbeatInterval() time.Duration {
	if b.opts.HeartbeatInterval > 0 {
		return b.opts.HeartbeatInterval
	}
	if b.opts.HeartbeatTTLSec > 0 && b.opts.HeartbeatTTLSec < 40 {
		half := time.Duration(b.opts.HeartbeatTTLSec/2) * time.Second
		if half < 5*time.Second {
			return 5 * time.Second
		}
		return half
	}
	return defaultBridgeHeartbeatInterval
}

func (b *CameraBridge) reportError(err error) {
	if err != nil && b.opts.OnError != nil {
		b.opts.OnError(err)
	}
}

func (b *CameraBridge) runHeartbeatLoop(ctx context.Context) {
	interval := b.heartbeatInterval()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	hbReq := ProviderHeartbeatRequest{
		SiteID:        strings.TrimSpace(b.opts.SiteID),
		IntegrationID: strings.TrimSpace(b.opts.IntegrationID),
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, err := b.client.HeartbeatProviderTyped(ctx, hbReq)
			if err == nil {
				continue
			}
			if ctx.Err() != nil {
				return
			}
			var apiErr *APIError
			if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
				// Provider TTL expired or evicted during an extended WAN drop — self-heal immediately.
				if regErr := b.registerProviderAndUI(ctx); regErr != nil && ctx.Err() == nil {
					b.reportError(regErr)
				}
				continue
			}
			b.reportError(err)
		}
	}
}

func (b *CameraBridge) buildStreamOptions() StreamOptions {
	var base StreamOptions
	hasCustom := b.opts.StreamOptions != nil
	if hasCustom {
		base = *b.opts.StreamOptions
	}
	if strings.TrimSpace(base.SiteID) == "" {
		base.SiteID = strings.TrimSpace(b.opts.SiteID)
	}
	if strings.TrimSpace(base.IntegrationID) == "" {
		base.IntegrationID = strings.TrimSpace(b.opts.IntegrationID)
	}
	if len(base.Events) == 0 {
		base.Events = append([]string(nil), defaultBridgeStreamEvents...)
	}
	if !hasCustom {
		base.Reconnect = true
		base.MaxReconnects = -1 // Unlimited 24/7 reconnects
	} else if base.Reconnect && base.MaxReconnects == 0 {
		base.MaxReconnects = -1
	}
	return base
}

// Run registers the camera provider (and optional UI capabilities), launches the self-healing
// heartbeat goroutine, and runs the 24/7 SSE subscription loop until ctx is canceled, Stop()
// is called, or a non-retryable fatal error occurs.
func (b *CameraBridge) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	b.mu.Lock()
	b.cancel = cancel
	b.mu.Unlock()
	defer func() {
		cancel()
		b.mu.Lock()
		b.cancel = nil
		b.mu.Unlock()
	}()

	// 1. Validate locally and register provider (+ optional UI capabilities).
	if err := b.registerProviderAndUI(runCtx); err != nil {
		return err
	}

	// 2. Start background self-healing heartbeat goroutine.
	hbCtx, hbCancel := context.WithCancel(runCtx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		b.runHeartbeatLoop(hbCtx)
	}()

	defer func() {
		hbCancel()
		wg.Wait()
	}()

	// 3. Subscribe to unified SSE stream with unlimited 24/7 reconnects by default.
	streamOpts := b.buildStreamOptions()
	return b.client.SubscribeIncidents(runCtx, streamOpts, func(ev SSEEvent) error {
		_, err := b.HandleEvent(runCtx, ev)
		return err
	})
}

// HandleEvent dispatches a single SSE event through the bridge's tool, UI directive, and verdict handlers.
func (b *CameraBridge) HandleEvent(ctx context.Context, ev SSEEvent) (bool, error) {
	return DispatchSSEEvent(ctx, ev, SSEEventHandlers{
		OnToolRequest: b.HandleToolRequest,
		OnUIDirective: b.opts.OnUIDirective,
		OnVerdict:     b.opts.OnVerdict,
	})
}

// HandleToolRequest executes a single tool.request bounded by deadline_ms, uploads captured
// media via unauthenticated presigned PUT, and reports the result (or error/timeout) back to Novin.
func (b *CameraBridge) HandleToolRequest(ctx context.Context, req ToolRequestPayload) error {
	if strings.TrimSpace(req.CallID) == "" {
		return nil
	}
	deadline := b.opts.DefaultToolDeadline
	if req.DeadlineMs > 0 {
		deadline = time.Duration(req.DeadlineMs) * time.Millisecond
	}
	if deadline <= 0 {
		deadline = defaultBridgeToolDeadline
	}

	toolCtx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()

	toolName := strings.ToLower(strings.TrimSpace(req.Tool))
	var execErr error

	switch toolName {
	case "camera.still":
		execErr = b.executeCaptureTool(toolCtx, ctx, req, b.opts.OnCaptureStill, "image/jpeg")
	case "camera.clip":
		execErr = b.executeCaptureTool(toolCtx, ctx, req, b.opts.OnCaptureClip, "video/mp4")
	case "camera.list":
		execErr = b.executeListTool(toolCtx, ctx, req)
	case "camera.ptz":
		execErr = b.executePTZTool(toolCtx, ctx, req)
	default:
		return b.submitErrorResult(ctx, req.CallID, "unsupported_tool", fmt.Sprintf("Unsupported tool: %s", req.Tool))
	}

	if execErr == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(execErr, context.DeadlineExceeded) || errors.Is(toolCtx.Err(), context.DeadlineExceeded) {
		return b.submitErrorResult(
			ctx,
			req.CallID,
			"timeout",
			fmt.Sprintf("Tool execution exceeded deadline (%dms)", deadline.Milliseconds()),
		)
	}
	b.reportError(execErr)
	return b.submitErrorResult(ctx, req.CallID, "camera_error", sanitizeDetail(execErr.Error()))
}

func (b *CameraBridge) executeCaptureTool(
	toolCtx context.Context,
	outerCtx context.Context,
	req ToolRequestPayload,
	handler CameraCaptureHandler,
	defaultCT string,
) error {
	if handler == nil {
		return b.submitErrorResult(outerCtx, req.CallID, "unsupported_tool", fmt.Sprintf("No handler configured for %s", req.Tool))
	}
	capture, err := handler(toolCtx, req)
	if err != nil {
		return err
	}
	if capture == nil {
		return fmt.Errorf("capture handler for %s returned nil", req.Tool)
	}

	ct := strings.TrimSpace(capture.ContentType)
	if ct == "" {
		ct = defaultCT
	}
	mediaRef := strings.TrimSpace(capture.MediaRef)
	if mediaRef == "" {
		if strings.TrimSpace(req.UploadURL) != "" {
			if err := b.client.PutPresigned(toolCtx, req.UploadURL, capture.Bytes, req.UploadHeaders, ct); err != nil {
				return err
			}
			mediaRef = strings.TrimSpace(req.MediaRef)
		} else {
			intent, err := b.client.UploadMediaBytes(toolCtx, capture.Bytes, ct)
			if err != nil {
				return err
			}
			mediaRef = intent.MediaRef
		}
	}

	capturedAt := strings.TrimSpace(capture.CapturedAt)
	if capturedAt == "" {
		capturedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	_, err = b.client.SubmitToolResultTyped(outerCtx, req.CallID, SubmitToolResultRequest{
		Status:     "ok",
		MediaRef:   mediaRef,
		CapturedAt: capturedAt,
		Data:       capture.Data,
	})
	return err
}

func (b *CameraBridge) executeListTool(
	toolCtx context.Context,
	outerCtx context.Context,
	req ToolRequestPayload,
) error {
	cameras := b.opts.Cameras
	if b.opts.OnListCameras != nil {
		var err error
		cameras, err = b.opts.OnListCameras(toolCtx, req)
		if err != nil {
			return err
		}
	}
	if err := ValidateCameras(cameras); err != nil {
		return err
	}
	_, err := b.client.SubmitToolResultTyped(outerCtx, req.CallID, SubmitToolResultRequest{
		Status:     "ok",
		CapturedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Data:       map[string]any{"cameras": cameras},
	})
	return err
}

func (b *CameraBridge) executePTZTool(
	toolCtx context.Context,
	outerCtx context.Context,
	req ToolRequestPayload,
) error {
	if b.opts.OnPTZ == nil {
		return b.submitErrorResult(outerCtx, req.CallID, "unsupported_tool", "No PTZ handler configured")
	}
	data, err := b.opts.OnPTZ(toolCtx, req)
	if err != nil {
		return err
	}
	if data == nil {
		data = map[string]any{}
	}
	_, err = b.client.SubmitToolResultTyped(outerCtx, req.CallID, SubmitToolResultRequest{
		Status:     "ok",
		CapturedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Data:       data,
	})
	return err
}

func (b *CameraBridge) submitErrorResult(ctx context.Context, callID, errCode, errMsg string) error {
	msg := sanitizeDetail(errMsg)
	if len(msg) > 240 {
		msg = msg[:240]
	}
	_, err := b.client.SubmitToolResultTyped(ctx, callID, SubmitToolResultRequest{
		Status:       "error",
		ErrorCode:    errCode,
		ErrorMessage: msg,
	})
	return err
}

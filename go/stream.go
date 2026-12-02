package novin

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultSSEReconnectBase = 500 * time.Millisecond
	defaultSSEReconnectMax  = 15 * time.Second
	defaultSSEMaxReconnects = 5
)

func buildSSEEvent(eventID, eventName string, dataLines []string, retryMs int) SSEEvent {
	raw := strings.Join(dataLines, "\n")
	var parsed any = raw
	var obj any
	if err := json.Unmarshal([]byte(raw), &obj); err == nil {
		parsed = obj
	}
	return SSEEvent{
		ID:      eventID,
		Event:   eventName,
		Data:    parsed,
		RawData: raw,
		RetryMs: retryMs,
	}
}

func parseSSEField(line string, eventID *string, eventName *string, dataLines *[]string, retryMs *int) {
	field, val, found := strings.Cut(line, ":")
	if found && strings.HasPrefix(val, " ") {
		val = val[1:]
	}
	switch field {
	case "id":
		*eventID = strings.TrimSpace(val)
	case "event":
		if trimmed := strings.TrimSpace(val); trimmed != "" {
			*eventName = trimmed
		}
	case "data":
		*dataLines = append(*dataLines, val)
	case "retry":
		if parsed, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && parsed > 0 {
			*retryMs = parsed
		}
	}
}

// ParseSSELines parses a slice of SSE lines into events, skipping comment lines (such as
// ": keepalive"), supporting multi-line data frames, and flushing any trailing buffered
// event at EOF even without a trailing blank line.
func ParseSSELines(lines []string) []SSEEvent {
	var out []SSEEvent
	eventID := ""
	eventName := "message"
	retryMs := 0
	var dataLines []string

	flush := func() {
		if len(dataLines) == 0 {
			eventID = ""
			eventName = "message"
			retryMs = 0
			return
		}
		out = append(out, buildSSEEvent(eventID, eventName, dataLines, retryMs))
		eventID = ""
		eventName = "message"
		retryMs = 0
		dataLines = nil
	}

	for _, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r\n")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		parseSSEField(line, &eventID, &eventName, &dataLines, &retryMs)
	}
	flush()
	return out
}

// StreamReader incrementally decodes Server-Sent Events from an io.Reader.
type StreamReader struct {
	reader *bufio.Reader
	eof    bool
}

// NewStreamReader constructs an incremental SSE reader over r.
func NewStreamReader(r io.Reader) *StreamReader {
	return &StreamReader{
		reader: bufio.NewReaderSize(r, 64*1024),
	}
}

// Next returns the next parsed SSEEvent from the underlying stream, flushing any final
// buffered event at EOF even if the server closed without a trailing blank line.
// Returns io.EOF once all events have been drained.
func (sr *StreamReader) Next() (SSEEvent, error) {
	if sr.eof {
		return SSEEvent{}, io.EOF
	}
	eventID := ""
	eventName := "message"
	retryMs := 0
	var dataLines []string

	for {
		rawLine, err := sr.reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return SSEEvent{}, err
		}

		if len(rawLine) > 0 {
			line := strings.TrimRight(rawLine, "\r\n")
			if line == "" {
				if len(dataLines) > 0 {
					return buildSSEEvent(eventID, eventName, dataLines, retryMs), nil
				}
				eventID = ""
				eventName = "message"
				retryMs = 0
			} else if !strings.HasPrefix(line, ":") {
				parseSSEField(line, &eventID, &eventName, &dataLines, &retryMs)
			}
		}

		if errors.Is(err, io.EOF) {
			sr.eof = true
			if len(dataLines) > 0 {
				return buildSSEEvent(eventID, eventName, dataLines, retryMs), nil
			}
			return SSEEvent{}, io.EOF
		}
	}
}

// ParseSSEStream streams SSE events from r until EOF, ctx cancellation, or onEvent error.
func ParseSSEStream(ctx context.Context, r io.Reader, onEvent func(SSEEvent) error) error {
	sr := NewStreamReader(r)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		ev, err := sr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if onEvent != nil {
			if err := onEvent(ev); err != nil {
				return err
			}
		}
	}
}

func buildStreamPath(opts StreamOptions) string {
	q := url.Values{}
	if s := strings.TrimSpace(opts.SiteID); s != "" {
		q.Set("site_id", s)
	}
	if cam := strings.TrimSpace(opts.CameraID); cam != "" {
		q.Set("camera_id", cam)
	}
	if iid := strings.TrimSpace(opts.IntegrationID); iid != "" {
		q.Set("integration_id", iid)
	}
	if len(opts.Events) > 0 {
		var cleaned []string
		for _, ev := range opts.Events {
			if t := strings.TrimSpace(ev); t != "" {
				cleaned = append(cleaned, t)
			}
		}
		if len(cleaned) > 0 {
			q.Set("events", strings.Join(cleaned, ","))
		}
	}
	if opts.MaxEvents > 0 {
		q.Set("max_events", strconv.Itoa(opts.MaxEvents))
	}
	if opts.KeepaliveSec > 0 {
		q.Set("keepalive_sec", strconv.FormatFloat(opts.KeepaliveSec, 'f', -1, 64))
	}
	path := "/api/v1/incidents/stream"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	return path
}

func canReconnectSSE(opts StreamOptions, attempts int) bool {
	if !opts.Reconnect {
		return false
	}
	if opts.MaxReconnects < 0 {
		return true
	}
	limit := opts.MaxReconnects
	if limit == 0 {
		limit = defaultSSEMaxReconnects
	}
	return attempts < limit
}

func isRetryableSSEError(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		// Fail fast on 3xx redirects and non-retryable 4xx (401/403/404/422 etc.).
		if apiErr.StatusCode >= 300 && apiErr.StatusCode < 500 && apiErr.StatusCode != http.StatusTooManyRequests {
			return false
		}
		return apiErr.StatusCode == 0 || apiErr.StatusCode == http.StatusTooManyRequests || apiErr.StatusCode >= 500
	}
	return true
}

func (c *Client) openStreamWithRetryHint(
	ctx context.Context,
	path string,
	lastEventID string,
	maxDelay time.Duration,
) (*http.Response, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("User-Agent", "novin-sdk-go/"+SDKVersion)
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	if strings.TrimSpace(lastEventID) != "" {
		req.Header.Set("Last-Event-ID", strings.TrimSpace(lastEventID))
	}

	resp, err := c.streamClient.Do(req)
	if err != nil {
		isRedir, redirStatus, redirReqID := isRedirectResponseOrErr(resp, err)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if isRedir {
			return nil, 0, &APIError{
				StatusCode: redirStatus,
				Detail:     errRedirectBlocked.Error(),
				ErrorCode:  "redirect_blocked",
				RequestID:  redirReqID,
			}
		}
		return nil, 0, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		reqID := strings.TrimSpace(resp.Header.Get("X-Request-ID"))
		_ = resp.Body.Close()
		return nil, 0, &APIError{
			StatusCode: resp.StatusCode,
			Detail:     errRedirectBlocked.Error(),
			ErrorCode:  "redirect_blocked",
			RequestID:  reqID,
		}
	}
	if resp.StatusCode >= 400 {
		retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"), 0, maxDelay)
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return nil, retryAfter, extractAPIError(resp, raw)
	}
	return resp, 0, nil
}

// SubscribeIncidents opens a resumable 24/7 SSE subscription to GET /api/v1/incidents/stream.
// It automatically tracks Last-Event-ID, backs off with jitter and Retry-After on 429/5xx
// and transient drops, fails fast on 3xx/401/403/404/422, and supports unlimited reconnects
// when Reconnect is true and MaxReconnects < 0.
func (c *Client) SubscribeIncidents(
	ctx context.Context,
	opts StreamOptions,
	onEvent func(SSEEvent) error,
) error {
	lastEventID := strings.TrimSpace(opts.LastEventID)
	baseDelay := opts.ReconnectBaseDelay
	if baseDelay <= 0 {
		baseDelay = defaultSSEReconnectBase
	}
	maxDelay := opts.ReconnectMaxDelay
	if maxDelay <= 0 {
		maxDelay = defaultSSEReconnectMax
	}

	reconnectAttempts := 0
	consecutiveFailures := 0
	deliveredNonReady := 0
	path := buildStreamPath(opts)

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		resp, retryHint, err := c.openStreamWithRetryHint(ctx, path, lastEventID, maxDelay)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !isRetryableSSEError(err) || !canReconnectSSE(opts, reconnectAttempts) {
				return err
			}
			delay := retryHint
			if delay <= 0 {
				delay = computeBackoffDelay(baseDelay, consecutiveFailures, maxDelay)
			}
			reconnectAttempts++
			consecutiveFailures++
			if sleepErr := sleepWithContext(ctx, delay); sleepErr != nil {
				return sleepErr
			}
			continue
		}

		// Ensure resp.Body is closed promptly when ctx cancels even if blocked on Read.
		streamDone := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				_ = resp.Body.Close()
			case <-streamDone:
			}
		}()

		sr := NewStreamReader(resp.Body)
		var streamErr error
		var callbackErr error

		for {
			ev, readErr := sr.Next()
			if errors.Is(readErr, io.EOF) {
				break
			}
			if readErr != nil {
				streamErr = readErr
				break
			}

			consecutiveFailures = 0
			if ev.ID != "" {
				lastEventID = ev.ID
			}
			if ev.RetryMs > 0 {
				hint := time.Duration(ev.RetryMs) * time.Millisecond
				if hint > maxDelay {
					hint = maxDelay
				}
				baseDelay = hint
			}
			if !strings.EqualFold(ev.Event, "ready") {
				deliveredNonReady++
			}
			if onEvent != nil {
				if cbErr := onEvent(ev); cbErr != nil {
					callbackErr = cbErr
					break
				}
			}
			if opts.MaxEvents > 0 && deliveredNonReady >= opts.MaxEvents {
				break
			}
		}

		close(streamDone)
		_ = resp.Body.Close()

		if callbackErr != nil {
			return callbackErr
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if streamErr == nil && opts.MaxEvents > 0 && deliveredNonReady >= opts.MaxEvents {
			return nil
		}
		if !canReconnectSSE(opts, reconnectAttempts) {
			if streamErr != nil {
				return streamErr
			}
			return nil
		}

		delay := computeBackoffDelay(baseDelay, consecutiveFailures, maxDelay)
		reconnectAttempts++
		consecutiveFailures++
		if sleepErr := sleepWithContext(ctx, delay); sleepErr != nil {
			return sleepErr
		}
	}
}

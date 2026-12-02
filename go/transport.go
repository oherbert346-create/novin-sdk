package novin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultRestTimeout   = 15 * time.Second
	defaultUploadTimeout = 120 * time.Second
	maxRetryAfterDelay   = 5 * time.Second
)

var (
	errRedirectBlocked = errors.New("HTTP redirects are blocked to prevent credential leakage")
	bearerSanitizer    = regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._~+/=-]+`)
	whitespaceCollapse = regexp.MustCompile(`[\r\n\t]+`)
)

func sanitizeDetail(raw string) string {
	redacted := bearerSanitizer.ReplaceAllString(raw, "Bearer [REDACTED]")
	collapsed := strings.TrimSpace(whitespaceCollapse.ReplaceAllString(redacted, " "))
	if len(collapsed) > 512 {
		return collapsed[:512]
	}
	return collapsed
}

func blockRedirects(_ *http.Request, _ []*http.Request) error {
	return errRedirectBlocked
}

func validateAbsoluteURL(rawURL string, allowInsecureHTTP bool, fieldName string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("%s must not be empty", fieldName)
	}
	if strings.HasPrefix(trimmed, "//") {
		return nil, fmt.Errorf("%s must not be a protocol-relative URL", fieldName)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || parsed.Scheme == "" {
		return nil, fmt.Errorf("%s must be a valid absolute URL", fieldName)
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("%s must not embed credentials", fieldName)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme == "http" {
		if !allowInsecureHTTP {
			return nil, errors.New("HTTPS is required by default; set AllowInsecureHTTP=true to opt in")
		}
	} else if scheme != "https" {
		return nil, fmt.Errorf("unsupported %s scheme: %s", fieldName, parsed.Scheme)
	}
	return parsed, nil
}

func cloneClientWithRedirectBlock(src *http.Client, timeout time.Duration) *http.Client {
	if src == nil {
		return &http.Client{
			Timeout:       timeout,
			CheckRedirect: blockRedirects,
		}
	}
	copied := *src
	copied.Timeout = timeout
	copied.CheckRedirect = blockRedirects
	return &copied
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func cryptoJitterFactor() float64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 1.0
	}
	// Uniform in [0.85, 1.15]
	v := float64(binary.LittleEndian.Uint64(b[:])%10000) / 10000.0
	return 0.85 + 0.30*v
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func parseRetryAfter(raw string, fallback time.Duration, maxCap time.Duration) time.Duration {
	if maxCap <= 0 {
		maxCap = maxRetryAfterDelay
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed != "" {
		if secs, err := strconv.ParseFloat(trimmed, 64); err == nil && secs >= 0 {
			d := time.Duration(secs * float64(time.Second))
			if d > maxCap {
				return maxCap
			}
			return d
		}
		if t, err := http.ParseTime(trimmed); err == nil {
			d := time.Until(t)
			if d > 0 {
				if d > maxCap {
					return maxCap
				}
				return d
			}
			return 0
		}
	}
	if fallback > maxCap {
		return maxCap
	}
	return fallback
}

func computeBackoffDelay(base time.Duration, attempt int, maxCap time.Duration) time.Duration {
	if base <= 0 {
		base = 200 * time.Millisecond
	}
	if maxCap <= 0 {
		maxCap = maxRetryAfterDelay
	}
	shift := attempt
	if shift < 0 {
		shift = 0
	} else if shift > 6 {
		shift = 6
	}
	raw := time.Duration(float64(base*(1<<shift)) * cryptoJitterFactor())
	if raw > maxCap {
		return maxCap
	}
	return raw
}

func encodePathSegment(val, label string) (string, error) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return "", fmt.Errorf("%s must not be empty", label)
	}
	return url.PathEscape(trimmed), nil
}

func extractAPIError(resp *http.Response, raw []byte) *APIError {
	status := 0
	requestID := ""
	if resp != nil {
		status = resp.StatusCode
		requestID = strings.TrimSpace(resp.Header.Get("X-Request-ID"))
	}
	detail := string(raw)
	if strings.TrimSpace(detail) == "" {
		detail = fmt.Sprintf("HTTP %d", status)
	}
	errCode := ""
	var errObj map[string]any
	if len(raw) > 0 && json.Unmarshal(raw, &errObj) == nil {
		if d, ok := errObj["detail"].(string); ok && strings.TrimSpace(d) != "" {
			detail = d
		} else if arr, ok := errObj["detail"].([]any); ok && len(arr) > 0 {
			var parts []string
			for _, item := range arr {
				if m, ok := item.(map[string]any); ok {
					msg, _ := m["msg"].(string)
					var locParts []string
					if locs, ok := m["loc"].([]any); ok {
						for _, lp := range locs {
							locParts = append(locParts, fmt.Sprint(lp))
						}
					}
					if len(locParts) > 0 && msg != "" {
						parts = append(parts, strings.Join(locParts, ".")+": "+msg)
					} else if msg != "" {
						parts = append(parts, msg)
					}
				} else {
					parts = append(parts, fmt.Sprint(item))
				}
			}
			if len(parts) > 0 {
				detail = strings.Join(parts, "; ")
				if errCode == "" {
					errCode = "validation_error"
				}
			}
		} else if m, ok := errObj["message"].(string); ok && strings.TrimSpace(m) != "" {
			detail = m
		} else if t, ok := errObj["title"].(string); ok && strings.TrimSpace(t) != "" {
			detail = t
		}
		if ec, ok := errObj["error_code"].(string); ok && strings.TrimSpace(ec) != "" {
			errCode = strings.TrimSpace(ec)
		} else if ec, ok := errObj["code"].(string); ok && strings.TrimSpace(ec) != "" {
			errCode = strings.TrimSpace(ec)
		}
		if requestID == "" {
			if rid, ok := errObj["request_id"].(string); ok {
				requestID = strings.TrimSpace(rid)
			}
		}
	}
	return &APIError{
		StatusCode: status,
		Detail:     sanitizeDetail(detail),
		ErrorCode:  errCode,
		RequestID:  requestID,
		Body:       sanitizeDetail(string(raw)),
	}
}

func isRetryableStatus(status int) bool {
	return status == http.StatusTooManyRequests ||
		status == http.StatusInternalServerError ||
		status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable ||
		status == http.StatusGatewayTimeout
}

func isRedirectResponseOrErr(resp *http.Response, err error) (bool, int, string) {
	if errors.Is(err, errRedirectBlocked) {
		status := http.StatusFound
		reqID := ""
		if resp != nil {
			if resp.StatusCode >= 300 && resp.StatusCode < 400 {
				status = resp.StatusCode
			}
			reqID = strings.TrimSpace(resp.Header.Get("X-Request-ID"))
		}
		return true, status, reqID
	}
	if resp != nil && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return true, resp.StatusCode, strings.TrimSpace(resp.Header.Get("X-Request-ID"))
	}
	return false, 0, ""
}

func (c *Client) doRaw(
	ctx context.Context,
	method string,
	path string,
	body any,
	idempotencyKey string,
	includeAuth bool,
) ([]byte, error) {
	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return nil, err
		}
	}
	idemKey := strings.TrimSpace(idempotencyKey)
	if method == http.MethodPost && idemKey == "" {
		idemKey = newUUIDv4()
	}
	canRetryMethod := method != http.MethodPost || idemKey != ""

	maxAttempts := c.maxRetries
	if !canRetryMethod {
		maxAttempts = 0
	}

	for attempt := 0; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var reader io.Reader
		if bodyBytes != nil {
			reader = bytes.NewReader(bodyBytes)
		}
		attemptCtx, cancel := context.WithTimeout(ctx, c.timeout)
		req, err := http.NewRequestWithContext(attemptCtx, method, c.baseURL+path, reader)
		if err != nil {
			cancel()
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "novin-sdk-go/"+SDKVersion)
		if bodyBytes != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if includeAuth && c.apiKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.apiKey)
		}
		if idemKey != "" {
			req.Header.Set("Idempotency-Key", idemKey)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			isRedir, redirStatus, redirReqID := isRedirectResponseOrErr(resp, err)
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			cancel()
			if isRedir {
				return nil, &APIError{
					StatusCode: redirStatus,
					Detail:     errRedirectBlocked.Error(),
					ErrorCode:  "redirect_blocked",
					RequestID:  redirReqID,
				}
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if attempt < maxAttempts {
				delay := computeBackoffDelay(200*time.Millisecond, attempt, maxRetryAfterDelay)
				if sleepErr := sleepWithContext(ctx, delay); sleepErr != nil {
					return nil, sleepErr
				}
				continue
			}
			if errors.Is(err, context.DeadlineExceeded) {
				return nil, &APIError{
					StatusCode: 0,
					Detail:     "Request timed out",
					ErrorCode:  "timeout",
				}
			}
			return nil, &APIError{
				StatusCode: 0,
				Detail:     sanitizeDetail(err.Error()),
				ErrorCode:  "transport_error",
			}
		}

		raw, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		cancel()

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return nil, &APIError{
				StatusCode: resp.StatusCode,
				Detail:     errRedirectBlocked.Error(),
				ErrorCode:  "redirect_blocked",
				RequestID:  strings.TrimSpace(resp.Header.Get("X-Request-ID")),
			}
		}
		if isRetryableStatus(resp.StatusCode) && attempt < maxAttempts {
			fallback := computeBackoffDelay(200*time.Millisecond, attempt, maxRetryAfterDelay)
			delay := parseRetryAfter(resp.Header.Get("Retry-After"), fallback, maxRetryAfterDelay)
			if sleepErr := sleepWithContext(ctx, delay); sleepErr != nil {
				return nil, sleepErr
			}
			continue
		}
		if resp.StatusCode >= 400 {
			return nil, extractAPIError(resp, raw)
		}
		if readErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if attempt < maxAttempts {
				delay := computeBackoffDelay(200*time.Millisecond, attempt, maxRetryAfterDelay)
				if sleepErr := sleepWithContext(ctx, delay); sleepErr != nil {
					return nil, sleepErr
				}
				continue
			}
			return nil, &APIError{
				StatusCode: 0,
				Detail:     sanitizeDetail(readErr.Error()),
				ErrorCode:  "transport_error",
			}
		}
		return raw, nil
	}
	return nil, &APIError{StatusCode: 0, Detail: "retry loop exhausted", ErrorCode: "transport_error"}
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any) (map[string]any, error) {
	return c.doJSONWithOptions(ctx, method, path, body, "", true)
}

func (c *Client) doJSONWithOptions(
	ctx context.Context,
	method string,
	path string,
	body any,
	idempotencyKey string,
	includeAuth bool,
) (map[string]any, error) {
	raw, err := c.doRaw(ctx, method, path, body, idempotencyKey, includeAuth)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		var arr []any
		if arrErr := json.Unmarshal(raw, &arr); arrErr == nil {
			return map[string]any{"items": arr}, nil
		}
		return map[string]any{"raw": string(raw)}, nil
	}
	return out, nil
}

func (c *Client) doTyped(
	ctx context.Context,
	method string,
	path string,
	body any,
	out any,
	idempotencyKey string,
	includeAuth bool,
) error {
	raw, err := c.doRaw(ctx, method, path, body, idempotencyKey, includeAuth)
	if err != nil {
		return err
	}
	if out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return &APIError{
			StatusCode: 0,
			Detail:     sanitizeDetail(fmt.Sprintf("failed to decode response: %v", err)),
			ErrorCode:  "deserialization_error",
		}
	}
	return nil
}

func (c *Client) resolvePresignedUploadURL(uploadURL string) (string, error) {
	trimmed := strings.TrimSpace(uploadURL)
	if trimmed == "" {
		return "", errors.New("upload_url must not be empty")
	}
	if strings.HasPrefix(trimmed, "//") {
		return "", errors.New("upload_url must not be a protocol-relative URL")
	}
	if strings.HasPrefix(trimmed, "/") {
		rel, err := url.Parse(trimmed)
		if err != nil || rel.Scheme != "" || rel.Host != "" || rel.User != nil {
			return "", errors.New("upload_url relative path is invalid")
		}
		if strings.Contains(rel.Path, "..") || strings.Contains(trimmed, "\\") {
			return "", errors.New("upload_url relative path must not contain traversal segments")
		}
		base, err := url.Parse(c.baseURL)
		if err != nil {
			return "", err
		}
		resolved := base.ResolveReference(rel)
		if resolved.Host != base.Host || resolved.Scheme != base.Scheme {
			return "", errors.New("upload_url relative path must resolve to the same origin")
		}
		return resolved.String(), nil
	}
	parsed, err := validateAbsoluteURL(trimmed, c.allowInsecureHTTP, "upload_url")
	if err != nil {
		return "", err
	}
	return parsed.String(), nil
}

// PutPresigned uploads raw bytes to a presigned upload URL using the isolated unauthenticated
// upload client. It blocks redirects, rejects protocol-relative and insecure HTTP URLs (unless
// AllowInsecureHTTP is enabled), and NEVER sends an Authorization header.
func (c *Client) PutPresigned(
	ctx context.Context,
	uploadURL string,
	data []byte,
	headers map[string]string,
	contentType string,
) error {
	if len(data) == 0 {
		return errors.New("upload payload must not be empty")
	}
	targetURL, err := c.resolvePresignedUploadURL(uploadURL)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(data))
	req.Header.Set("User-Agent", "novin-sdk-go/"+SDKVersion)

	effectiveCT := strings.TrimSpace(contentType)
	if effectiveCT == "" {
		effectiveCT = "application/octet-stream"
	}
	req.Header.Set("Content-Type", effectiveCT)

	for k, v := range headers {
		trimmedKey := strings.TrimSpace(k)
		if trimmedKey == "" {
			continue
		}
		// Never forward Authorization or spoofed Content-Length on presigned uploads.
		if strings.EqualFold(trimmedKey, "Authorization") || strings.EqualFold(trimmedKey, "Content-Length") {
			continue
		}
		if strings.EqualFold(trimmedKey, "Content-Type") {
			if strings.TrimSpace(v) != "" {
				req.Header.Set("Content-Type", strings.TrimSpace(v))
			}
			continue
		}
		req.Header.Set(trimmedKey, v)
	}
	// Guarantee no Authorization header is ever present.
	req.Header.Del("Authorization")

	resp, err := c.uploadClient.Do(req)
	if err != nil {
		isRedir, redirStatus, redirReqID := isRedirectResponseOrErr(resp, err)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if isRedir {
			return &APIError{
				StatusCode: redirStatus,
				Detail:     errRedirectBlocked.Error(),
				ErrorCode:  "redirect_blocked",
				RequestID:  redirReqID,
			}
		}
		return err
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return &APIError{
			StatusCode: resp.StatusCode,
			Detail:     errRedirectBlocked.Error(),
			ErrorCode:  "redirect_blocked",
			RequestID:  strings.TrimSpace(resp.Header.Get("X-Request-ID")),
		}
	}
	if resp.StatusCode >= 400 {
		return extractAPIError(resp, raw)
	}
	return nil
}

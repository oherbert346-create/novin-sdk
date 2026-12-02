package novin

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// DefaultWebhookToleranceSec is the default clock-skew and replay window (5 minutes).
const DefaultWebhookToleranceSec int64 = 300

// ValidateUIDirective enforces the opt-in UI Bridge safety policy:
// only allowlisted actions are accepted, human-only alarm disposition verbs are rejected,
// camera counts are capped at 4, and open_cameras requires 1..4 non-empty camera IDs.
func ValidateUIDirective(action string, cameraIDs []string) bool {
	act := strings.ToLower(strings.TrimSpace(action))
	if act == "" || !AllowedUIActions[act] {
		return false
	}
	for _, word := range HumanOnlyUIWords {
		if strings.Contains(act, word) {
			return false
		}
	}
	count := 0
	for _, c := range cameraIDs {
		if strings.TrimSpace(c) != "" {
			count++
		}
	}
	if act == "open_cameras" && count == 0 {
		return false
	}
	return count <= 4
}

// SignV1Rotated computes the lowercase hex HMAC-SHA256 digest of "<timestamp>.<rawBody>".
func SignV1Rotated(rawBody []byte, secret string, timestamp int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10) + "."))
	mac.Write(rawBody)
	return hex.EncodeToString(mac.Sum(nil))
}

// SignV1RotatedHeader builds the X-Novin-Signature-256 header value ("t=<ts>,v1=<hex>[,v1=<hex>]")
// for one or more rotation secrets.
func SignV1RotatedHeader(rawBody []byte, timestamp int64, secrets ...string) string {
	parts := []string{"t=" + strconv.FormatInt(timestamp, 10)}
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		parts = append(parts, "v1="+SignV1Rotated(rawBody, sec, timestamp))
	}
	return strings.Join(parts, ",")
}

// SignV2 computes the X-Novin-Signature-V2 header value ("sha256=<hex>[,sha256=<hex>]")
// for one or more secrets using "<timestamp>.<rawBody>".
func SignV2(rawBody []byte, timestamp int64, secrets ...string) string {
	var parts []string
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		parts = append(parts, "sha256="+SignV1Rotated(rawBody, sec, timestamp))
	}
	return strings.Join(parts, ",")
}

func signLegacy(rawBody []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(rawBody)
	return hex.EncodeToString(mac.Sum(nil))
}

// BuildWebhookHeaders generates standard Novin webhook headers using X-Novin-Signature-256
// (dual-secret rotation format when PreviousSecret is non-empty).
func BuildWebhookHeaders(opts BuildWebhookHeadersOptions) (http.Header, error) {
	if opts.Secret == "" {
		return nil, errors.New("webhook secret must not be empty")
	}
	ts := opts.Timestamp
	if ts == 0 {
		ts = time.Now().Unix()
	}
	tsStr := strconv.FormatInt(ts, 10)
	deliveryID := strings.TrimSpace(opts.DeliveryID)
	if deliveryID == "" {
		deliveryID = "deliv_" + newUUIDv4()
	}

	secrets := []string{opts.Secret}
	if opts.PreviousSecret != "" {
		secrets = append(secrets, opts.PreviousSecret)
	}
	sigHeader := SignV1RotatedHeader(opts.RawBody, ts, secrets...)

	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("X-Novin-Event", opts.EventType)
	h.Set("X-Novin-Timestamp", tsStr)
	h.Set("X-Novin-Delivery-Id", deliveryID)
	h.Set("X-Novin-Signature-256", sigHeader)
	if strings.TrimSpace(opts.DestinationID) != "" {
		h.Set("X-Novin-Destination-Id", strings.TrimSpace(opts.DestinationID))
	}
	if strings.TrimSpace(opts.SiteID) != "" {
		h.Set("X-Novin-Site-Id", strings.TrimSpace(opts.SiteID))
	}
	if strings.TrimSpace(opts.CameraID) != "" {
		h.Set("X-Novin-Camera-Id", strings.TrimSpace(opts.CameraID))
	}
	return h, nil
}

func getHeaderCaseInsensitive(headers http.Header, name string) string {
	if len(headers) == 0 {
		return ""
	}
	if val := headers.Get(name); val != "" {
		return strings.TrimSpace(val)
	}
	for k, vals := range headers {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			return strings.TrimSpace(vals[0])
		}
	}
	return ""
}

func absInt64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func webhookFail(category, message, scheme, eventType, deliveryID string) WebhookVerificationResult {
	return WebhookVerificationResult{
		OK:            false,
		Scheme:        scheme,
		Event:         eventType,
		DeliveryID:    deliveryID,
		ErrorCategory: category,
		Reason:        category,
		Message:       message,
	}
}

func extractBodySiteAndCamera(rawBody []byte) (siteIDs []string, cameraIDs []string, ok bool) {
	if len(rawBody) == 0 {
		return nil, nil, false
	}
	var root map[string]any
	if err := json.Unmarshal(rawBody, &root); err != nil || root == nil {
		return nil, nil, false
	}
	collect := func(obj map[string]any) {
		if obj == nil {
			return
		}
		if s, ok := obj["site_id"].(string); ok && strings.TrimSpace(s) != "" {
			siteIDs = append(siteIDs, strings.TrimSpace(s))
		}
		if c, ok := obj["camera_id"].(string); ok && strings.TrimSpace(c) != "" {
			cameraIDs = append(cameraIDs, strings.TrimSpace(c))
		}
	}

	// Inspect nested containers first (event, site, incident) and top-level fields.
	for _, key := range []string{"event", "site", "incident"} {
		if sub, ok := root[key].(map[string]any); ok {
			collect(sub)
		}
	}
	collect(root)
	return siteIDs, cameraIDs, true
}

func verifyHeaderBodyConsistency(
	rawBody []byte,
	headerSiteID string,
	headerCameraID string,
	scheme string,
	eventType string,
	deliveryID string,
) *WebhookVerificationResult {
	if headerSiteID == "" && headerCameraID == "" {
		return nil
	}
	bodySiteIDs, bodyCameraIDs, ok := extractBodySiteAndCamera(rawBody)
	if !ok {
		return nil
	}
	if headerSiteID != "" {
		for _, bodySite := range bodySiteIDs {
			if bodySite != "" && headerSiteID != bodySite {
				res := webhookFail(
					"header_body_mismatch",
					"X-Novin-Site-Id header does not match signed body site_id",
					scheme,
					eventType,
					deliveryID,
				)
				return &res
			}
		}
	}
	if headerCameraID != "" {
		for _, bodyCam := range bodyCameraIDs {
			if bodyCam != "" && headerCameraID != bodyCam {
				res := webhookFail(
					"header_body_mismatch",
					"X-Novin-Camera-Id header does not match signed body camera_id",
					scheme,
					eventType,
					deliveryID,
				)
				return &res
			}
		}
	}
	return nil
}

// VerifyWebhook verifies a Novin webhook delivery against one or more secrets with full
// conformance support for X-Novin-Signature-256 (v1_rotated), X-Novin-Signature-V2 (v2),
// opt-in legacy X-Novin-Signature, clock-skew tolerance, flat+nested header-vs-body
// anti-spoofing, and post-crypto fail-closed replay deduplication.
func VerifyWebhook(
	rawBody []byte,
	headers http.Header,
	secrets []string,
	opts *VerifyWebhookOptions,
) WebhookVerificationResult {
	var cfg VerifyWebhookOptions
	if opts != nil {
		cfg = *opts
	}
	if cfg.ToleranceSec <= 0 {
		cfg.ToleranceSec = DefaultWebhookToleranceSec
	}
	nowTs := cfg.NowTs
	if nowTs == 0 {
		nowTs = time.Now().Unix()
	}

	sig256 := getHeaderCaseInsensitive(headers, "X-Novin-Signature-256")
	sigV2 := getHeaderCaseInsensitive(headers, "X-Novin-Signature-V2")
	sigLegacy := getHeaderCaseInsensitive(headers, "X-Novin-Signature")
	tsHeader := getHeaderCaseInsensitive(headers, "X-Novin-Timestamp")
	eventType := getHeaderCaseInsensitive(headers, "X-Novin-Event")
	deliveryID := getHeaderCaseInsensitive(headers, "X-Novin-Delivery-Id")
	headerSiteID := getHeaderCaseInsensitive(headers, "X-Novin-Site-Id")
	headerCameraID := getHeaderCaseInsensitive(headers, "X-Novin-Camera-Id")

	var activeSecrets []string
	for _, s := range secrets {
		if s != "" {
			activeSecrets = append(activeSecrets, s)
		}
	}

	var scheme string

	switch {
	case sig256 != "":
		scheme = "v1_rotated"
		var tsVal int64
		hasTS := false
		var sigs []string
		for _, rawPart := range strings.Split(sig256, ",") {
			part := strings.TrimSpace(rawPart)
			if part == "" {
				continue
			}
			k, v, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if k == "t" {
				if parsed, err := strconv.ParseInt(v, 10, 64); err == nil {
					tsVal = parsed
					hasTS = true
				}
			} else if k == "v1" && v != "" {
				sigs = append(sigs, strings.ToLower(v))
			}
		}
		if !hasTS || len(sigs) == 0 {
			return webhookFail("malformed_header", "Malformed X-Novin-Signature-256 header", scheme, eventType, deliveryID)
		}
		if absInt64(nowTs-tsVal) > cfg.ToleranceSec {
			return webhookFail("expired_timestamp", "Webhook timestamp is outside tolerance window", scheme, eventType, deliveryID)
		}
		matched := false
		for _, sec := range activeSecrets {
			expected := []byte(SignV1Rotated(rawBody, sec, tsVal))
			for _, cand := range sigs {
				if hmac.Equal(expected, []byte(cand)) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return webhookFail("invalid_signature", "Webhook signature verification failed", scheme, eventType, deliveryID)
		}

	case sigV2 != "":
		scheme = "v2"
		tsVal, err := strconv.ParseInt(tsHeader, 10, 64)
		if tsHeader == "" || err != nil {
			return webhookFail("malformed_header", "Missing or invalid X-Novin-Timestamp for V2 signature", scheme, eventType, deliveryID)
		}
		var sigs []string
		for _, rawPart := range strings.Split(sigV2, ",") {
			part := strings.TrimSpace(rawPart)
			if part == "" {
				continue
			}
			if len(part) <= len("sha256=") || !strings.EqualFold(part[:7], "sha256=") {
				return webhookFail("malformed_header", "Malformed X-Novin-Signature-V2 header", scheme, eventType, deliveryID)
			}
			digest := strings.ToLower(strings.TrimSpace(part[7:]))
			if digest == "" {
				return webhookFail("malformed_header", "Malformed X-Novin-Signature-V2 header", scheme, eventType, deliveryID)
			}
			sigs = append(sigs, digest)
		}
		if len(sigs) == 0 {
			return webhookFail("malformed_header", "Malformed X-Novin-Signature-V2 header", scheme, eventType, deliveryID)
		}
		if absInt64(nowTs-tsVal) > cfg.ToleranceSec {
			return webhookFail("expired_timestamp", "Webhook timestamp is outside tolerance window", scheme, eventType, deliveryID)
		}
		matched := false
		for _, sec := range activeSecrets {
			expected := []byte(SignV1Rotated(rawBody, sec, tsVal))
			for _, cand := range sigs {
				if hmac.Equal(expected, []byte(cand)) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return webhookFail("invalid_signature", "Webhook V2 signature verification failed", scheme, eventType, deliveryID)
		}

	case sigLegacy != "":
		scheme = "legacy"
		if !cfg.AllowLegacyV1 {
			return webhookFail("legacy_disabled", "Legacy X-Novin-Signature verification is disabled by default", scheme, eventType, deliveryID)
		}
		provided := strings.TrimSpace(sigLegacy)
		if len(provided) >= 7 && strings.EqualFold(provided[:7], "sha256=") {
			provided = strings.TrimSpace(provided[7:])
		}
		provided = strings.ToLower(provided)
		if provided == "" {
			return webhookFail("malformed_header", "Malformed legacy X-Novin-Signature header", scheme, eventType, deliveryID)
		}
		matched := false
		for _, sec := range activeSecrets {
			expected := []byte(signLegacy(rawBody, sec))
			if hmac.Equal(expected, []byte(provided)) {
				matched = true
				break
			}
		}
		if !matched {
			return webhookFail("invalid_signature", "Legacy webhook signature verification failed", scheme, eventType, deliveryID)
		}

	default:
		return webhookFail("missing_signature", "Missing webhook signature header", "", eventType, deliveryID)
	}

	// Header-vs-body anti-spoofing check (flat and nested).
	if mismatch := verifyHeaderBodyConsistency(rawBody, headerSiteID, headerCameraID, scheme, eventType, deliveryID); mismatch != nil {
		return *mismatch
	}

	// Post-crypto & post-consistency fail-closed replay check.
	if cfg.ReplayCheck != nil {
		if deliveryID == "" {
			return webhookFail("missing_delivery_id", "X-Novin-Delivery-Id header is required when ReplayCheck is configured", scheme, eventType, deliveryID)
		}
		seen, err := cfg.ReplayCheck(deliveryID)
		if err != nil {
			return webhookFail("replay_check_error", fmt.Sprintf("Replay check failed: %v", err), scheme, eventType, deliveryID)
		}
		if seen {
			return webhookFail("replay_detected", fmt.Sprintf("Duplicate webhook delivery detected: %s", deliveryID), scheme, eventType, deliveryID)
		}
	}

	return WebhookVerificationResult{
		OK:         true,
		Scheme:     scheme,
		Event:      eventType,
		DeliveryID: deliveryID,
	}
}

// VerifyWebhookStrict behaves identically to VerifyWebhook but returns a typed
// *WebhookVerificationError when verification fails.
func VerifyWebhookStrict(
	rawBody []byte,
	headers http.Header,
	secrets []string,
	opts *VerifyWebhookOptions,
) (WebhookVerificationResult, error) {
	res := VerifyWebhook(rawBody, headers, secrets, opts)
	if !res.OK {
		return res, &WebhookVerificationError{
			ErrorCategory: res.ErrorCategory,
			Message:       res.Message,
			Scheme:        res.Scheme,
			Event:         res.Event,
			DeliveryID:    res.DeliveryID,
		}
	}
	return res, nil
}

// VerifyWebhookSignature is the backwards-compatible webhook verification helper.
// Note: replayCheck returns true to accept a fresh delivery and false to reject a replay.
func VerifyWebhookSignature(
	rawBody []byte,
	headers http.Header,
	secret string,
	toleranceSec int64,
	nowTs int64,
	replayCheck func(deliveryID string) bool,
) WebhookVerificationResult {
	opts := &VerifyWebhookOptions{
		ToleranceSec: toleranceSec,
		NowTs:        nowTs,
	}
	if replayCheck != nil {
		opts.ReplayCheck = func(deliveryID string) (bool, error) {
			return !replayCheck(deliveryID), nil
		}
	}
	return VerifyWebhook(rawBody, headers, []string{secret}, opts)
}

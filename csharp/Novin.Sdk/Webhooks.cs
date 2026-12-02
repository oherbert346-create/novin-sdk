using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Novin.Sdk;

public static class WebhookSecurity
{
    public static readonly string[] HumanOnlyUiWords =
    {
        "resolve",
        "dismiss",
        "escalate",
        "acknowledge",
        "steer",
        "recheck"
    };

    public static readonly HashSet<string> AllowedUiActions =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "open_cameras",
            "open_investigation_panel",
            "highlight_evidence",
            "show_suggestion"
        };

    public static bool ValidateUiDirective(string action, IEnumerable<string>? cameraIds = null)
    {
        var act = (action ?? string.Empty).Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(act) || !AllowedUiActions.Contains(act))
            return false;

        foreach (var word in HumanOnlyUiWords)
        {
            if (NetCompat.ContainsIgnoreCase(act, word))
                return false;
        }

        var count = (cameraIds ?? Array.Empty<string>()).Count(c => !string.IsNullOrWhiteSpace(c));
        if (act == "open_cameras")
            return count >= 1 && count <= 4;

        return count >= 0 && count <= 4;
    }

    public static IEnumerable<SseEvent> ParseSseLines(IEnumerable<string> lines) =>
        StreamResource.ParseSseLines(lines);

    public static string SignV1Rotated(byte[] rawBody, string secret, long timestamp)
    {
        if (rawBody is null) throw new ArgumentNullException(nameof(rawBody));
        if (secret is null) throw new ArgumentNullException(nameof(secret));

        var prefix = Encoding.ASCII.GetBytes($"{timestamp.ToString(CultureInfo.InvariantCulture)}.");
        var signed = new byte[prefix.Length + rawBody.Length];
        Buffer.BlockCopy(prefix, 0, signed, 0, prefix.Length);
        Buffer.BlockCopy(rawBody, 0, signed, prefix.Length, rawBody.Length);
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        return NetCompat.ToLowerHex(hmac.ComputeHash(signed));
    }

    internal static string SignLegacy(byte[] rawBody, string secret)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        return NetCompat.ToLowerHex(hmac.ComputeHash(rawBody));
    }

    public static Dictionary<string, string> BuildHeaders(BuildWebhookHeadersOptions options)
    {
        if (options is null) throw new ArgumentNullException(nameof(options));
        if (options.RawBody is null) throw new ArgumentNullException(nameof(options.RawBody));
        if (string.IsNullOrEmpty(options.Secret))
            throw new ArgumentException("Secret must not be empty.", nameof(options));

        var ts = options.Timestamp ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var tsStr = ts.ToString(CultureInfo.InvariantCulture);
        var sigCurrent = SignV1Rotated(options.RawBody, options.Secret, ts);
        var sigHeader = string.IsNullOrEmpty(options.PreviousSecret)
            ? $"t={tsStr},v1={sigCurrent}"
            : $"t={tsStr},v1={sigCurrent},v1={SignV1Rotated(options.RawBody, options.PreviousSecret!, ts)}";

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Content-Type"] = "application/json",
            ["X-Novin-Event"] = options.EventType ?? string.Empty,
            ["X-Novin-Timestamp"] = tsStr,
            ["X-Novin-Delivery-Id"] = options.DeliveryId ?? string.Empty,
            ["X-Novin-Signature-256"] = sigHeader,
        };

        if (!string.IsNullOrWhiteSpace(options.SiteId))
            headers["X-Novin-Site-Id"] = options.SiteId!.Trim();
        if (!string.IsNullOrWhiteSpace(options.CameraId))
            headers["X-Novin-Camera-Id"] = options.CameraId!.Trim();

        return headers;
    }

    public static WebhookVerificationResult Verify(VerifyWebhookOptions options)
    {
        var result = VerifySignature(options);
        if (!result.Ok)
        {
            throw new WebhookVerificationException(
                result.ErrorCategory,
                result.Message,
                result.Scheme,
                result.Event,
                result.DeliveryId);
        }
        return result;
    }

    public static WebhookVerificationResult VerifySignature(VerifyWebhookOptions options)
    {
        if (options is null) throw new ArgumentNullException(nameof(options));
        return VerifyCore(
            options.RawBody ?? Array.Empty<byte>(),
            options.Headers ?? Array.Empty<KeyValuePair<string, string>>(),
            options.Secret ?? string.Empty,
            options.ToleranceSec,
            options.NowTs,
            options.AllowLegacy,
            options.ReplayCheck);
    }

    public static WebhookVerificationResult VerifySignature(
        byte[] rawBody,
        IDictionary<string, string> headers,
        string secret,
        int toleranceSec = 300,
        long? nowTs = null,
        Func<string, bool>? replayCheck = null,
        bool allowLegacy = false)
    {
        return VerifyCore(
            rawBody ?? Array.Empty<byte>(),
            headers ?? (IEnumerable<KeyValuePair<string, string>>)Array.Empty<KeyValuePair<string, string>>(),
            secret ?? string.Empty,
            toleranceSec,
            nowTs,
            allowLegacy,
            replayCheck);
    }

    private static WebhookVerificationResult VerifyCore(
        byte[] rawBody,
        IEnumerable<KeyValuePair<string, string>> headers,
        string secret,
        int toleranceSec,
        long? nowTs,
        bool allowLegacy,
        Func<string, bool>? replayCheck)
    {
        var norm = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kv in headers)
        {
            if (kv.Key is not null)
                norm[kv.Key] = kv.Value ?? string.Empty;
        }

        string GetHeader(string name) =>
            norm.TryGetValue(name, out var val) ? (val ?? string.Empty).Trim() : string.Empty;

        var sig256 = GetHeader("X-Novin-Signature-256");
        var sigV2 = GetHeader("X-Novin-Signature-V2");
        var sigLegacy = GetHeader("X-Novin-Signature");
        var tsHeader = GetHeader("X-Novin-Timestamp");
        var eventType = GetHeader("X-Novin-Event");
        var deliveryId = GetHeader("X-Novin-Delivery-Id");
        var headerSiteId = GetHeader("X-Novin-Site-Id");
        var headerCameraId = GetHeader("X-Novin-Camera-Id");

        var now = nowTs ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string scheme;

        if (!string.IsNullOrEmpty(sig256))
        {
            scheme = "v1_rotated";
            long? ts = null;
            var sigs = new List<string>();
            foreach (var rawPart in sig256.Split(','))
            {
                var part = rawPart.Trim();
                if (part.Length == 0) continue;
                var idx = part.IndexOf('=');
                if (idx <= 0) continue;
                var k = part.Substring(0, idx).Trim();
                var v = part.Substring(idx + 1).Trim();
                if (k == "t" && long.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedTs))
                    ts = parsedTs;
                else if (k == "v1" && !string.IsNullOrEmpty(v))
                    sigs.Add(v);
            }

            if (ts is null || sigs.Count == 0)
            {
                return Fail("malformed_header", "Malformed X-Novin-Signature-256 header", scheme, eventType, deliveryId);
            }

            if (Math.Abs(now - ts.Value) > toleranceSec)
            {
                return Fail("expired_timestamp", "Webhook timestamp is outside tolerance window", scheme, eventType, deliveryId);
            }

            var expected = Encoding.ASCII.GetBytes(SignV1Rotated(rawBody, secret, ts.Value));
            var matched = false;
            foreach (var cand in sigs)
            {
                var candBytes = Encoding.ASCII.GetBytes(cand.ToLowerInvariant());
                if (NetCompat.FixedTimeEquals(candBytes, expected))
                {
                    matched = true;
                    break;
                }
            }

            if (!matched)
            {
                return Fail("invalid_signature", "Webhook signature verification failed", scheme, eventType, deliveryId);
            }
        }
        else if (!string.IsNullOrEmpty(sigV2))
        {
            scheme = "v2";
            if (string.IsNullOrEmpty(tsHeader)
                || !long.TryParse(tsHeader, NumberStyles.Integer, CultureInfo.InvariantCulture, out var ts))
            {
                return Fail("malformed_header", "Missing or invalid X-Novin-Timestamp for V2 signature", scheme, eventType, deliveryId);
            }

            const string prefix = "sha256=";
            if (!sigV2.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) || sigV2.Length <= prefix.Length)
            {
                return Fail("malformed_header", "Malformed X-Novin-Signature-V2 header", scheme, eventType, deliveryId);
            }

            if (Math.Abs(now - ts) > toleranceSec)
            {
                return Fail("expired_timestamp", "Webhook timestamp is outside tolerance window", scheme, eventType, deliveryId);
            }

            var providedHex = sigV2.Substring(prefix.Length).Trim().ToLowerInvariant();
            var expected = Encoding.ASCII.GetBytes(SignV1Rotated(rawBody, secret, ts));
            var provided = Encoding.ASCII.GetBytes(providedHex);
            if (!NetCompat.FixedTimeEquals(provided, expected))
            {
                return Fail("invalid_signature", "Webhook V2 signature verification failed", scheme, eventType, deliveryId);
            }
        }
        else if (!string.IsNullOrEmpty(sigLegacy))
        {
            scheme = "legacy";
            if (!allowLegacy)
            {
                return Fail("legacy_disabled", "Legacy X-Novin-Signature verification is disabled by default", scheme, eventType, deliveryId);
            }

            var providedHex = sigLegacy.StartsWith("sha256=", StringComparison.OrdinalIgnoreCase)
                ? sigLegacy.Substring(7).Trim().ToLowerInvariant()
                : sigLegacy.Trim().ToLowerInvariant();

            if (string.IsNullOrEmpty(providedHex))
            {
                return Fail("malformed_header", "Malformed legacy X-Novin-Signature header", scheme, eventType, deliveryId);
            }

            var expected = Encoding.ASCII.GetBytes(SignLegacy(rawBody, secret));
            var provided = Encoding.ASCII.GetBytes(providedHex);
            if (!NetCompat.FixedTimeEquals(provided, expected))
            {
                return Fail("invalid_signature", "Legacy webhook signature verification failed", scheme, eventType, deliveryId);
            }
        }
        else
        {
            return Fail("missing_signature", "Missing webhook signature header", string.Empty, eventType, deliveryId);
        }

        // Header-vs-body anti-spoofing check (nested payload.event.* and flat top-level payload.*).
        if (!string.IsNullOrEmpty(headerSiteId) || !string.IsNullOrEmpty(headerCameraId))
        {
            if (TryExtractSiteAndCamera(rawBody, out var bodySiteId, out var bodyCameraId))
            {
                if (!string.IsNullOrEmpty(headerSiteId)
                    && !string.IsNullOrEmpty(bodySiteId)
                    && !string.Equals(headerSiteId, bodySiteId, StringComparison.Ordinal))
                {
                    return Fail(
                        "header_body_mismatch",
                        "X-Novin-Site-Id header does not match signed body site_id",
                        scheme,
                        eventType,
                        deliveryId);
                }

                if (!string.IsNullOrEmpty(headerCameraId)
                    && !string.IsNullOrEmpty(bodyCameraId)
                    && !string.Equals(headerCameraId, bodyCameraId, StringComparison.Ordinal))
                {
                    return Fail(
                        "header_body_mismatch",
                        "X-Novin-Camera-Id header does not match signed body camera_id",
                        scheme,
                        eventType,
                        deliveryId);
                }
            }
        }

        // Post-crypto & post-consistency replay deduplication (fail closed).
        if (replayCheck is not null)
        {
            if (string.IsNullOrWhiteSpace(deliveryId))
            {
                return Fail(
                    "missing_delivery_id",
                    "X-Novin-Delivery-Id header is required when replayCheck is configured",
                    scheme,
                    eventType,
                    deliveryId);
            }

            if (!replayCheck(deliveryId))
            {
                return Fail(
                    "replay_detected",
                    $"Duplicate webhook delivery detected: {deliveryId}",
                    scheme,
                    eventType,
                    deliveryId);
            }
        }

        return new WebhookVerificationResult(true, scheme, eventType, deliveryId);
    }

    private static WebhookVerificationResult Fail(
        string errorCategory,
        string message,
        string scheme,
        string eventType,
        string deliveryId) =>
        new(false, scheme, eventType, deliveryId, errorCategory, message);

    private static bool TryExtractSiteAndCamera(byte[] rawBody, out string? siteId, out string? cameraId)
    {
        siteId = null;
        cameraId = null;
        if (rawBody.Length == 0)
            return false;

        try
        {
            using var doc = JsonDocument.Parse(rawBody);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return false;

            if (root.TryGetProperty("event", out var ev) && ev.ValueKind == JsonValueKind.Object)
            {
                siteId = GetNonEmptyString(ev, "site_id");
                cameraId = GetNonEmptyString(ev, "camera_id");
            }

            siteId ??= GetNonEmptyString(root, "site_id");
            cameraId ??= GetNonEmptyString(root, "camera_id");
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string? GetNonEmptyString(JsonElement obj, string propName)
    {
        if (obj.TryGetProperty(propName, out var el) && el.ValueKind == JsonValueKind.String)
        {
            var val = el.GetString();
            if (!string.IsNullOrWhiteSpace(val))
                return val;
        }
        return null;
    }
}

public sealed class WebhooksResource
{
    public Dictionary<string, string> BuildHeaders(BuildWebhookHeadersOptions options) =>
        WebhookSecurity.BuildHeaders(options);

    public string SignV1Rotated(byte[] rawBody, string secret, long timestamp) =>
        WebhookSecurity.SignV1Rotated(rawBody, secret, timestamp);

    public WebhookVerificationResult Verify(VerifyWebhookOptions options) =>
        WebhookSecurity.Verify(options);

    public WebhookVerificationResult VerifySignature(VerifyWebhookOptions options) =>
        WebhookSecurity.VerifySignature(options);

    public WebhookVerificationResult VerifySignature(
        byte[] rawBody,
        IDictionary<string, string> headers,
        string secret,
        int toleranceSec = 300,
        long? nowTs = null,
        Func<string, bool>? replayCheck = null,
        bool allowLegacy = false) =>
        WebhookSecurity.VerifySignature(rawBody, headers, secret, toleranceSec, nowTs, replayCheck, allowLegacy);
}

using System.Globalization;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Novin.Sdk;

public sealed class NovinApiException : Exception
{
    private static readonly Regex BearerSanitizer = new(
        @"Bearer\s+[A-Za-z0-9._~+/=-]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled
    );

    private static readonly Regex WhitespaceCollapser = new(
        @"[\r\n\t]+",
        RegexOptions.Compiled
    );

    public int StatusCode { get; }
    public string ErrorCode { get; }
    public string RequestId { get; }

    public NovinApiException(
        int statusCode,
        string message,
        string errorCode = "",
        string requestId = "")
        : base($"Novin API HTTP {statusCode}: {Sanitize(message)}")
    {
        StatusCode = statusCode;
        ErrorCode = errorCode ?? string.Empty;
        RequestId = requestId ?? string.Empty;
    }

    internal static string Sanitize(string? raw)
    {
        var input = raw ?? string.Empty;
        var redacted = BearerSanitizer.Replace(input, "Bearer [REDACTED]");
        var collapsed = WhitespaceCollapser.Replace(redacted, " ").Trim();
        return collapsed.Length > 512 ? collapsed.Substring(0, 512) : collapsed;
    }
}

public sealed class NovinTransport : IDisposable
{
    public const string SdkVersion = "1.0.0";

    private static readonly TimeSpan DefaultRestTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan MaxRetryAfterDelay = TimeSpan.FromSeconds(5);

    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNameCaseInsensitive = true,
    };

    private readonly HttpClient _restClient;
    private readonly HttpClient _streamClient;
    private readonly HttpClient _uploadClient;
    private readonly string _baseUrl;
    private readonly string _apiKey;
    private readonly TimeSpan _timeout;
    private readonly int _maxRetries;
    private readonly bool _allowInsecureHttp;
    private bool _disposed;

    public NovinTransport(NovinClientOptions options, HttpMessageHandler? handler = null)
    {
        if (options is null)
            throw new ArgumentNullException(nameof(options));

        var uri = ValidateAbsoluteUrl(options.BaseUrl, options.AllowInsecureHttp, nameof(options.BaseUrl));
        _baseUrl = uri.AbsoluteUri.TrimEnd('/');
        _apiKey = (options.ApiKey ?? string.Empty).Trim();
        _timeout = options.Timeout is { } t && t > TimeSpan.Zero ? t : DefaultRestTimeout;
        _maxRetries = NetCompat.Clamp(options.MaxRetries, 0, 5);
        _allowInsecureHttp = options.AllowInsecureHttp;

        _restClient = CreateClient(handler, Timeout.InfiniteTimeSpan);
        _streamClient = CreateClient(handler, Timeout.InfiniteTimeSpan);
        _uploadClient = CreateClient(handler, _timeout > TimeSpan.FromSeconds(120) ? _timeout : TimeSpan.FromSeconds(120));
    }

    public string BaseUrl => _baseUrl;

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _restClient.Dispose();
        _streamClient.Dispose();
        _uploadClient.Dispose();
    }

    private static HttpClient CreateClient(HttpMessageHandler? injectedHandler, TimeSpan timeout)
    {
        var handler = injectedHandler ?? new HttpClientHandler { AllowAutoRedirect = false };
        var client = new HttpClient(handler, disposeHandler: injectedHandler is null)
        {
            Timeout = timeout,
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"novin-sdk-csharp/{SdkVersion}");
        return client;
    }

    internal static Uri ValidateAbsoluteUrl(string rawUrl, bool allowInsecureHttp, string paramName)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
            throw new ArgumentException($"{paramName} must not be empty.", paramName);

        var trimmed = rawUrl.Trim();
        if (trimmed.StartsWith("//", StringComparison.Ordinal))
            throw new ArgumentException($"{paramName} must not be a protocol-relative URL.", paramName);

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
            throw new ArgumentException($"{paramName} must be a valid absolute URL.", paramName);

        if (!string.IsNullOrEmpty(uri.UserInfo))
            throw new ArgumentException($"{paramName} must not embed credentials.", paramName);

        if (string.Equals(uri.Scheme, "http", StringComparison.OrdinalIgnoreCase))
        {
            if (!allowInsecureHttp)
                throw new ArgumentException("HTTPS is required by default; set AllowInsecureHttp=true to opt in.", paramName);
        }
        else if (!string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"{paramName} must use https:// or http://.", paramName);
        }

        return uri;
    }

    public static string EncodeSegment(string value, string label)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException($"{label} must not be empty.", label);

        return Uri.EscapeDataString(value);
    }

    internal static string BuildQuery(params (string Key, string? Value)[] pairs)
    {
        var sb = new StringBuilder();
        foreach (var (key, value) in pairs)
        {
            if (string.IsNullOrEmpty(value))
                continue;

            sb.Append(sb.Length == 0 ? '?' : '&');
            sb.Append(Uri.EscapeDataString(key));
            sb.Append('=');
            sb.Append(Uri.EscapeDataString(value));
        }
        return sb.ToString();
    }

    internal static (string Detail, string ErrorCode, string RequestId) ExtractErrorFields(
        HttpResponseMessage resp,
        string rawText)
    {
        var requestId = resp.Headers.TryGetValues("X-Request-ID", out var rids)
            ? rids.FirstOrDefault() ?? string.Empty
            : string.Empty;

        var detail = string.IsNullOrWhiteSpace(rawText)
            ? $"HTTP {(int)resp.StatusCode}"
            : rawText;
        var errorCode = string.Empty;

        if (!string.IsNullOrWhiteSpace(rawText))
        {
            try
            {
                using var doc = JsonDocument.Parse(rawText);
                var root = doc.RootElement;
                if (root.ValueKind == JsonValueKind.Object)
                {
                    if (root.TryGetProperty("detail", out var d))
                    {
                        if (d.ValueKind == JsonValueKind.String)
                        {
                            detail = d.GetString() ?? detail;
                        }
                        else if (d.ValueKind == JsonValueKind.Array)
                        {
                            var parts = new List<string>();
                            foreach (var item in d.EnumerateArray())
                            {
                                if (item.ValueKind == JsonValueKind.Object)
                                {
                                    var locText = string.Empty;
                                    if (item.TryGetProperty("loc", out var loc) && loc.ValueKind == JsonValueKind.Array)
                                    {
                                        var locParts = new List<string>();
                                        foreach (var lp in loc.EnumerateArray())
                                        {
                                            locParts.Add(lp.ValueKind == JsonValueKind.String
                                                ? lp.GetString() ?? string.Empty
                                                : lp.ToString());
                                        }
                                        locText = string.Join(".", locParts);
                                    }

                                    var msg = item.TryGetProperty("msg", out var m) && m.ValueKind == JsonValueKind.String
                                        ? m.GetString() ?? string.Empty
                                        : item.ToString();

                                    parts.Add(string.IsNullOrEmpty(locText) ? msg : $"{locText}: {msg}");
                                }
                                else
                                {
                                    parts.Add(item.ToString());
                                }
                            }
                            if (parts.Count > 0)
                            {
                                detail = string.Join("; ", parts);
                                if (string.IsNullOrEmpty(errorCode))
                                    errorCode = "validation_error";
                            }
                        }
                    }
                    else if (root.TryGetProperty("message", out var msgEl) && msgEl.ValueKind == JsonValueKind.String)
                    {
                        detail = msgEl.GetString() ?? detail;
                    }
                    else if (root.TryGetProperty("title", out var titleEl) && titleEl.ValueKind == JsonValueKind.String)
                    {
                        detail = titleEl.GetString() ?? detail;
                    }

                    if (root.TryGetProperty("error_code", out var ec) && ec.ValueKind == JsonValueKind.String)
                    {
                        errorCode = ec.GetString() ?? errorCode;
                    }
                    else if (root.TryGetProperty("code", out var c) && c.ValueKind == JsonValueKind.String)
                    {
                        errorCode = c.GetString() ?? errorCode;
                    }

                    if (string.IsNullOrEmpty(requestId)
                        && root.TryGetProperty("request_id", out var rid)
                        && rid.ValueKind == JsonValueKind.String)
                    {
                        requestId = rid.GetString() ?? string.Empty;
                    }
                }
            }
            catch
            {
                // Non-JSON error body; keep sanitized rawText.
            }
        }

        return (detail, errorCode, requestId);
    }

    internal static TimeSpan ComputeRetryDelay(HttpResponseMessage? resp, int attempt)
    {
        if (resp?.Headers.RetryAfter is { } ra)
        {
            TimeSpan? parsed = null;
            if (ra.Delta is { } delta)
            {
                parsed = delta;
            }
            else if (ra.Date is { } date)
            {
                parsed = date - DateTimeOffset.UtcNow;
            }

            if (parsed is { } p && p > TimeSpan.Zero)
            {
                return p > MaxRetryAfterDelay ? MaxRetryAfterDelay : p;
            }
        }
        else if (resp is not null && resp.Headers.TryGetValues("Retry-After", out var rawVals))
        {
            var raw = rawVals.FirstOrDefault()?.Trim();
            if (!string.IsNullOrEmpty(raw))
            {
                if (double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var seconds) && seconds > 0)
                {
                    var d = TimeSpan.FromSeconds(seconds);
                    return d > MaxRetryAfterDelay ? MaxRetryAfterDelay : d;
                }
                if (DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dt))
                {
                    var d = dt - DateTimeOffset.UtcNow;
                    if (d > TimeSpan.Zero)
                        return d > MaxRetryAfterDelay ? MaxRetryAfterDelay : d;
                }
            }
        }

        var backoff = TimeSpan.FromMilliseconds(200 * (1 << Math.Min(attempt, 5)));
        return backoff > MaxRetryAfterDelay ? MaxRetryAfterDelay : backoff;
    }

    public async Task<JsonElement> SendJsonElementAsync(
        HttpMethod method,
        string path,
        object? body = null,
        string? idempotencyKey = null,
        bool includeAuth = true,
        CancellationToken ct = default)
    {
        string? stableIdempotencyKey = null;
        if (method == HttpMethod.Post)
        {
            stableIdempotencyKey = !string.IsNullOrWhiteSpace(idempotencyKey)
                ? idempotencyKey!.Trim()
                : Guid.NewGuid().ToString("D");
        }
        else if (!string.IsNullOrWhiteSpace(idempotencyKey))
        {
            stableIdempotencyKey = idempotencyKey!.Trim();
        }

        string? serializedBody = body is not null
            ? JsonSerializer.Serialize(body, JsonOptions)
            : null;

        for (var attempt = 0; attempt <= _maxRetries; attempt++)
        {
            using var req = new HttpRequestMessage(method, $"{_baseUrl}{path}");
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            if (includeAuth && !string.IsNullOrEmpty(_apiKey))
            {
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _apiKey);
            }
            if (!string.IsNullOrEmpty(stableIdempotencyKey))
            {
                req.Headers.TryAddWithoutValidation("Idempotency-Key", stableIdempotencyKey);
            }
            if (serializedBody is not null)
            {
                req.Content = new StringContent(serializedBody, Encoding.UTF8, "application/json");
            }

            HttpResponseMessage resp;
            using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            attemptCts.CancelAfter(_timeout);

            try
            {
                resp = await _restClient.SendAsync(req, attemptCts.Token).ConfigureAwait(false);
            }
            catch (HttpRequestException ex) when (!ct.IsCancellationRequested)
            {
                if (attempt < _maxRetries)
                {
                    await Task.Delay(ComputeRetryDelay(null, attempt), ct).ConfigureAwait(false);
                    continue;
                }
                throw new NovinApiException(0, ex.Message, "transport_error");
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                if (attempt < _maxRetries)
                {
                    await Task.Delay(ComputeRetryDelay(null, attempt), ct).ConfigureAwait(false);
                    continue;
                }
                throw new NovinApiException(0, "Request timed out", "timeout");
            }

            using (resp)
            {
                var status = (int)resp.StatusCode;
                if (status is >= 300 and < 400)
                {
                    throw new NovinApiException(
                        status,
                        "HTTP redirects are blocked to prevent credential leakage",
                        "redirect_blocked");
                }

                if (status is 429 or 502 or 503 or 504 && attempt < _maxRetries)
                {
                    var delay = ComputeRetryDelay(resp, attempt);
                    await Task.Delay(delay, ct).ConfigureAwait(false);
                    continue;
                }

                var text = await NetCompat.ReadAsStringAsync(resp.Content, attemptCts.Token).ConfigureAwait(false);
                if (status >= 400)
                {
                    var (detail, errorCode, requestId) = ExtractErrorFields(resp, text);
                    throw new NovinApiException(status, detail, errorCode, requestId);
                }

                using var doc = string.IsNullOrWhiteSpace(text)
                    ? JsonDocument.Parse("{}")
                    : JsonDocument.Parse(text);
                return doc.RootElement.Clone();
            }
        }

        throw new NovinApiException(0, "Request retry loop exhausted", "transport_error");
    }

    public async Task<T> SendJsonAsync<T>(
        HttpMethod method,
        string path,
        object? body = null,
        string? idempotencyKey = null,
        bool includeAuth = true,
        CancellationToken ct = default)
    {
        var element = await SendJsonElementAsync(method, path, body, idempotencyKey, includeAuth, ct)
            .ConfigureAwait(false);
        var result = element.Deserialize<T>(JsonOptions);
        if (result is null)
            throw new NovinApiException(0, $"Failed to deserialize response as {typeof(T).Name}", "deserialization_error");
        return result;
    }

    public async Task<HttpResponseMessage> SendStreamAsync(
        string path,
        string? lastEventId = null,
        CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, $"{_baseUrl}{path}");
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        if (!string.IsNullOrEmpty(_apiKey))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _apiKey);
        }
        if (!string.IsNullOrWhiteSpace(lastEventId))
        {
            req.Headers.TryAddWithoutValidation("Last-Event-ID", lastEventId!.Trim());
        }

        var resp = await _streamClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        var status = (int)resp.StatusCode;
        if (status is >= 300 and < 400)
        {
            resp.Dispose();
            throw new NovinApiException(
                status,
                "HTTP redirects are blocked to prevent credential leakage",
                "redirect_blocked");
        }
        if (status >= 400)
        {
            var text = await NetCompat.ReadAsStringAsync(resp.Content, ct).ConfigureAwait(false);
            var (detail, errorCode, requestId) = ExtractErrorFields(resp, text);
            resp.Dispose();
            throw new NovinApiException(status, detail, errorCode, requestId);
        }

        return resp;
    }

    public async Task PutPresignedBytesAsync(
        string uploadUrl,
        byte[] data,
        string contentType,
        IReadOnlyDictionary<string, string>? headers = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(uploadUrl))
            throw new ArgumentException("uploadUrl must not be empty.", nameof(uploadUrl));
        if (data is null)
            throw new ArgumentNullException(nameof(data));

        var trimmed = uploadUrl.Trim();
        if (trimmed.StartsWith("//", StringComparison.Ordinal))
            throw new ArgumentException("uploadUrl must not be a protocol-relative URL.", nameof(uploadUrl));

        string targetUrl;
        bool isRelativeDevUpload;

        if (trimmed.StartsWith("/api/v1/media/uploads/", StringComparison.Ordinal))
        {
            targetUrl = $"{_baseUrl}{trimmed}";
            isRelativeDevUpload = true;
        }
        else if (trimmed.StartsWith("/", StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "Relative uploadUrl must target /api/v1/media/uploads/.",
                nameof(uploadUrl));
        }
        else
        {
            var validated = ValidateAbsoluteUrl(trimmed, _allowInsecureHttp, nameof(uploadUrl));
            targetUrl = validated.AbsoluteUri;
            isRelativeDevUpload = false;
        }

        using var req = new HttpRequestMessage(HttpMethod.Put, targetUrl);
        var byteContent = new ByteArrayContent(data);
        var effectiveContentType = string.IsNullOrWhiteSpace(contentType) ? "application/octet-stream" : contentType.Trim();
        byteContent.Headers.ContentType = MediaTypeHeaderValue.Parse(effectiveContentType);
        req.Content = byteContent;

        if (headers is not null)
        {
            foreach (var kv in headers)
            {
                if (string.IsNullOrWhiteSpace(kv.Key))
                    continue;
                // Never forward Authorization on external presigned URLs.
                if (!isRelativeDevUpload && string.Equals(kv.Key, "Authorization", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (string.Equals(kv.Key, "Content-Type", StringComparison.OrdinalIgnoreCase))
                {
                    if (!string.IsNullOrWhiteSpace(kv.Value))
                        byteContent.Headers.ContentType = MediaTypeHeaderValue.Parse(kv.Value.Trim());
                    continue;
                }
                if (string.Equals(kv.Key, "Content-Length", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (!req.Headers.TryAddWithoutValidation(kv.Key, kv.Value))
                {
                    byteContent.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
                }
            }
        }

        if (isRelativeDevUpload && !string.IsNullOrEmpty(_apiKey))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _apiKey);
        }

        using var resp = await _uploadClient.SendAsync(req, ct).ConfigureAwait(false);
        var status = (int)resp.StatusCode;
        if (status is >= 300 and < 400)
        {
            throw new NovinApiException(
                status,
                "HTTP redirects are blocked to prevent credential leakage",
                "redirect_blocked");
        }
        if (status >= 400)
        {
            var text = await NetCompat.ReadAsStringAsync(resp.Content, ct).ConfigureAwait(false);
            var (detail, errorCode, requestId) = ExtractErrorFields(resp, text);
            throw new NovinApiException(status, detail, errorCode, requestId);
        }
    }
}

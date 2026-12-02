namespace Novin.Sdk;

public sealed class NovinCameraBridge : IDisposable, IAsyncDisposable
{
    private readonly NovinClient _client;
    private readonly CameraBridgeOptions _options;
    private CancellationTokenSource? _runCts;
    private bool _disposed;

    public NovinCameraBridge(NovinClient client, CameraBridgeOptions options)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
        _options = options ?? throw new ArgumentNullException(nameof(options));

        if (string.IsNullOrWhiteSpace(options.SiteId))
            throw new ArgumentException("SiteId must not be empty.", nameof(options));

        ProviderSecurity.ValidateCameras(options.Cameras);
    }

    public async Task RunAsync(CancellationToken ct = default)
    {
        if (_disposed)
            throw new ObjectDisposedException(nameof(NovinCameraBridge));

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _runCts = linkedCts;
        var runToken = linkedCts.Token;

        // 1. Validate locally, register cameras, and optionally configure UI capabilities.
        await RegisterAndConfigureUiAsync(runToken).ConfigureAwait(false);

        // 2. Run background heartbeat loop at HeartbeatTtlSec / 2 with 404 auto-re-registration.
        using var heartbeatCts = CancellationTokenSource.CreateLinkedTokenSource(runToken);
        var heartbeatTask = RunHeartbeatLoopAsync(heartbeatCts.Token);

        try
        {
            // 4. Subscribe to SSE stream with Last-Event-ID resume.
            var baseStream = _options.StreamOptions;
            var streamOptions = new StreamSubscribeOptions(
                LastEventId: baseStream?.LastEventId,
                SiteId: string.IsNullOrWhiteSpace(baseStream?.SiteId) ? _options.SiteId : baseStream!.SiteId,
                IntegrationId: string.IsNullOrWhiteSpace(baseStream?.IntegrationId)
                    ? (string.IsNullOrWhiteSpace(_options.IntegrationId) ? null : _options.IntegrationId)
                    : baseStream!.IntegrationId,
                Events: baseStream?.Events,
                MaxEvents: baseStream?.MaxEvents,
                KeepaliveSec: baseStream?.KeepaliveSec,
                Reconnect: baseStream?.Reconnect ?? true,
                MaxReconnects: baseStream?.MaxReconnects ?? -1,
                ReconnectDelay: baseStream?.ReconnectDelay);

            await foreach (var ev in _client.Stream.SubscribeAsync(streamOptions, runToken).ConfigureAwait(false))
            {
                await HandleEventAsync(ev, runToken).ConfigureAwait(false);
            }
        }
        finally
        {
            heartbeatCts.Cancel();
            try
            {
                await heartbeatTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected on shutdown.
            }
            _runCts = null;
        }
    }

    public Task<bool> HandleEventAsync(SseEvent sseEvent, CancellationToken ct = default)
    {
        return _client.Provider.DispatchSseEventAsync(
            sseEvent,
            onToolRequest: HandleToolRequestAsync,
            onUiDirective: _options.OnUiDirectiveAsync,
            onVerdict: _options.OnVerdictAsync,
            ct: ct);
    }

    public async Task HandleToolRequestAsync(ToolRequestPayload req, CancellationToken ct = default)
    {
        if (req is null) throw new ArgumentNullException(nameof(req));
        if (string.IsNullOrWhiteSpace(req.CallId))
            return;

        var deadlineMs = req.DeadlineMs is > 0 ? req.DeadlineMs.Value : _options.DefaultToolDeadlineMs;
        if (deadlineMs <= 0)
            deadlineMs = 15000;

        using var toolCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        toolCts.CancelAfter(TimeSpan.FromMilliseconds(deadlineMs));

        try
        {
            var tool = (req.Tool ?? string.Empty).Trim().ToLowerInvariant();
            switch (tool)
            {
                case "camera.still":
                    await ExecuteCaptureToolAsync(req, _options.OnCaptureStillAsync, "image/jpeg", toolCts.Token, ct)
                        .ConfigureAwait(false);
                    break;

                case "camera.clip":
                    await ExecuteCaptureToolAsync(req, _options.OnCaptureClipAsync, "video/mp4", toolCts.Token, ct)
                        .ConfigureAwait(false);
                    break;

                case "camera.list":
                {
                    var cameras = _options.OnListCamerasAsync is not null
                        ? await _options.OnListCamerasAsync(req, toolCts.Token).ConfigureAwait(false)
                        : _options.Cameras;
                    ProviderSecurity.ValidateCameras(cameras);
                    await _client.Provider.SubmitToolResultAsync(
                        req.CallId,
                        new SubmitToolResultRequest(
                            Status: "ok",
                            CapturedAt: DateTimeOffset.UtcNow.ToString("O"),
                            Data: new Dictionary<string, object?> { ["cameras"] = cameras }),
                        ct: ct).ConfigureAwait(false);
                    break;
                }

                case "camera.ptz":
                {
                    if (_options.OnPtzAsync is null)
                    {
                        await SubmitErrorResultAsync(req.CallId, "unsupported_tool", "No PTZ handler configured", ct)
                            .ConfigureAwait(false);
                        return;
                    }

                    var data = await _options.OnPtzAsync(req, toolCts.Token).ConfigureAwait(false);
                    await _client.Provider.SubmitToolResultAsync(
                        req.CallId,
                        new SubmitToolResultRequest(
                            Status: "ok",
                            CapturedAt: DateTimeOffset.UtcNow.ToString("O"),
                            Data: data ?? new Dictionary<string, object?>()),
                        ct: ct).ConfigureAwait(false);
                    break;
                }

                default:
                    await SubmitErrorResultAsync(req.CallId, "unsupported_tool", $"Unsupported tool: {req.Tool}", ct)
                        .ConfigureAwait(false);
                    break;
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            await SubmitErrorResultAsync(
                req.CallId,
                "timeout",
                $"Tool execution exceeded deadline ({deadlineMs}ms)",
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            _options.OnError?.Invoke(ex);
            await SubmitErrorResultAsync(
                req.CallId,
                "camera_error",
                NovinApiException.Sanitize(ex.Message),
                ct).ConfigureAwait(false);
        }
    }

    private async Task ExecuteCaptureToolAsync(
        ToolRequestPayload req,
        Func<ToolRequestPayload, CancellationToken, Task<ToolCaptureResult>>? handler,
        string defaultContentType,
        CancellationToken toolToken,
        CancellationToken outerToken)
    {
        if (handler is null)
        {
            await SubmitErrorResultAsync(req.CallId, "unsupported_tool", $"No handler configured for {req.Tool}", outerToken)
                .ConfigureAwait(false);
            return;
        }

        var capture = await handler(req, toolToken).ConfigureAwait(false);
        if (capture is null)
            throw new InvalidOperationException($"Capture handler for {req.Tool} returned null.");

        var contentType = string.IsNullOrWhiteSpace(capture.ContentType) ? defaultContentType : capture.ContentType;
        string? mediaRef = capture.MediaRef;

        if (string.IsNullOrWhiteSpace(mediaRef))
        {
            if (!string.IsNullOrWhiteSpace(req.UploadUrl))
            {
                await _client.Media.PutPresignedBytesAsync(
                    req.UploadUrl!,
                    capture.Bytes,
                    contentType,
                    req.UploadHeaders,
                    toolToken).ConfigureAwait(false);
                mediaRef = req.MediaRef;
            }
            else
            {
                var intent = await _client.Media.UploadBytesAsync(
                    capture.Bytes,
                    contentType,
                    ct: toolToken).ConfigureAwait(false);
                mediaRef = intent.MediaRef;
            }
        }

        await _client.Provider.SubmitToolResultAsync(
            req.CallId,
            new SubmitToolResultRequest(
                Status: "ok",
                MediaRef: mediaRef,
                CapturedAt: capture.CapturedAt ?? DateTimeOffset.UtcNow.ToString("O"),
                Data: capture.Data),
            ct: outerToken).ConfigureAwait(false);
    }

    private async Task SubmitErrorResultAsync(string callId, string errorCode, string errorMessage, CancellationToken ct)
    {
        var msg = errorMessage ?? string.Empty;
        if (msg.Length > 240)
            msg = msg.Substring(0, 240);

        await _client.Provider.SubmitToolResultAsync(
            callId,
            new SubmitToolResultRequest(
                Status: "error",
                ErrorCode: errorCode,
                ErrorMessage: msg),
            ct: ct).ConfigureAwait(false);
    }

    private async Task RegisterAndConfigureUiAsync(CancellationToken ct)
    {
        ProviderSecurity.ValidateCameras(_options.Cameras);
        var capabilities = ResolveCapabilities();
        await _client.Provider.RegisterAsync(
            new RegisterProviderRequest(
                SiteId: _options.SiteId,
                IntegrationId: string.IsNullOrWhiteSpace(_options.IntegrationId) ? null : _options.IntegrationId,
                Capabilities: capabilities,
                Cameras: _options.Cameras,
                HeartbeatTtlSec: _options.HeartbeatTtlSec,
                WebhookDestinationId: _options.WebhookDestinationId),
            ct).ConfigureAwait(false);

        if (_options.UiCapabilities is not null)
        {
            await _client.Provider.SetUiCapabilitiesAsync(_options.UiCapabilities, ct).ConfigureAwait(false);
        }
    }

    private async Task RunHeartbeatLoopAsync(CancellationToken ct)
    {
        var interval = _options.HeartbeatInterval is { } custom && custom > TimeSpan.Zero
            ? custom
            : TimeSpan.FromSeconds(Math.Max(5.0, _options.HeartbeatTtlSec / 2.0));
        var consecutiveErrors = 0;

        while (!ct.IsCancellationRequested)
        {
            var delay = consecutiveErrors == 0
                ? interval
                : ComputeHeartbeatErrorDelay(interval, consecutiveErrors);
            await Task.Delay(delay, ct).ConfigureAwait(false);
            try
            {
                await _client.Provider.HeartbeatAsync(
                    new ProviderHeartbeatRequest(
                        SiteId: _options.SiteId,
                        IntegrationId: string.IsNullOrWhiteSpace(_options.IntegrationId) ? null : _options.IntegrationId),
                    ct: ct).ConfigureAwait(false);
                consecutiveErrors = 0;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (NovinApiException ex) when (ex.StatusCode == 404)
            {
                // Provider TTL expired or server restarted: self-heal by re-registering.
                try
                {
                    await RegisterAndConfigureUiAsync(ct).ConfigureAwait(false);
                    consecutiveErrors = 0;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception healEx)
                {
                    consecutiveErrors++;
                    _options.OnError?.Invoke(healEx);
                }
            }
            catch (Exception ex)
            {
                consecutiveErrors++;
                _options.OnError?.Invoke(ex);
            }
        }
    }

    private static TimeSpan ComputeHeartbeatErrorDelay(TimeSpan baseInterval, int consecutiveErrors)
    {
        var cap = TimeSpan.FromSeconds(60);
        if (baseInterval >= cap)
            return baseInterval;
        var factor = 1 << Math.Min(Math.Max(0, consecutiveErrors - 1), 4);
        var candidate = TimeSpan.FromMilliseconds(baseInterval.TotalMilliseconds * factor);
        return candidate > cap ? cap : candidate;
    }

    private IReadOnlyList<string> ResolveCapabilities()
    {
        if (_options.Capabilities is { Count: > 0 })
            return _options.Capabilities;

        var inferred = new List<string> { "camera.list" };
        if (_options.OnCaptureStillAsync is not null)
            inferred.Add("camera.still");
        if (_options.OnCaptureClipAsync is not null)
            inferred.Add("camera.clip");
        if (_options.OnPtzAsync is not null)
            inferred.Add("camera.ptz");
        return inferred;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { _runCts?.Cancel(); } catch { /* ignore */ }
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return default;
    }
}

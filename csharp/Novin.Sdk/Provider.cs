using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Novin.Sdk;

internal static class ProviderSecurity
{
    private static readonly Regex CredentialPattern = new(
        @"(rtsp|rtsps|rtmp|rtmps)://|://[^\s/]*@|[^\s:@/]+:[^\s@/]+@|\b(password|passwd|pwd)\s*=|\bbearer\s+[A-Za-z0-9._~+/=-]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled
    );

    public static void ValidateCameras(IEnumerable<CameraMetadata>? cameras)
    {
        if (cameras is null) return;

        foreach (var cam in cameras)
        {
            if (cam is null)
                throw new ArgumentException("Camera metadata entry must not be null.", nameof(cameras));
            if (string.IsNullOrWhiteSpace(cam.CameraId))
                throw new ArgumentException("CameraId must not be empty.", nameof(cameras));

            AssertNoSecrets(cam.CameraId, "camera_id");
            AssertNoSecrets(cam.Name, "name");
            AssertNoSecrets(cam.SiteId, "site_id");
            AssertNoSecrets(cam.Zone, "zone");
            AssertNoSecrets(cam.Status, "status");

            if (cam.Capabilities is not null)
            {
                foreach (var cap in cam.Capabilities)
                {
                    AssertNoSecrets(cap, "capabilities");
                }
            }
        }
    }

    private static void AssertNoSecrets(string? value, string fieldName)
    {
        if (string.IsNullOrEmpty(value))
            return;

        if (CredentialPattern.IsMatch(value))
        {
            throw new ArgumentException(
                $"Camera metadata field '{fieldName}' must not contain RTSP URLs or embedded credentials.",
                fieldName);
        }
    }
}

public sealed class ProviderResource
{
    private readonly NovinTransport _transport;

    internal ProviderResource(NovinTransport transport)
    {
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
    }

    public Task<JsonElement> RegisterAsync(
        RegisterProviderRequest request,
        CancellationToken ct = default)
    {
        if (request is null) throw new ArgumentNullException(nameof(request));
        ProviderSecurity.ValidateCameras(request.Cameras);
        return _transport.SendJsonElementAsync(
            HttpMethod.Put,
            "/api/v1/integrations/provider",
            request,
            ct: ct);
    }

    public Task<JsonElement> GetAsync(string? siteId = null, CancellationToken ct = default)
    {
        var qs = NovinTransport.BuildQuery(
            ("site_id", string.IsNullOrWhiteSpace(siteId) ? null : siteId!.Trim())
        );
        return _transport.SendJsonElementAsync(
            HttpMethod.Get,
            $"/api/v1/integrations/provider{qs}",
            ct: ct);
    }

    public Task<JsonElement> HeartbeatAsync(
        ProviderHeartbeatRequest request,
        string? idempotencyKey = null,
        CancellationToken ct = default)
    {
        if (request is null) throw new ArgumentNullException(nameof(request));
        return _transport.SendJsonElementAsync(
            HttpMethod.Post,
            "/api/v1/integrations/provider/heartbeat",
            request,
            idempotencyKey,
            ct: ct);
    }

    public Task<JsonElement> SubmitToolResultAsync(
        string callId,
        SubmitToolResultRequest request,
        string? idempotencyKey = null,
        CancellationToken ct = default)
    {
        if (request is null) throw new ArgumentNullException(nameof(request));
        var seg = NovinTransport.EncodeSegment(callId, nameof(callId));
        return _transport.SendJsonElementAsync(
            HttpMethod.Post,
            $"/api/v1/integrations/tool-results/{seg}",
            request,
            idempotencyKey,
            ct: ct);
    }

    public Task<JsonElement> GetUiCapabilitiesAsync(
        string? integrationId = null,
        CancellationToken ct = default)
    {
        var qs = NovinTransport.BuildQuery(
            ("integration_id", string.IsNullOrWhiteSpace(integrationId) ? null : integrationId!.Trim())
        );
        return _transport.SendJsonElementAsync(
            HttpMethod.Get,
            $"/api/v1/integrations/capabilities{qs}",
            ct: ct);
    }

    public Task<JsonElement> SetUiCapabilitiesAsync(
        UiCapabilitiesRequest request,
        CancellationToken ct = default)
    {
        if (request is null) throw new ArgumentNullException(nameof(request));
        return _transport.SendJsonElementAsync(
            HttpMethod.Put,
            "/api/v1/integrations/capabilities",
            request,
            ct: ct);
    }

    public async Task<bool> DispatchSseEventAsync(
        SseEvent sseEvent,
        Func<ToolRequestPayload, CancellationToken, Task>? onToolRequest = null,
        Func<UiDirectivePayload, CancellationToken, Task>? onUiDirective = null,
        Func<SseEvent, CancellationToken, Task>? onVerdict = null,
        CancellationToken ct = default)
    {
        if (sseEvent is null) throw new ArgumentNullException(nameof(sseEvent));

        var evName = (sseEvent.Event ?? string.Empty).Trim().ToLowerInvariant();
        if (evName == "tool.request")
        {
            var payload = sseEvent.Data.Deserialize<ToolRequestPayload>(NovinTransport.JsonOptions);
            if (payload is null || string.IsNullOrWhiteSpace(payload.CallId))
                return false;

            if (onToolRequest is not null)
                await onToolRequest(payload, ct).ConfigureAwait(false);
            return true;
        }

        if (evName is "ui.directive" or "ui.suggest")
        {
            var directive = sseEvent.Data.Deserialize<UiDirectivePayload>(NovinTransport.JsonOptions);
            if (directive is null)
                return false;

            if (!WebhookSecurity.ValidateUiDirective(directive.Action, directive.CameraIds))
                return false;

            if (onUiDirective is not null)
                await onUiDirective(directive, ct).ConfigureAwait(false);
            return true;
        }

        if (evName is "verdict.initial" or "verdict.updated" or "verdict.ready" or "verdict.final")
        {
            if (onVerdict is not null)
                await onVerdict(sseEvent, ct).ConfigureAwait(false);
            return true;
        }

        return false;
    }
}

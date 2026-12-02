using System.Net.Http;
using System.Text.Json;

namespace Novin.Sdk;

public sealed class NovinClient : IDisposable
{
    public const string SdkVersion = NovinTransport.SdkVersion;

    private readonly NovinTransport _transport;

    public MediaResource Media { get; }
    public IngestResource Ingest { get; }
    public IncidentsResource Incidents { get; }
    public SitesResource Sites { get; }
    public ProviderResource Provider { get; }
    public StreamResource Stream { get; }
    public WebhooksResource Webhooks { get; }

    public NovinClient(NovinClientOptions options, HttpMessageHandler? handler = null)
    {
        _transport = new NovinTransport(options, handler);
        Media = new MediaResource(_transport);
        Ingest = new IngestResource(_transport);
        Incidents = new IncidentsResource(_transport);
        Sites = new SitesResource(_transport);
        Provider = new ProviderResource(_transport);
        Stream = new StreamResource(_transport);
        Webhooks = new WebhooksResource();
    }

    public void Dispose() => _transport.Dispose();

    // 1. Health
    public Task<HealthResponse> HealthAsync(CancellationToken ct = default) =>
        _transport.SendJsonAsync<HealthResponse>(HttpMethod.Get, "/health", includeAuth: false, ct: ct);

    // 2. Presigned Media Upload
    public Task<PresignedUploadIntent> CreateMediaUploadUrlAsync(
        CreateUploadUrlRequest request,
        string? idempotencyKey = null,
        CancellationToken ct = default) =>
        Media.CreateUploadUrlAsync(request, idempotencyKey, ct);

    public Task<PresignedUploadIntent> UploadMediaBytesAsync(
        byte[] data,
        string contentType,
        string dataRegion = "eu",
        int expiresInSec = 300,
        string? idempotencyKey = null,
        CancellationToken ct = default) =>
        Media.UploadBytesAsync(data, contentType, dataRegion, expiresInSec, idempotencyKey, ct);

    // 3. Ingest
    public Task<IngestJobResponse> IngestEventAsync(
        IngestEventRequest request,
        string? idempotencyKey = null,
        CancellationToken ct = default) =>
        Ingest.SubmitAsync(request, idempotencyKey, ct);

    public Task<IngestJobResponse> GetIngestJobAsync(string jobId, CancellationToken ct = default) =>
        Ingest.GetAsync(jobId, ct);

    // 4. Incidents, Updates & Operator Steer
    public Task<JsonElement> ListIncidentsAsync(ListIncidentsQuery query, CancellationToken ct = default) =>
        Incidents.ListAsync(query, ct);

    public Task<JsonElement> GetIncidentAsync(string jobId, int waitMs = 0, CancellationToken ct = default) =>
        Incidents.GetAsync(jobId, waitMs, ct);

    public Task<JsonElement> GetIncidentUpdatesAsync(
        string identifier,
        IncidentUpdatesQuery? query = null,
        CancellationToken ct = default) =>
        Incidents.UpdatesAsync(identifier, query, ct);

    public Task<SteerIncidentResponse> SteerIncidentAsync(
        string incidentId,
        SteerIncidentRequest request,
        string? idempotencyKey = null,
        CancellationToken ct = default) =>
        Incidents.SteerAsync(incidentId, request, idempotencyKey, ct);

    // 5. Site Context & Keyholder Roster
    public Task<SiteContextResponse> UpsertSiteAsync(
        string siteId,
        SiteContextRequest request,
        string? idempotencyKey = null,
        CancellationToken ct = default) =>
        Sites.UpsertAsync(siteId, request, idempotencyKey, ct);

    public Task<SiteContextResponse> GetSiteAsync(string siteId, CancellationToken ct = default) =>
        Sites.GetAsync(siteId, ct);

    // 6. Unified Push SSE Stream
    public Task<HttpResponseMessage> OpenIncidentStreamAsync(
        StreamSubscribeOptions? options = null,
        CancellationToken ct = default) =>
        Stream.OpenAsync(options, ct);

    public IAsyncEnumerable<SseEvent> StreamIncidentsAsync(
        StreamSubscribeOptions? options = null,
        CancellationToken ct = default) =>
        Stream.SubscribeAsync(options, ct);

    // 6. UI Bridge & Camera/Tool Provider Bridge
    public Task<JsonElement> GetUiCapabilitiesAsync(
        string? integrationId = null,
        CancellationToken ct = default) =>
        Provider.GetUiCapabilitiesAsync(integrationId, ct);

    public Task<JsonElement> SetUiCapabilitiesAsync(
        UiCapabilitiesRequest request,
        CancellationToken ct = default) =>
        Provider.SetUiCapabilitiesAsync(request, ct);

    public Task<JsonElement> GetProviderAsync(
        string? siteId = null,
        CancellationToken ct = default) =>
        Provider.GetAsync(siteId, ct);

    public Task<JsonElement> RegisterProviderAsync(
        RegisterProviderRequest request,
        CancellationToken ct = default) =>
        Provider.RegisterAsync(request, ct);

    public Task<JsonElement> HeartbeatProviderAsync(
        ProviderHeartbeatRequest request,
        string? idempotencyKey = null,
        CancellationToken ct = default) =>
        Provider.HeartbeatAsync(request, idempotencyKey, ct);

    public Task<JsonElement> SubmitToolResultAsync(
        string callId,
        SubmitToolResultRequest request,
        string? idempotencyKey = null,
        CancellationToken ct = default) =>
        Provider.SubmitToolResultAsync(callId, request, idempotencyKey, ct);

    public Task<bool> DispatchSseEventAsync(
        SseEvent sseEvent,
        Func<ToolRequestPayload, CancellationToken, Task>? onToolRequest = null,
        Func<UiDirectivePayload, CancellationToken, Task>? onUiDirective = null,
        Func<SseEvent, CancellationToken, Task>? onVerdict = null,
        CancellationToken ct = default) =>
        Provider.DispatchSseEventAsync(sseEvent, onToolRequest, onUiDirective, onVerdict, ct);
}

using System.Globalization;
using System.Net.Http;
using System.Text.Json;

namespace Novin.Sdk;

public sealed class MediaResource
{
    private readonly NovinTransport _transport;

    internal MediaResource(NovinTransport transport)
    {
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
    }

    public Task<PresignedUploadIntent> CreateUploadUrlAsync(
        CreateUploadUrlRequest request,
        string? idempotencyKey = null,
        CancellationToken ct = default)
    {
        if (request is null) throw new ArgumentNullException(nameof(request));
        if (string.IsNullOrWhiteSpace(request.ContentType))
            throw new ArgumentException("ContentType must not be empty.", nameof(request));

        return _transport.SendJsonAsync<PresignedUploadIntent>(
            HttpMethod.Post,
            "/api/v1/media/upload-url",
            request,
            idempotencyKey,
            ct: ct);
    }

    public async Task<PresignedUploadIntent> UploadBytesAsync(
        byte[] data,
        string contentType,
        string dataRegion = "eu",
        int expiresInSec = 300,
        string? idempotencyKey = null,
        CancellationToken ct = default)
    {
        if (data is null) throw new ArgumentNullException(nameof(data));
        if (data.Length == 0) throw new ArgumentException("Media payload must not be empty.", nameof(data));

        var intent = await CreateUploadUrlAsync(
            new CreateUploadUrlRequest(
                ContentType: contentType,
                ContentLength: data.Length,
                DataRegion: dataRegion,
                ExpiresInSec: expiresInSec),
            idempotencyKey,
            ct).ConfigureAwait(false);

        await _transport.PutPresignedBytesAsync(
            intent.UploadUrl,
            data,
            string.IsNullOrWhiteSpace(intent.ContentType) ? contentType : intent.ContentType,
            intent.Headers,
            ct).ConfigureAwait(false);

        return intent;
    }

    public async Task<PresignedUploadIntent> UploadBytesAsync(
        PresignedUploadIntent intent,
        byte[] data,
        CancellationToken ct = default)
    {
        if (intent is null) throw new ArgumentNullException(nameof(intent));
        if (data is null) throw new ArgumentNullException(nameof(data));

        await _transport.PutPresignedBytesAsync(
            intent.UploadUrl,
            data,
            intent.ContentType,
            intent.Headers,
            ct).ConfigureAwait(false);

        return intent;
    }

    public Task PutPresignedBytesAsync(
        string uploadUrl,
        byte[] data,
        string contentType,
        IReadOnlyDictionary<string, string>? headers = null,
        CancellationToken ct = default) =>
        _transport.PutPresignedBytesAsync(uploadUrl, data, contentType, headers, ct);
}

public sealed class IngestResource
{
    private readonly NovinTransport _transport;

    internal IngestResource(NovinTransport transport)
    {
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
    }

    public Task<IngestJobResponse> SubmitAsync(
        IngestEventRequest request,
        string? idempotencyKey = null,
        CancellationToken ct = default)
    {
        if (request is null) throw new ArgumentNullException(nameof(request));
        if (string.IsNullOrWhiteSpace(request.BrandId))
            throw new ArgumentException("BrandId must not be empty.", nameof(request));

        return _transport.SendJsonAsync<IngestJobResponse>(
            HttpMethod.Post,
            "/api/v1/ingest",
            request,
            idempotencyKey,
            ct: ct);
    }

    public Task<IngestJobResponse> GetAsync(string jobId, CancellationToken ct = default)
    {
        var seg = NovinTransport.EncodeSegment(jobId, nameof(jobId));
        return _transport.SendJsonAsync<IngestJobResponse>(
            HttpMethod.Get,
            $"/api/v1/ingest/{seg}",
            ct: ct);
    }
}

public sealed class IncidentsResource
{
    private readonly NovinTransport _transport;

    internal IncidentsResource(NovinTransport transport)
    {
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
    }

    public Task<JsonElement> ListAsync(ListIncidentsQuery query, CancellationToken ct = default)
    {
        if (query is null) throw new ArgumentNullException(nameof(query));
        if (string.IsNullOrWhiteSpace(query.BrandId))
            throw new ArgumentException("BrandId must not be empty.", nameof(query));

        var safeLimit = query.Limit <= 0 ? 50 : query.Limit;
        var qs = NovinTransport.BuildQuery(
            ("brand_id", query.BrandId.Trim()),
            ("limit", safeLimit.ToString(CultureInfo.InvariantCulture)),
            ("site_id", string.IsNullOrWhiteSpace(query.SiteId) ? null : query.SiteId!.Trim()),
            ("camera_id", string.IsNullOrWhiteSpace(query.CameraId) ? null : query.CameraId!.Trim()),
            ("cursor", string.IsNullOrWhiteSpace(query.Cursor) ? null : query.Cursor!.Trim()),
            ("action", string.IsNullOrWhiteSpace(query.Action) ? null : query.Action!.Trim()),
            ("external_ref", string.IsNullOrWhiteSpace(query.ExternalRef) ? null : query.ExternalRef!.Trim()),
            ("status", string.IsNullOrWhiteSpace(query.Status) ? null : query.Status!.Trim()),
            ("since", string.IsNullOrWhiteSpace(query.Since) ? null : query.Since!.Trim()),
            ("until", string.IsNullOrWhiteSpace(query.Until) ? null : query.Until!.Trim())
        );

        return _transport.SendJsonElementAsync(HttpMethod.Get, "/api/v1/incidents" + qs, ct: ct);
    }

    public Task<JsonElement> GetAsync(string jobId, int waitMs = 0, CancellationToken ct = default)
    {
        var seg = NovinTransport.EncodeSegment(jobId, nameof(jobId));
        var qs = waitMs > 0
            ? NovinTransport.BuildQuery(("wait_ms", waitMs.ToString(CultureInfo.InvariantCulture)))
            : string.Empty;
        return _transport.SendJsonElementAsync(HttpMethod.Get, $"/api/v1/incidents/{seg}" + qs, ct: ct);
    }

    public Task<JsonElement> UpdatesAsync(
        string identifier,
        IncidentUpdatesQuery? query = null,
        CancellationToken ct = default)
    {
        var seg = NovinTransport.EncodeSegment(identifier, nameof(identifier));
        var q = query ?? new IncidentUpdatesQuery();
        var sinceSeq = q.SinceSeq < 0 ? 0 : q.SinceSeq;
        var limit = q.Limit <= 0 ? 200 : q.Limit;
        var qs = NovinTransport.BuildQuery(
            ("since_seq", sinceSeq.ToString(CultureInfo.InvariantCulture)),
            ("limit", limit.ToString(CultureInfo.InvariantCulture)),
            ("wait_ms", q.WaitMs > 0 ? q.WaitMs.ToString(CultureInfo.InvariantCulture) : null)
        );
        return _transport.SendJsonElementAsync(HttpMethod.Get, $"/api/v1/incidents/{seg}/updates" + qs, ct: ct);
    }

    public Task<SteerIncidentResponse> SteerAsync(
        string incidentId,
        SteerIncidentRequest request,
        string? idempotencyKey = null,
        CancellationToken ct = default)
    {
        if (request is null) throw new ArgumentNullException(nameof(request));
        if (string.IsNullOrWhiteSpace(request.Message))
            throw new ArgumentException("Steering message must not be empty.", nameof(request));
        if (request.CameraIds is { Count: > 4 })
            throw new ArgumentException("At most 4 focus camera_ids may be provided.", nameof(request));

        var seg = NovinTransport.EncodeSegment(incidentId, nameof(incidentId));
        return _transport.SendJsonAsync<SteerIncidentResponse>(
            HttpMethod.Post,
            $"/api/v1/incidents/{seg}/steer",
            request,
            idempotencyKey,
            ct: ct);
    }
}

public sealed class SitesResource
{
    private readonly NovinTransport _transport;

    internal SitesResource(NovinTransport transport)
    {
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
    }

    public Task<SiteContextResponse> UpsertAsync(
        string siteId,
        SiteContextRequest request,
        string? idempotencyKey = null,
        CancellationToken ct = default)
    {
        if (request is null) throw new ArgumentNullException(nameof(request));
        var seg = NovinTransport.EncodeSegment(siteId, nameof(siteId));
        return _transport.SendJsonAsync<SiteContextResponse>(
            HttpMethod.Put,
            $"/api/v1/sites/{seg}",
            request,
            idempotencyKey,
            ct: ct);
    }

    public Task<SiteContextResponse> GetAsync(string siteId, CancellationToken ct = default)
    {
        var seg = NovinTransport.EncodeSegment(siteId, nameof(siteId));
        return _transport.SendJsonAsync<SiteContextResponse>(
            HttpMethod.Get,
            $"/api/v1/sites/{seg}",
            ct: ct);
    }
}

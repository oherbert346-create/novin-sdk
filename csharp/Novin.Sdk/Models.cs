using System.Text.Json;
using System.Text.Json.Serialization;

namespace Novin.Sdk;

public sealed record NovinClientOptions(
    string BaseUrl,
    string ApiKey = "",
    TimeSpan? Timeout = null,
    int MaxRetries = 2,
    bool AllowInsecureHttp = false
);

public sealed record HealthResponse(
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("service")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Service = null,
    [property: JsonPropertyName("version")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Version = null
);

public sealed record CreateUploadUrlRequest(
    [property: JsonPropertyName("content_type")] string ContentType,
    [property: JsonPropertyName("content_length")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    long? ContentLength = null,
    [property: JsonPropertyName("data_region")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? DataRegion = "eu",
    [property: JsonPropertyName("expires_in_sec")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    int? ExpiresInSec = 300
);

public sealed record PresignedUploadIntent(
    [property: JsonPropertyName("media_ref")] string MediaRef,
    [property: JsonPropertyName("upload_url")] string UploadUrl,
    [property: JsonPropertyName("method")] string Method,
    [property: JsonPropertyName("headers")] IReadOnlyDictionary<string, string>? Headers,
    [property: JsonPropertyName("content_type")] string ContentType,
    [property: JsonPropertyName("max_bytes")] long MaxBytes,
    [property: JsonPropertyName("expires_at")] string ExpiresAt,
    [property: JsonPropertyName("data_region")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? DataRegion = null
);

public sealed record IdentityEnvelope(
    [property: JsonPropertyName("site_uid")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? SiteUid = null,
    [property: JsonPropertyName("camera_uid")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? CameraUid = null,
    [property: JsonPropertyName("vendor_site_ref")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? VendorSiteRef = null,
    [property: JsonPropertyName("vendor_camera_ref")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? VendorCameraRef = null,
    [property: JsonPropertyName("connector_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? ConnectorId = null
);

public sealed record SitePlacement(
    [property: JsonPropertyName("site_id")] string SiteId,
    [property: JsonPropertyName("camera_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? CameraId = null,
    [property: JsonPropertyName("zone")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Zone = null,
    [property: JsonPropertyName("site_name")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? SiteName = null
);

public sealed record IngestMedia(
    [property: JsonPropertyName("image_b64")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? ImageB64 = null,
    [property: JsonPropertyName("image_urls")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? ImageUrls = null,
    [property: JsonPropertyName("image_timestamps")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? ImageTimestamps = null,
    [property: JsonPropertyName("video_url")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? VideoUrl = null,
    [property: JsonPropertyName("video_file_b64")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? VideoFileB64 = null,
    [property: JsonPropertyName("event_bundle")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyDictionary<string, object?>? EventBundle = null
);

public sealed record KeyholderContact(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("phone")] string Phone,
    [property: JsonPropertyName("role")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Role = "keyholder",
    [property: JsonPropertyName("priority")] int Priority = 1,
    [property: JsonPropertyName("notify_on")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? NotifyOn = null,
    [property: JsonPropertyName("channels")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? Channels = null,
    [property: JsonPropertyName("email")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Email = null,
    [property: JsonPropertyName("notes")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Notes = null
);

public sealed record AlarmContext(
    [property: JsonPropertyName("alarm_code")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? AlarmCode = null,
    [property: JsonPropertyName("event_type")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? EventType = null,
    [property: JsonPropertyName("zone")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Zone = null,
    [property: JsonPropertyName("panel_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? PanelId = null,
    [property: JsonPropertyName("armed_state")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? ArmedState = null,
    [property: JsonPropertyName("priority")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Priority = null,
    [property: JsonPropertyName("triggered_at")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? TriggeredAt = null
);

public sealed record EscalationInfo(
    [property: JsonPropertyName("required")] bool Required,
    [property: JsonPropertyName("recommended_action")] string RecommendedAction,
    [property: JsonPropertyName("keyholders")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<KeyholderContact>? Keyholders = null,
    [property: JsonPropertyName("callback_url")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? CallbackUrl = null
);

public sealed record SiteDestination(
    [property: JsonPropertyName("url")] string Url,
    [property: JsonPropertyName("kind")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Kind = null,
    [property: JsonPropertyName("auth_header")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? AuthHeader = null,
    [property: JsonPropertyName("auth_value")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? AuthValue = null,
    [property: JsonPropertyName("live")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    bool? Live = null
);

public sealed record SiteContextRequest(
    [property: JsonPropertyName("site_name")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? SiteName = null,
    [property: JsonPropertyName("site_type")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? SiteType = null,
    [property: JsonPropertyName("expected_hours")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? ExpectedHours = null,
    [property: JsonPropertyName("timezone")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Timezone = null,
    [property: JsonPropertyName("brief")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Brief = null,
    [property: JsonPropertyName("cameras")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? Cameras = null,
    [property: JsonPropertyName("site_policies")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? SitePolicies = null,
    [property: JsonPropertyName("critical_assets")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? CriticalAssets = null,
    [property: JsonPropertyName("restricted_zones")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? RestrictedZones = null,
    [property: JsonPropertyName("high_value_zones")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? HighValueZones = null,
    [property: JsonPropertyName("known_benign_patterns")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? KnownBenignPatterns = null,
    [property: JsonPropertyName("authorized_contractors")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<IReadOnlyDictionary<string, object?>>? AuthorizedContractors = null,
    [property: JsonPropertyName("keyholders")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<KeyholderContact>? Keyholders = null,
    [property: JsonPropertyName("response_policy")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyDictionary<string, object?>? ResponsePolicy = null,
    [property: JsonPropertyName("temporary_notes")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? TemporaryNotes = null,
    [property: JsonPropertyName("webhook_url")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? WebhookUrl = null,
    [property: JsonPropertyName("destinations")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<SiteDestination>? Destinations = null
);

public sealed record SiteContextResponse(
    [property: JsonPropertyName("site_id")] string SiteId,
    [property: JsonPropertyName("brand_id")] string BrandId,
    [property: JsonPropertyName("site_name")] string SiteName,
    [property: JsonPropertyName("site_type")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? SiteType = null,
    [property: JsonPropertyName("expected_hours")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? ExpectedHours = null,
    [property: JsonPropertyName("timezone")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Timezone = null,
    [property: JsonPropertyName("brief")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Brief = null,
    [property: JsonPropertyName("cameras")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? Cameras = null,
    [property: JsonPropertyName("site_policies")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? SitePolicies = null,
    [property: JsonPropertyName("critical_assets")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? CriticalAssets = null,
    [property: JsonPropertyName("restricted_zones")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? RestrictedZones = null,
    [property: JsonPropertyName("high_value_zones")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? HighValueZones = null,
    [property: JsonPropertyName("known_benign_patterns")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? KnownBenignPatterns = null,
    [property: JsonPropertyName("authorized_contractors")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<IReadOnlyDictionary<string, JsonElement>>? AuthorizedContractors = null,
    [property: JsonPropertyName("keyholders")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<KeyholderContact>? Keyholders = null,
    [property: JsonPropertyName("response_policy")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyDictionary<string, JsonElement>? ResponsePolicy = null,
    [property: JsonPropertyName("temporary_notes")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? TemporaryNotes = null,
    [property: JsonPropertyName("webhook_url")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? WebhookUrl = null,
    [property: JsonPropertyName("webhook_verified")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    bool? WebhookVerified = null,
    [property: JsonPropertyName("destinations")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<IReadOnlyDictionary<string, JsonElement>>? Destinations = null,
    [property: JsonPropertyName("needs_context")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    bool? NeedsContext = null,
    [property: JsonPropertyName("updated_at")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? UpdatedAt = null
);

public sealed record IngestEventRequest(
    [property: JsonPropertyName("brand_id")] string BrandId,
    [property: JsonPropertyName("site")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    SitePlacement? Site = null,
    [property: JsonPropertyName("site_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? SiteId = null,
    [property: JsonPropertyName("camera_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? CameraId = null,
    [property: JsonPropertyName("identity")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IdentityEnvelope? Identity = null,
    [property: JsonPropertyName("external_ref")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? ExternalRef = null,
    [property: JsonPropertyName("media_refs")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? MediaRefs = null,
    [property: JsonPropertyName("media")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IngestMedia? Media = null,
    [property: JsonPropertyName("headless_mode")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    bool? HeadlessMode = null,
    [property: JsonPropertyName("source_system")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? SourceSystem = null,
    [property: JsonPropertyName("integration_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? IntegrationId = null,
    [property: JsonPropertyName("context")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyDictionary<string, object?>? Context = null,
    [property: JsonPropertyName("alarm")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    AlarmContext? Alarm = null,
    [property: JsonPropertyName("keyholders")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<KeyholderContact>? Keyholders = null,
    [property: JsonPropertyName("callback_url")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? CallbackUrl = null,
    [property: JsonPropertyName("deliver_to")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? DeliverTo = null,
    [property: JsonPropertyName("upstream_observations")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyDictionary<string, object?>? UpstreamObservations = null,
    [property: JsonPropertyName("hints")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyDictionary<string, object?>? Hints = null
);

public sealed record IngestJobResponse(
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("job_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? JobId = null,
    [property: JsonPropertyName("event_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? EventId = null,
    [property: JsonPropertyName("external_ref")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? ExternalRef = null,
    [property: JsonPropertyName("poll_url")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? PollUrl = null,
    [property: JsonPropertyName("brand_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? BrandId = null,
    [property: JsonPropertyName("site_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? SiteId = null,
    [property: JsonPropertyName("camera_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? CameraId = null,
    [property: JsonPropertyName("sandbox")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    bool? Sandbox = null,
    [property: JsonPropertyName("event")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    JsonElement? Event = null,
    [property: JsonPropertyName("response")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    JsonElement? Response = null,
    [property: JsonPropertyName("escalation")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    EscalationInfo? Escalation = null,
    [property: JsonPropertyName("reasoning")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    JsonElement? Reasoning = null
);

public sealed record ListIncidentsQuery(
    string BrandId,
    int Limit = 50,
    string? SiteId = null,
    string? CameraId = null,
    string? Cursor = null,
    string? Action = null,
    string? ExternalRef = null,
    string? Status = null,
    string? Since = null,
    string? Until = null
);

public sealed record IncidentUpdatesQuery(
    int SinceSeq = 0,
    int Limit = 200,
    int WaitMs = 0
);

public sealed record SteerIncidentRequest(
    [property: JsonPropertyName("message")] string Message,
    [property: JsonPropertyName("actor")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Actor = null,
    [property: JsonPropertyName("camera_ids")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? CameraIds = null
);

public sealed record SteerIncidentResponse(
    [property: JsonPropertyName("accepted")] bool Accepted,
    [property: JsonPropertyName("incident_id")] string IncidentId,
    [property: JsonPropertyName("message_id")] string MessageId,
    [property: JsonPropertyName("sequence")] int Sequence,
    [property: JsonPropertyName("delivered")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Delivered = null,
    [property: JsonPropertyName("camera_ids")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? CameraIds = null
);

public sealed record CameraMetadata(
    [property: JsonPropertyName("camera_id")] string CameraId,
    [property: JsonPropertyName("name")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Name = null,
    [property: JsonPropertyName("site_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? SiteId = null,
    [property: JsonPropertyName("zone")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Zone = null,
    [property: JsonPropertyName("has_rtsp")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    bool? HasRtsp = null,
    [property: JsonPropertyName("has_ptz")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    bool? HasPtz = null,
    [property: JsonPropertyName("capabilities")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? Capabilities = null,
    [property: JsonPropertyName("status")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Status = null
);

public sealed record RegisterProviderRequest(
    [property: JsonPropertyName("site_id")] string SiteId,
    [property: JsonPropertyName("integration_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? IntegrationId = null,
    [property: JsonPropertyName("capabilities")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? Capabilities = null,
    [property: JsonPropertyName("cameras")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<CameraMetadata>? Cameras = null,
    [property: JsonPropertyName("heartbeat_ttl_sec")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    int? HeartbeatTtlSec = 90,
    [property: JsonPropertyName("webhook_destination_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? WebhookDestinationId = null
);

public sealed record ProviderHeartbeatRequest(
    [property: JsonPropertyName("site_id")] string SiteId,
    [property: JsonPropertyName("integration_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? IntegrationId = null
);

public sealed record SubmitToolResultRequest(
    [property: JsonPropertyName("status")] string Status = "ok",
    [property: JsonPropertyName("media_ref")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? MediaRef = null,
    [property: JsonPropertyName("captured_at")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? CapturedAt = null,
    [property: JsonPropertyName("data")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyDictionary<string, object?>? Data = null,
    [property: JsonPropertyName("error_code")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? ErrorCode = null,
    [property: JsonPropertyName("error_message")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? ErrorMessage = null
);

public sealed record UiCapabilitiesRequest(
    [property: JsonPropertyName("integration_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? IntegrationId = null,
    [property: JsonPropertyName("enabled")] bool Enabled = true,
    [property: JsonPropertyName("actions")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? Actions = null,
    [property: JsonPropertyName("max_cameras_on_screen")] int MaxCamerasOnScreen = 4,
    [property: JsonPropertyName("mirror_to_webhooks")] bool MirrorToWebhooks = false
);

public sealed record StreamSubscribeOptions(
    string? LastEventId = null,
    string? SiteId = null,
    string? IntegrationId = null,
    IReadOnlyList<string>? Events = null,
    int? MaxEvents = null,
    double? KeepaliveSec = null,
    bool Reconnect = true,
    int MaxReconnects = 5,
    TimeSpan? ReconnectDelay = null
);

public sealed record SseEvent(
    string Id,
    string Event,
    JsonElement Data,
    string RawData
);

public sealed record UiDirectivePayload(
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("camera_ids")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? CameraIds = null,
    [property: JsonPropertyName("directive_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? DirectiveId = null,
    [property: JsonPropertyName("incident_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? IncidentId = null,
    [property: JsonPropertyName("event_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? EventId = null,
    [property: JsonPropertyName("site_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? SiteId = null,
    [property: JsonPropertyName("reason")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Reason = null
);

public sealed record ToolRequestPayload(
    [property: JsonPropertyName("call_id")] string CallId,
    [property: JsonPropertyName("tool")] string Tool,
    [property: JsonPropertyName("camera_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? CameraId = null,
    [property: JsonPropertyName("site_id")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? SiteId = null,
    [property: JsonPropertyName("args")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    JsonElement? Args = null,
    [property: JsonPropertyName("deadline_ms")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    int? DeadlineMs = null,
    [property: JsonPropertyName("upload_url")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? UploadUrl = null,
    [property: JsonPropertyName("upload_method")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? UploadMethod = null,
    [property: JsonPropertyName("upload_headers")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyDictionary<string, string>? UploadHeaders = null,
    [property: JsonPropertyName("media_ref")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? MediaRef = null,
    [property: JsonPropertyName("result_endpoint")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? ResultEndpoint = null
);

public sealed record ToolCaptureResult(
    byte[] Bytes,
    string ContentType = "image/jpeg",
    string? CapturedAt = null,
    IReadOnlyDictionary<string, object?>? Data = null,
    string? MediaRef = null
);

public sealed record CameraBridgeOptions(
    string SiteId,
    IReadOnlyList<CameraMetadata> Cameras,
    string IntegrationId = "",
    IReadOnlyList<string>? Capabilities = null,
    int HeartbeatTtlSec = 90,
    string? WebhookDestinationId = null,
    UiCapabilitiesRequest? UiCapabilities = null,
    StreamSubscribeOptions? StreamOptions = null,
    TimeSpan? HeartbeatInterval = null,
    int DefaultToolDeadlineMs = 15000
)
{
    public Func<ToolRequestPayload, CancellationToken, Task<ToolCaptureResult>>? OnCaptureStillAsync { get; init; }
    public Func<ToolRequestPayload, CancellationToken, Task<ToolCaptureResult>>? OnCaptureClipAsync { get; init; }
    public Func<ToolRequestPayload, CancellationToken, Task<IReadOnlyList<CameraMetadata>>>? OnListCamerasAsync { get; init; }
    public Func<ToolRequestPayload, CancellationToken, Task<IReadOnlyDictionary<string, object?>?>>? OnPtzAsync { get; init; }
    public Func<UiDirectivePayload, CancellationToken, Task>? OnUiDirectiveAsync { get; init; }
    public Func<SseEvent, CancellationToken, Task>? OnVerdictAsync { get; init; }
    public Action<Exception>? OnError { get; init; }
}

public sealed record BuildWebhookHeadersOptions(
    byte[] RawBody,
    string Secret,
    string EventType,
    string DeliveryId,
    long? Timestamp = null,
    string? PreviousSecret = null,
    string? SiteId = null,
    string? CameraId = null
);

public sealed record VerifyWebhookOptions(
    byte[] RawBody,
    IEnumerable<KeyValuePair<string, string>> Headers,
    string Secret,
    int ToleranceSec = 300,
    long? NowTs = null,
    bool AllowLegacy = false,
    Func<string, bool>? ReplayCheck = null
);

public sealed record WebhookVerificationResult(
    bool Ok,
    string Scheme,
    string Event,
    string DeliveryId,
    string ErrorCategory = "",
    string Message = ""
);

public sealed class WebhookVerificationException : Exception
{
    public string ErrorCategory { get; }
    public string Scheme { get; }
    public string Event { get; }
    public string DeliveryId { get; }

    public WebhookVerificationException(
        string errorCategory,
        string message,
        string scheme = "",
        string eventType = "",
        string deliveryId = "")
        : base(string.IsNullOrWhiteSpace(message) ? $"Webhook verification failed: {errorCategory}" : message)
    {
        ErrorCategory = errorCategory;
        Scheme = scheme;
        Event = eventType;
        DeliveryId = deliveryId;
    }
}

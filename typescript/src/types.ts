/** Public TypeScript types for the Novin Cloud VMS Enterprise Integration API and signed webhooks. */

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | JsonValue[];
export interface JsonObject {
  [key: string]: unknown;
}

export interface NovinClientOptions {
  baseUrl: string;
  apiKey?: string;
  timeoutMs?: number;
  allowInsecureHttp?: boolean;
  maxRetries?: number;
  retryBaseDelayMs?: number;
  retryMaxDelayMs?: number;
  fetchImpl?: typeof fetch;
  userAgent?: string;
}

export interface RequestOptions {
  params?: Record<string, string | number | boolean | null | undefined>;
  headers?: Record<string, string>;
  idempotencyKey?: string;
  signal?: AbortSignal;
  skipAuth?: boolean;
}

export interface NovinApiErrorOptions {
  statusCode: number;
  detail: string;
  errorCode?: string | null;
  requestId?: string | null;
  retryAfterMs?: number | null;
}

export interface HealthResponse extends JsonObject {
  status: string;
}

export interface IngestSitePayload {
  site_id: string;
  camera_id?: string;
  site_name?: string;
  zone?: string;
}

export interface IngestIdentityPayload {
  site_uid?: string;
  camera_uid?: string;
  vendor_site_ref?: string;
  vendor_camera_ref?: string;
  connector_id?: string;
}

export interface IngestMediaPayload {
  image_b64?: string[];
  image_urls?: string[];
  image_timestamps?: string[];
  video_url?: string | null;
  video_file_b64?: string | null;
  event_bundle?: JsonObject | null;
}

export type KeyholderChannel = "phone" | "sms" | "whatsapp" | "email";
export type KeyholderNotifyAction = "alert" | "review";

export interface KeyholderContact {
  name: string;
  phone: string;
  email?: string;
  role?: string;
  priority?: number;
  channels?: KeyholderChannel[];
  notify_on?: KeyholderNotifyAction[];
  notes?: string;
}

export interface AlarmContext {
  event_type?: string;
  zone?: string;
  alarm_code?: string;
  panel_id?: string;
  armed_state?: string;
  priority?: string;
  triggered_at?: string;
}

export type EscalationRecommendedAction =
  | "escalate_keyholder"
  | "escalate_operator"
  | "operator_review"
  | "close_no_action";

export interface EscalationInfo {
  required: boolean;
  recommended_action: EscalationRecommendedAction;
  keyholders: KeyholderContact[];
  callback_url?: string | null;
}

export interface SiteDestination {
  url: string;
  kind?: "json" | "email" | "slack" | "teams" | "discord";
  auth_header?: "Authorization" | "X-API-Key" | "X-Auth-Token";
  auth_value?: string;
  live?: boolean;
}

export interface SiteContextPayload extends JsonObject {
  site_name?: string;
  site_type?: string;
  timezone?: string;
  expected_hours?: string;
  brief?: string;
  cameras?: string[];
  site_policies?: string[];
  known_benign_patterns?: string[];
  high_value_zones?: string[];
  restricted_zones?: string[];
  critical_assets?: string[];
  temporary_notes?: string[];
  authorized_contractors?: JsonObject[];
  keyholders?: KeyholderContact[];
  response_policy?: JsonObject;
  webhook_url?: string | null;
  destinations?: SiteDestination[];
}

export interface SiteContextResponse extends JsonObject {
  site_id: string;
  brand_id: string;
  site_name: string;
  site_type?: string;
  timezone?: string | null;
  expected_hours?: string | null;
  brief?: string | null;
  cameras?: string[];
  site_policies?: string[];
  known_benign_patterns?: string[];
  high_value_zones?: string[];
  restricted_zones?: string[];
  critical_assets?: string[];
  temporary_notes?: string[];
  authorized_contractors?: JsonObject[];
  keyholders?: KeyholderContact[];
  response_policy?: JsonObject;
  webhook_url?: string | null;
  webhook_verified?: boolean;
  destinations?: JsonObject[];
  needs_context?: boolean;
  updated_at?: string | null;
}

export interface IngestEventPayload extends JsonObject {
  brand_id?: string;
  site?: IngestSitePayload;
  site_id?: string;
  camera_id?: string;
  identity?: IngestIdentityPayload;
  media_refs?: string[];
  media?: IngestMediaPayload;
  external_ref?: string;
  headless_mode?: boolean;
  source_system?: string;
  integration_id?: string;
  context?: JsonObject;
  alarm?: AlarmContext;
  keyholders?: KeyholderContact[];
  callback_url?: string | null;
  deliver_to?: string[];
  upstream_observations?: JsonObject;
  hints?: JsonObject;
}

export interface SteerIncidentParams {
  message: string;
  actor?: string;
  cameraIds?: string[];
  camera_ids?: string[];
}

export interface IngestJobResponse extends JsonObject {
  job_id: string;
  status: string;
  event_id?: string;
  poll_url?: string;
  event?: JsonObject;
  response?: JsonObject;
  escalation?: EscalationInfo;
  reasoning?: JsonObject;
  sandbox?: boolean;
}

export interface ListIncidentsParams {
  limit?: number;
  siteId?: string;
  site_id?: string;
  brandId?: string;
  brand_id?: string;
  cursor?: string;
  action?: string;
  externalRef?: string;
  external_ref?: string;
  status?: string;
  since?: string;
  until?: string;
  cameraId?: string;
  camera_id?: string;
}

export interface GetIncidentParams {
  waitMs?: number;
  wait_ms?: number;
}

export type IncidentRecord = JsonObject;

export interface IncidentsListResponse extends JsonObject {
  items?: IncidentRecord[];
  incidents?: IncidentRecord[];
}

export type WebhookScheme = "v1_rotated" | "v2" | "legacy";
export type WebhookHeaders = Record<string, string>;
export type HeaderMap = Headers | Record<string, string | string[] | undefined>;

export interface BuildWebhookHeadersOptions {
  secret: string;
  previousSecret?: string;
  eventType?: string;
  deliveryId?: string;
  timestamp?: number;
  loopToken?: string;
  siteId?: string;
  cameraId?: string;
  destinationId?: string;
}

export interface VerifyWebhookOptions {
  toleranceSec?: number;
  nowTs?: number;
  allowLegacy?: boolean;
  replayCheck?: (deliveryId: string) => boolean;
}

export interface VerifiedWebhook {
  scheme: WebhookScheme;
  timestamp: number | null;
  event: string;
  deliveryId: string;
  siteId: string;
  cameraId: string;
  payload: unknown;
}

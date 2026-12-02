import { encodePathSegment, NovinTransport } from "./transport.ts";
import {
  buildWebhookHeaders,
  signV1Rotated,
  verifyWebhookSignature,
} from "./webhooks.ts";
import type {
  BuildWebhookHeadersOptions,
  GetIncidentParams,
  HeaderMap,
  IncidentRecord,
  IncidentsListResponse,
  IngestEventPayload,
  IngestJobResponse,
  JsonObject,
  ListIncidentsParams,
  RequestOptions,
  SiteContextPayload,
  SiteContextResponse,
  SteerIncidentParams,
  VerifiedWebhook,
  VerifyWebhookOptions,
  WebhookHeaders,
} from "./types.ts";

function buildIncidentsParams(params?: ListIncidentsParams): Record<string, string | number> {
  const limit =
    params?.limit !== undefined && Number.isFinite(params.limit) ? Math.trunc(params.limit) : 50;
  const query: Record<string, string | number> = { limit };
  const optional: Record<string, string | undefined> = {
    brand_id: params?.brandId ?? params?.brand_id,
    site_id: params?.siteId ?? params?.site_id,
    cursor: params?.cursor,
    action: params?.action,
    external_ref: params?.externalRef ?? params?.external_ref,
    status: params?.status,
    since: params?.since,
    until: params?.until,
    camera_id: params?.cameraId ?? params?.camera_id,
  };
  for (const [k, v] of Object.entries(optional)) {
    if (v) {
      query[k] = v;
    }
  }
  return query;
}

export class IngestResource {
  #transport: NovinTransport;

  constructor(transport: NovinTransport) {
    this.#transport = transport;
  }

  async submit(payload: IngestEventPayload, options?: RequestOptions): Promise<IngestJobResponse> {
    return this.#transport.request<IngestJobResponse>(
      "POST",
      "/api/v1/ingest",
      { ...payload },
      options
    );
  }

  async create(payload: IngestEventPayload, options?: RequestOptions): Promise<IngestJobResponse> {
    return this.submit(payload, options);
  }

  async get(jobId: string, options?: RequestOptions): Promise<IngestJobResponse> {
    const id = encodePathSegment(jobId, "jobId");
    return this.#transport.request<IngestJobResponse>(
      "GET",
      `/api/v1/ingest/${id}`,
      undefined,
      options
    );
  }

  async getJob(jobId: string, options?: RequestOptions): Promise<IngestJobResponse> {
    return this.get(jobId, options);
  }
}

export class IncidentsResource {
  #transport: NovinTransport;

  constructor(transport: NovinTransport) {
    this.#transport = transport;
  }

  async list(
    params?: ListIncidentsParams,
    options?: RequestOptions
  ): Promise<IncidentsListResponse> {
    return this.#transport.request<IncidentsListResponse>("GET", "/api/v1/incidents", undefined, {
      ...options,
      params: { ...buildIncidentsParams(params), ...options?.params },
    });
  }

  async get(
    jobId: string,
    params?: GetIncidentParams | RequestOptions,
    options?: RequestOptions
  ): Promise<IncidentRecord> {
    const id = encodePathSegment(jobId, "jobId");
    let resolvedOptions = options;
    let waitMs: number | undefined;
    if (params && ("waitMs" in params || "wait_ms" in params)) {
      waitMs = params.waitMs ?? params.wait_ms;
    } else if (params && !options) {
      resolvedOptions = params as RequestOptions;
    }
    const extraParams =
      waitMs !== undefined && Number.isFinite(waitMs) ? { wait_ms: Math.trunc(waitMs) } : undefined;
    return this.#transport.request<IncidentRecord>(
      "GET",
      `/api/v1/incidents/${id}`,
      undefined,
      extraParams || resolvedOptions
        ? { ...resolvedOptions, params: { ...extraParams, ...resolvedOptions?.params } }
        : undefined
    );
  }

  async updates(
    identifier: string,
    params?: { sinceSeq?: number; limit?: number; waitMs?: number },
    options?: RequestOptions
  ): Promise<JsonObject> {
    const id = encodePathSegment(identifier, "identifier");
    const query: Record<string, number> = {
      since_seq: params?.sinceSeq ?? 0,
      limit: params?.limit ?? 200,
    };
    if (params?.waitMs && params.waitMs > 0) {
      query.wait_ms = Math.trunc(params.waitMs);
    }
    return this.#transport.request<JsonObject>(
      "GET",
      `/api/v1/incidents/${id}/updates`,
      undefined,
      { ...options, params: { ...query, ...options?.params } }
    );
  }

  async steer(
    incidentId: string,
    params: SteerIncidentParams,
    options?: RequestOptions
  ): Promise<JsonObject> {
    const id = encodePathSegment(incidentId, "incidentId");
    const body: JsonObject = { message: params.message };
    if (params.actor) {
      body.actor = params.actor;
    }
    const cameraIds = params.cameraIds ?? params.camera_ids;
    if (cameraIds && cameraIds.length > 0) {
      body.camera_ids = [...cameraIds];
    }
    return this.#transport.request<JsonObject>(
      "POST",
      `/api/v1/incidents/${id}/steer`,
      body,
      options
    );
  }
}

export class SitesResource {
  #transport: NovinTransport;

  constructor(transport: NovinTransport) {
    this.#transport = transport;
  }

  async upsert(
    siteId: string,
    payload: SiteContextPayload,
    options?: RequestOptions
  ): Promise<SiteContextResponse> {
    const id = encodePathSegment(siteId, "siteId");
    return this.#transport.request<SiteContextResponse>(
      "PUT",
      `/api/v1/sites/${id}`,
      { ...payload },
      options
    );
  }

  async get(siteId: string, options?: RequestOptions): Promise<SiteContextResponse> {
    const id = encodePathSegment(siteId, "siteId");
    return this.#transport.request<SiteContextResponse>(
      "GET",
      `/api/v1/sites/${id}`,
      undefined,
      options
    );
  }
}

export class WebhooksResource {
  constructor(_transport?: NovinTransport) {}

  signV1Rotated(rawBody: Uint8Array | string, secret: string, timestamp: number): string {
    return signV1Rotated(rawBody, secret, timestamp);
  }

  buildHeaders(rawBody: Uint8Array | string, options: BuildWebhookHeadersOptions): WebhookHeaders {
    return buildWebhookHeaders(rawBody, options);
  }

  verify(
    rawBody: Uint8Array | string,
    headers: HeaderMap,
    secret: string,
    options?: VerifyWebhookOptions
  ): VerifiedWebhook {
    return verifyWebhookSignature(rawBody, headers, secret, options);
  }

  verifySignature(
    rawBody: Uint8Array | string,
    headers: HeaderMap,
    secret: string,
    options?: VerifyWebhookOptions
  ): VerifiedWebhook {
    return this.verify(rawBody, headers, secret, options);
  }
}

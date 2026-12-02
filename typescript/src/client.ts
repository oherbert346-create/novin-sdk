import { NovinTransport } from "./transport.ts";
import { MediaResource, ProviderResource } from "./provider.ts";
import {
  IncidentsResource,
  IngestResource,
  SitesResource,
  WebhooksResource,
} from "./resources.ts";
import { StreamResource } from "./stream.ts";
import type {
  GetIncidentParams,
  HealthResponse,
  IncidentRecord,
  IncidentsListResponse,
  IngestEventPayload,
  IngestJobResponse,
  JsonObject,
  ListIncidentsParams,
  NovinClientOptions,
  RequestOptions,
  SteerIncidentParams,
} from "./types.ts";

export class NovinClient {
  #transport: NovinTransport;
  readonly baseUrl: string;
  readonly ingest: IngestResource;
  readonly incidents: IncidentsResource;
  readonly media: MediaResource;
  readonly provider: ProviderResource;
  readonly sites: SitesResource;
  readonly stream: StreamResource;
  readonly webhooks: WebhooksResource;

  constructor(options: NovinClientOptions) {
    this.#transport = new NovinTransport(options);
    this.baseUrl = this.#transport.baseUrl;
    this.ingest = new IngestResource(this.#transport);
    this.incidents = new IncidentsResource(this.#transport);
    this.media = new MediaResource(this.#transport);
    this.provider = new ProviderResource(this.#transport);
    this.sites = new SitesResource(this.#transport);
    this.stream = new StreamResource(this.#transport);
    this.webhooks = new WebhooksResource(this.#transport);
  }

  get hasApiKey(): boolean {
    return this.#transport.hasApiKey;
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return `NovinClient(baseUrl=${JSON.stringify(this.baseUrl)}, hasApiKey=${this.hasApiKey})`;
  }

  toJSON(): { baseUrl: string; hasApiKey: boolean } {
    return {
      baseUrl: this.baseUrl,
      hasApiKey: this.hasApiKey,
    };
  }

  health(options?: RequestOptions): Promise<HealthResponse> {
    return this.#transport.request<HealthResponse>("GET", "/health", undefined, options);
  }

  ingestEvent(payload: IngestEventPayload, options?: RequestOptions): Promise<IngestJobResponse> {
    return this.ingest.submit(payload, options);
  }

  getIngestJob(jobId: string, options?: RequestOptions): Promise<IngestJobResponse> {
    return this.ingest.getJob(jobId, options);
  }

  listIncidents(
    params?: ListIncidentsParams,
    options?: RequestOptions
  ): Promise<IncidentsListResponse> {
    return this.incidents.list(params, options);
  }

  getIncident(
    jobId: string,
    params?: GetIncidentParams | RequestOptions,
    options?: RequestOptions
  ): Promise<IncidentRecord> {
    return this.incidents.get(jobId, params, options);
  }

  steerIncident(
    incidentId: string,
    params: SteerIncidentParams,
    options?: RequestOptions
  ): Promise<JsonObject> {
    return this.incidents.steer(incidentId, params, options);
  }
}

import { encodePathSegment, NovinApiError, NovinTransport } from "./transport.ts";
import {
  validateUiDirective,
  type SseEvent,
  type StreamResource,
  type StreamSubscribeOptions,
  type ToolRequestHandler,
  type UiDirectiveHandler,
} from "./stream.ts";
import type { JsonObject, RequestOptions } from "./types.ts";

export interface CreateUploadUrlParams {
  contentType: "image/jpeg" | "image/png" | "video/mp4";
  contentLength?: number;
  dataRegion?: "eu" | "uk" | "us";
  expiresInSec?: number;
}

export interface PresignedUploadIntent extends JsonObject {
  media_ref: string;
  upload_url: string;
  method: string;
  headers: Record<string, string>;
  content_type: string;
  max_bytes: number;
  data_region: string;
  expires_at: string;
}

export class MediaResource {
  #transport: NovinTransport;

  constructor(transport: NovinTransport) {
    this.#transport = transport;
  }

  async createUploadUrl(
    params: CreateUploadUrlParams,
    options?: RequestOptions
  ): Promise<PresignedUploadIntent> {
    const body: JsonObject = {
      content_type: params.contentType,
      data_region: params.dataRegion ?? "eu",
      expires_in_sec: params.expiresInSec ?? 300,
    };
    if (params.contentLength !== undefined) {
      body.content_length = Math.trunc(params.contentLength);
    }
    return this.#transport.request<PresignedUploadIntent>(
      "POST",
      "/api/v1/media/upload-url",
      body,
      options
    );
  }

  async uploadBytes(
    data: Uint8Array,
    contentType: "image/jpeg" | "image/png" | "video/mp4" = "image/jpeg",
    options?: RequestOptions & { dataRegion?: "eu" | "uk" | "us"; expiresInSec?: number }
  ): Promise<string> {
    const intent = await this.createUploadUrl(
      {
        contentType,
        contentLength: data.byteLength,
        dataRegion: options?.dataRegion,
        expiresInSec: options?.expiresInSec,
      },
      options
    );
    await this.#transport.putPresigned(
      intent.upload_url,
      data,
      intent.headers,
      options?.signal
    );
    return intent.media_ref;
  }

  async putPresigned(
    uploadUrl: string,
    data: Uint8Array,
    headers?: Record<string, string>,
    signal?: AbortSignal
  ): Promise<void> {
    await this.#transport.putPresigned(uploadUrl, data, headers, signal);
  }
}

export interface RegisterProviderParams {
  cameras: JsonObject[];
  capabilities?: string[];
  siteId?: string;
  integrationId?: string;
  heartbeatTtlSec?: number;
  webhookDestinationId?: string;
}

export interface UiCapabilitiesParams {
  enabled: boolean;
  maxCamerasOnScreen?: number;
  actions?: string[];
  mirrorToWebhooks?: boolean;
  integrationId?: string;
}

export interface SubmitToolResultParams {
  status?: "ok" | "error";
  data?: JsonObject;
  mediaRef?: string;
  capturedAt?: string;
  errorCode?: string;
  errorMessage?: string;
}

export class ProviderResource {
  #transport: NovinTransport;

  constructor(transport: NovinTransport) {
    this.#transport = transport;
  }

  async register(params: RegisterProviderParams, options?: RequestOptions): Promise<JsonObject> {
    const body: JsonObject = {
      site_id: params.siteId ?? "",
      integration_id: params.integrationId ?? "",
      capabilities: params.capabilities ?? ["camera.list", "camera.still"],
      cameras: params.cameras,
      heartbeat_ttl_sec: params.heartbeatTtlSec ?? 90,
    };
    if (params.webhookDestinationId) {
      body.webhook_destination_id = params.webhookDestinationId;
    }
    return this.#transport.request<JsonObject>("PUT", "/api/v1/integrations/provider", body, options);
  }

  async get(siteId?: string, options?: RequestOptions): Promise<JsonObject> {
    return this.#transport.request<JsonObject>(
      "GET",
      "/api/v1/integrations/provider",
      undefined,
      siteId ? { ...options, params: { site_id: siteId, ...options?.params } } : options
    );
  }

  async heartbeat(
    params: { siteId?: string; integrationId?: string } = {},
    options?: RequestOptions
  ): Promise<JsonObject> {
    return this.#transport.request<JsonObject>(
      "POST",
      "/api/v1/integrations/provider/heartbeat",
      {
        site_id: params.siteId ?? "",
        integration_id: params.integrationId ?? "",
      },
      options
    );
  }

  async submitToolResult(
    callId: string,
    params: SubmitToolResultParams = {},
    options?: RequestOptions
  ): Promise<JsonObject> {
    const id = encodePathSegment(callId, "callId");
    const body: JsonObject = {
      status: params.status ?? "ok",
      data: params.data ?? {},
      error_code: params.errorCode ?? "",
      error_message: params.errorMessage ?? "",
    };
    if (params.mediaRef) {
      body.media_ref = params.mediaRef;
    }
    if (params.capturedAt) {
      body.captured_at = params.capturedAt;
    }
    return this.#transport.request<JsonObject>(
      "POST",
      `/api/v1/integrations/tool-results/${id}`,
      body,
      options
    );
  }

  async setUiCapabilities(
    params: UiCapabilitiesParams,
    options?: RequestOptions
  ): Promise<JsonObject> {
    return this.#transport.request<JsonObject>(
      "PUT",
      "/api/v1/integrations/capabilities",
      {
        enabled: params.enabled,
        max_cameras_on_screen: params.maxCamerasOnScreen ?? 4,
        actions: params.actions ?? ["open_cameras", "open_investigation_panel", "show_suggestion"],
        mirror_to_webhooks: params.mirrorToWebhooks ?? false,
        integration_id: params.integrationId ?? "",
      },
      options
    );
  }

  async getUiCapabilities(integrationId?: string, options?: RequestOptions): Promise<JsonObject> {
    return this.#transport.request<JsonObject>(
      "GET",
      "/api/v1/integrations/capabilities",
      undefined,
      integrationId
        ? { ...options, params: { integration_id: integrationId, ...options?.params } }
        : options
    );
  }

  async dispatchSseEvent(
    event: SseEvent,
    handlers: {
      onToolRequest?: ToolRequestHandler;
      onUiDirective?: UiDirectiveHandler;
    }
  ): Promise<JsonObject | null> {
    if (!event.data || typeof event.data !== "object" || Array.isArray(event.data)) {
      return null;
    }
    const payload = event.data as JsonObject;
    if ((event.event === "ui.directive" || event.event === "ui.suggest") && handlers.onUiDirective) {
      const action = String(payload.action ?? "");
      const cams = Array.isArray(payload.camera_ids) ? payload.camera_ids.map(String) : [];
      if (!validateUiDirective(action, cams)) {
        return { ignored: true, reason: "invalid_ui_directive" };
      }
      await handlers.onUiDirective(payload);
      return { handled: true, event: event.event };
    }
    if (event.event === "tool.request" && handlers.onToolRequest) {
      const callId = String(payload.call_id ?? "");
      if (!callId) {
        return null;
      }
      const res = await handlers.onToolRequest(payload);
      return this.submitToolResult(callId, {
        status: res.status === "error" ? "error" : "ok",
        data: (res.data as JsonObject | undefined) ?? {},
        mediaRef: typeof res.media_ref === "string" ? res.media_ref : undefined,
        capturedAt: typeof res.captured_at === "string" ? res.captured_at : undefined,
        errorCode: typeof res.error_code === "string" ? res.error_code : "",
        errorMessage: typeof res.error_message === "string" ? res.error_message : "",
      });
    }
    return null;
  }
}

export interface CameraBridgeClient {
  readonly media: MediaResource;
  readonly provider: ProviderResource;
  readonly stream: StreamResource;
}

export type CameraCaptureResult =
  | Uint8Array
  | (JsonObject & {
      bytes?: Uint8Array;
      content?: Uint8Array;
      contentType?: "image/jpeg" | "image/png" | "video/mp4";
      media_ref?: string;
      captured_at?: string;
      status?: "ok" | "error";
      data?: JsonObject;
      error_code?: string;
      error_message?: string;
    });

export interface CameraBridgeOptions {
  cameras: JsonObject[];
  capabilities?: string[];
  siteId?: string;
  integrationId?: string;
  heartbeatTtlSec?: number;
  heartbeatIntervalMs?: number;
  webhookDestinationId?: string;
  uiCapabilities?: UiCapabilitiesParams;
  onCaptureStill?: (request: JsonObject) => CameraCaptureResult | Promise<CameraCaptureResult>;
  onCaptureClip?: (request: JsonObject) => CameraCaptureResult | Promise<CameraCaptureResult>;
  onListCameras?: (request: JsonObject) => JsonObject[] | JsonObject | Promise<JsonObject[] | JsonObject>;
  onPtz?: (request: JsonObject) => JsonObject | void | Promise<JsonObject | void>;
  onUiDirective?: UiDirectiveHandler;
  onVerdict?: (event: SseEvent) => void | Promise<void>;
  onError?: (error: unknown) => void | Promise<void>;
}

function normalizeHeaders(
  raw: unknown,
  fallbackContentType: string
): Record<string, string> {
  const out: Record<string, string> = {};
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
      if (k.toLowerCase() !== "authorization" && v !== undefined && v !== null) {
        out[k] = String(v);
      }
    }
  }
  const hasContentType = Object.keys(out).some((k) => k.toLowerCase() === "content-type");
  if (!hasContentType && fallbackContentType) {
    out["Content-Type"] = fallbackContentType;
  }
  return out;
}

export class CameraBridge {
  #client: CameraBridgeClient;
  #options: CameraBridgeOptions;
  #capabilities: string[];
  #heartbeatTtlSec: number;
  #heartbeatIntervalMs: number;
  #abortController: AbortController | null = null;
  #heartbeatTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(client: CameraBridgeClient, options: CameraBridgeOptions) {
    this.#client = client;
    this.#options = {
      ...options,
      cameras: options.cameras.map((c) => ({ ...c })),
    };
    this.#heartbeatTtlSec = Math.max(15, Math.trunc(options.heartbeatTtlSec ?? 90));
    this.#heartbeatIntervalMs = Math.max(
      10,
      Math.trunc(options.heartbeatIntervalMs ?? Math.max(1000, (this.#heartbeatTtlSec / 2) * 1000))
    );
    if (options.capabilities) {
      this.#capabilities = [...options.capabilities];
    } else {
      const inferred: string[] = ["camera.list"];
      if (options.onCaptureStill) inferred.push("camera.still");
      if (options.onCaptureClip) inferred.push("camera.clip");
      if (options.onPtz) inferred.push("camera.ptz");
      if (inferred.length === 1) inferred.push("camera.still");
      this.#capabilities = inferred;
    }
  }

  stop(): void {
    if (this.#heartbeatTimer !== null) {
      clearTimeout(this.#heartbeatTimer);
      this.#heartbeatTimer = null;
    }
    this.#abortController?.abort();
  }

  async #notifyError(err: unknown): Promise<void> {
    if (this.#options.onError) {
      try {
        await this.#options.onError(err);
      } catch {
        // Ignore observer errors so the bridge stays alive.
      }
    }
  }

  async #uploadMediaForTool(
    req: JsonObject,
    rawBytes: Uint8Array,
    defaultContentType: "image/jpeg" | "image/png" | "video/mp4",
    signal?: AbortSignal
  ): Promise<string> {
    const uploadUrl = typeof req.upload_url === "string" ? req.upload_url.trim() : "";
    const mediaRef = typeof req.media_ref === "string" ? req.media_ref.trim() : "";
    if (uploadUrl) {
      const headers = normalizeHeaders(req.upload_headers, defaultContentType);
      await this.#client.media.putPresigned(uploadUrl, rawBytes, headers, signal);
      return mediaRef;
    }
    return this.#client.media.uploadBytes(rawBytes, defaultContentType, { signal });
  }

  async #handleMediaTool(
    callId: string,
    req: JsonObject,
    handler: CameraBridgeOptions["onCaptureStill"],
    defaultContentType: "image/jpeg" | "image/png" | "video/mp4",
    toolName: string,
    signal?: AbortSignal
  ): Promise<JsonObject> {
    if (!handler) {
      return this.#client.provider.submitToolResult(
        callId,
        {
          status: "error",
          errorCode: "unsupported_tool",
          errorMessage: `No handler registered for ${toolName}`,
        },
        { signal }
      );
    }
    const result = await handler(req);
    if (result instanceof Uint8Array) {
      const mediaRef = await this.#uploadMediaForTool(req, result, defaultContentType, signal);
      return this.#client.provider.submitToolResult(
        callId,
        {
          status: "ok",
          mediaRef: mediaRef || undefined,
        },
        { signal }
      );
    }
    if (result && typeof result === "object" && !Array.isArray(result)) {
      const rawBytes =
        result.bytes instanceof Uint8Array
          ? result.bytes
          : result.content instanceof Uint8Array
            ? result.content
            : null;
      let mediaRef = typeof result.media_ref === "string" ? result.media_ref : undefined;
      if (rawBytes) {
        const uploadedRef = await this.#uploadMediaForTool(
          req,
          rawBytes,
          result.contentType ?? defaultContentType,
          signal
        );
        mediaRef = mediaRef || uploadedRef || undefined;
      }
      return this.#client.provider.submitToolResult(
        callId,
        {
          status: result.status === "error" ? "error" : "ok",
          data:
            result.data && typeof result.data === "object" && !Array.isArray(result.data)
              ? (result.data as JsonObject)
              : undefined,
          mediaRef,
          capturedAt: typeof result.captured_at === "string" ? result.captured_at : undefined,
          errorCode: typeof result.error_code === "string" ? result.error_code : "",
          errorMessage: typeof result.error_message === "string" ? result.error_message : "",
        },
        { signal }
      );
    }
    return this.#client.provider.submitToolResult(
      callId,
      {
        status: "error",
        errorCode: "invalid_handler_result",
        errorMessage: `Handler for ${toolName} must return Uint8Array or object`,
      },
      { signal }
    );
  }

  async handleEvent(event: SseEvent, signal?: AbortSignal): Promise<JsonObject | null> {
    if (event.event.startsWith("verdict.")) {
      if (this.#options.onVerdict) {
        await this.#options.onVerdict(event);
        return { handled: true, event: event.event };
      }
      return null;
    }

    if (!event.data || typeof event.data !== "object" || Array.isArray(event.data)) {
      return null;
    }
    const payload = event.data as JsonObject;

    if (event.event === "ui.directive" || event.event === "ui.suggest") {
      const action = String(payload.action ?? "");
      const cams = Array.isArray(payload.camera_ids) ? payload.camera_ids.map(String) : [];
      if (!validateUiDirective(action, cams)) {
        return { ignored: true, reason: "invalid_ui_directive" };
      }
      if (this.#options.onUiDirective) {
        await this.#options.onUiDirective(payload);
        return { handled: true, event: event.event };
      }
      return null;
    }

    if (event.event === "tool.request") {
      const callId = String(payload.call_id ?? "").trim();
      if (!callId) {
        return null;
      }
      const tool = String(payload.tool ?? "").trim().toLowerCase();
      try {
        if (tool === "camera.still" || tool === "capture_still") {
          return await this.#handleMediaTool(
            callId,
            payload,
            this.#options.onCaptureStill,
            "image/jpeg",
            tool,
            signal
          );
        }
        if (tool === "camera.clip" || tool === "capture_clip") {
          return await this.#handleMediaTool(
            callId,
            payload,
            this.#options.onCaptureClip,
            "video/mp4",
            tool,
            signal
          );
        }
        if (tool === "camera.list" || tool === "list_cameras") {
          let data: JsonObject;
          if (this.#options.onListCameras) {
            const listed = await this.#options.onListCameras(payload);
            data = Array.isArray(listed) ? { cameras: listed } : listed;
          } else {
            data = { cameras: this.#options.cameras };
          }
          return await this.#client.provider.submitToolResult(
            callId,
            { status: "ok", data },
            { signal }
          );
        }
        if (tool === "camera.ptz" || tool === "ptz") {
          if (!this.#options.onPtz) {
            return await this.#client.provider.submitToolResult(
              callId,
              {
                status: "error",
                errorCode: "unsupported_tool",
                errorMessage: "No handler registered for camera.ptz",
              },
              { signal }
            );
          }
          const ptzRes = await this.#options.onPtz(payload);
          const data: JsonObject =
            ptzRes && typeof ptzRes === "object" && !Array.isArray(ptzRes)
              ? ptzRes
              : { ok: true };
          return await this.#client.provider.submitToolResult(
            callId,
            { status: "ok", data },
            { signal }
          );
        }
        return await this.#client.provider.submitToolResult(
          callId,
          {
            status: "error",
            errorCode: "unsupported_tool",
            errorMessage: `Unsupported tool: ${tool}`,
          },
          { signal }
        );
      } catch (err) {
        await this.#notifyError(err);
        const msg = err instanceof Error ? err.message : String(err);
        return await this.#client.provider.submitToolResult(
          callId,
          {
            status: "error",
            errorCode: "handler_error",
            errorMessage: (msg || "Tool handler failed").slice(0, 240),
          },
          { signal }
        );
      }
    }

    return null;
  }

  async #registerAndConfigureUi(signal?: AbortSignal): Promise<void> {
    await this.#client.provider.register(
      {
        cameras: this.#options.cameras,
        capabilities: this.#capabilities,
        siteId: this.#options.siteId,
        integrationId: this.#options.integrationId,
        heartbeatTtlSec: this.#heartbeatTtlSec,
        webhookDestinationId: this.#options.webhookDestinationId,
      },
      { signal }
    );

    if (this.#options.uiCapabilities) {
      await this.#client.provider.setUiCapabilities(
        {
          integrationId: this.#options.integrationId,
          ...this.#options.uiCapabilities,
        },
        { signal }
      );
    }
  }

  #sleepWithSignal(ms: number, signal: AbortSignal): Promise<boolean> {
    return new Promise((resolve) => {
      if (signal.aborted) {
        resolve(false);
        return;
      }
      const onAbort = () => {
        clearTimeout(timer);
        this.#heartbeatTimer = null;
        resolve(false);
      };
      const timer = setTimeout(() => {
        this.#heartbeatTimer = null;
        signal.removeEventListener("abort", onAbort);
        resolve(true);
      }, ms);
      this.#heartbeatTimer = timer;
      signal.addEventListener("abort", onAbort, { once: true });
    });
  }

  async #runHeartbeatLoop(signal: AbortSignal): Promise<void> {
    let consecutiveErrors = 0;
    while (!signal.aborted) {
      const waitMs =
        consecutiveErrors === 0
          ? this.#heartbeatIntervalMs
          : Math.min(
              Math.max(this.#heartbeatIntervalMs, 60_000),
              this.#heartbeatIntervalMs * 2 ** Math.min(consecutiveErrors - 1, 4)
            );
      const shouldContinue = await this.#sleepWithSignal(waitMs, signal);
      if (!shouldContinue || signal.aborted) {
        return;
      }
      try {
        await this.#client.provider.heartbeat(
          {
            siteId: this.#options.siteId,
            integrationId: this.#options.integrationId,
          },
          { signal }
        );
        consecutiveErrors = 0;
      } catch (err) {
        if (signal.aborted) {
          return;
        }
        if (err instanceof NovinApiError && err.statusCode === 404) {
          // Provider TTL expired or server restarted: self-heal by re-registering.
          try {
            await this.#registerAndConfigureUi(signal);
            consecutiveErrors = 0;
          } catch (healErr) {
            if (signal.aborted) {
              return;
            }
            consecutiveErrors += 1;
            await this.#notifyError(healErr);
          }
        } else {
          consecutiveErrors += 1;
          await this.#notifyError(err);
        }
      }
    }
  }

  async run(options: StreamSubscribeOptions = {}): Promise<void> {
    const controller = new AbortController();
    this.#abortController = controller;
    const signal = options.signal
      ? AbortSignal.any([options.signal, controller.signal])
      : controller.signal;

    await this.#registerAndConfigureUi(signal);

    const heartbeatController = new AbortController();
    const heartbeatSignal = AbortSignal.any([signal, heartbeatController.signal]);
    const heartbeatTask = this.#runHeartbeatLoop(heartbeatSignal);

    try {
      for await (const ev of this.#client.stream.subscribe({
        siteId: this.#options.siteId || undefined,
        integrationId: this.#options.integrationId || undefined,
        maxReconnects: -1,
        ...options,
        signal,
      })) {
        if (signal.aborted) {
          break;
        }
        await this.handleEvent(ev, signal);
        if (signal.aborted) {
          break;
        }
      }
    } finally {
      heartbeatController.abort();
      if (this.#heartbeatTimer !== null) {
        clearTimeout(this.#heartbeatTimer);
        this.#heartbeatTimer = null;
      }
      await heartbeatTask.catch(() => {});
      this.#abortController = null;
    }
  }
}

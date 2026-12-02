import { NovinApiError, NovinTransport } from "./transport.ts";
import type { JsonObject, RequestOptions } from "./types.ts";

export const HUMAN_ONLY_UI_WORDS = [
  "resolve",
  "dismiss",
  "escalate",
  "acknowledge",
  "steer",
  "recheck",
] as const;

export const ALLOWED_UI_ACTIONS = new Set([
  "open_cameras",
  "open_investigation_panel",
  "highlight_evidence",
  "show_suggestion",
]);

export const MAX_UI_CAMERAS = 4;

const RETRYABLE_SSE_STATUS_CODES = new Set([429, 502, 503, 504]);
const MAX_SSE_RECONNECT_DELAY_MS = 10_000;

export interface SseEvent {
  readonly id: string;
  readonly event: string;
  readonly data: unknown;
  readonly rawData: string;
}

export interface StreamSubscribeOptions extends RequestOptions {
  lastEventId?: string;
  siteId?: string;
  integrationId?: string;
  events?: string[];
  maxEvents?: number;
  keepaliveSec?: number;
  reconnect?: boolean;
  maxReconnects?: number;
  reconnectDelayMs?: number;
}

export function validateUiDirective(action: string, cameraIds: readonly string[] = []): boolean {
  const act = String(action ?? "").trim().toLowerCase();
  if (!act || !ALLOWED_UI_ACTIONS.has(act)) {
    return false;
  }
  if (HUMAN_ONLY_UI_WORDS.some((word) => act.includes(word))) {
    return false;
  }
  const cleanCams = cameraIds.map((c) => String(c ?? "").trim()).filter(Boolean);
  if (act === "open_cameras" && cleanCams.length === 0) {
    return false;
  }
  return cleanCams.length <= MAX_UI_CAMERAS;
}

export function parseSseLines(lines: Iterable<string>): SseEvent[] {
  const events: SseEvent[] = [];
  let eventId = "";
  let eventName = "message";
  let dataLines: string[] = [];

  const flush = (): void => {
    if (dataLines.length === 0) {
      eventId = "";
      eventName = "message";
      return;
    }
    const rawData = dataLines.join("\n");
    let parsed: unknown = rawData;
    try {
      parsed = JSON.parse(rawData) as unknown;
    } catch {
      parsed = rawData;
    }
    events.push({ id: eventId, event: eventName, data: parsed, rawData });
    eventId = "";
    eventName = "message";
    dataLines = [];
  };

  for (const rawLine of lines) {
    const line = rawLine.replace(/\r?\n$/, "");
    if (line === "") {
      flush();
      continue;
    }
    if (line.startsWith(":")) {
      continue;
    }
    const colonIdx = line.indexOf(":");
    const field = colonIdx >= 0 ? line.slice(0, colonIdx) : line;
    let value = colonIdx >= 0 ? line.slice(colonIdx + 1) : "";
    if (value.startsWith(" ")) {
      value = value.slice(1);
    }
    if (field === "id") {
      eventId = value.trim();
    } else if (field === "event") {
      eventName = value.trim() || "message";
    } else if (field === "data") {
      dataLines.push(value);
    }
  }
  flush();
  return events;
}

export class StreamResource {
  #transport: NovinTransport;

  constructor(transport: NovinTransport) {
    this.#transport = transport;
  }

  async *subscribe(options: StreamSubscribeOptions = {}): AsyncGenerator<SseEvent, void, void> {
    let cursor = String(options.lastEventId ?? "").trim();
    const reconnect = options.reconnect ?? true;
    const rawMaxReconnects = options.maxReconnects ?? 5;
    const maxReconnects = Number.isFinite(rawMaxReconnects) ? Math.trunc(rawMaxReconnects) : 5;
    const unlimitedReconnects = maxReconnects < 0;
    const reconnectDelayMs = Math.max(10, options.reconnectDelayMs ?? 500);
    const params: Record<string, string | number> = {};
    if (options.siteId) {
      params.site_id = options.siteId;
    }
    if (options.integrationId) {
      params.integration_id = options.integrationId;
    }
    if (options.events && options.events.length > 0) {
      params.events = options.events.join(",");
    }
    if (options.maxEvents && options.maxEvents > 0) {
      params.max_events = Math.trunc(options.maxEvents);
    }
    if (options.keepaliveSec !== undefined) {
      params.keepalive_sec = options.keepaliveSec;
    }

    let attempts = 0;
    let yielded = 0;

    while (!options.signal?.aborted) {
      let retryAfterMs: number | null = null;
      try {
        const resp = await this.#transport.openStream("/api/v1/incidents/stream", {
          ...options,
          params: { ...params, ...options.params },
          lastEventId: cursor || undefined,
        });
        if (!resp.body) {
          return;
        }
        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        let eventId = "";
        let eventName = "message";
        let dataLines: string[] = [];

        const processLine = (line: string): SseEvent | null => {
          if (line === "") {
            let emitted: SseEvent | null = null;
            if (dataLines.length > 0) {
              const rawData = dataLines.join("\n");
              let parsed: unknown = rawData;
              try {
                parsed = JSON.parse(rawData) as unknown;
              } catch {
                parsed = rawData;
              }
              emitted = { id: eventId, event: eventName, data: parsed, rawData };
            }
            eventId = "";
            eventName = "message";
            dataLines = [];
            return emitted;
          }
          if (line.startsWith(":")) {
            return null;
          }
          const colonIdx = line.indexOf(":");
          const field = colonIdx >= 0 ? line.slice(0, colonIdx) : line;
          let val = colonIdx >= 0 ? line.slice(colonIdx + 1) : "";
          if (val.startsWith(" ")) {
            val = val.slice(1);
          }
          if (field === "id") {
            eventId = val.trim();
          } else if (field === "event") {
            eventName = val.trim() || "message";
          } else if (field === "data") {
            dataLines.push(val);
          }
          return null;
        };

        while (!options.signal?.aborted) {
          const { value, done } = await reader.read();
          if (done) {
            break;
          }
          buffer += decoder.decode(value, { stream: true });
          const parts = buffer.split(/\r?\n/);
          buffer = parts.pop() ?? "";
          for (const line of parts) {
            const ev = processLine(line);
            if (ev) {
              attempts = 0;
              if (ev.id) {
                cursor = ev.id;
              }
              yield ev;
              if (ev.event !== "ready") {
                yielded += 1;
                if (options.maxEvents && yielded >= options.maxEvents) {
                  await reader.cancel().catch(() => {});
                  return;
                }
              }
            }
          }
        }
        buffer += decoder.decode();
        if (buffer.length > 0) {
          for (const line of buffer.split(/\r?\n/)) {
            const ev = processLine(line);
            if (ev) {
              attempts = 0;
              if (ev.id) {
                cursor = ev.id;
              }
              yield ev;
              if (ev.event !== "ready") {
                yielded += 1;
                if (options.maxEvents && yielded >= options.maxEvents) {
                  return;
                }
              }
            }
          }
        }
        const trailing = processLine("");
        if (trailing) {
          attempts = 0;
          if (trailing.id) {
            cursor = trailing.id;
          }
          yield trailing;
          if (trailing.event !== "ready") {
            yielded += 1;
            if (options.maxEvents && yielded >= options.maxEvents) {
              return;
            }
          }
        }
        if (!reconnect || (options.maxEvents && yielded >= options.maxEvents)) {
          return;
        }
      } catch (err) {
        const isApiErr = err instanceof NovinApiError;
        const isNonRetryableApiErr = isApiErr && !RETRYABLE_SSE_STATUS_CODES.has(err.statusCode);
        const isRedirectErr =
          err instanceof Error && err.message.toLowerCase().includes("redirect");
        if (
          !reconnect ||
          isNonRetryableApiErr ||
          isRedirectErr ||
          (!unlimitedReconnects && attempts >= maxReconnects) ||
          options.signal?.aborted
        ) {
          throw err;
        }
        if (isApiErr && err.retryAfterMs !== null) {
          retryAfterMs = err.retryAfterMs;
        }
      }
      attempts += 1;
      if (!unlimitedReconnects && attempts > maxReconnects) {
        return;
      }
      const expDelayMs = Math.min(
        MAX_SSE_RECONNECT_DELAY_MS,
        reconnectDelayMs * 2 ** Math.min(attempts - 1, 10)
      );
      const jitterMs = Math.round(Math.random() * expDelayMs * 0.25);
      const delayMs =
        retryAfterMs !== null
          ? Math.min(MAX_SSE_RECONNECT_DELAY_MS, Math.max(0, retryAfterMs))
          : Math.min(MAX_SSE_RECONNECT_DELAY_MS, expDelayMs + jitterMs);
      await new Promise<void>((resolve, reject) => {
        if (options.signal?.aborted) {
          reject(options.signal.reason ?? new Error("Request aborted"));
          return;
        }
        const onAbort = () => {
          clearTimeout(timer);
          reject(options.signal?.reason ?? new Error("Request aborted"));
        };
        const timer = setTimeout(() => {
          options.signal?.removeEventListener("abort", onAbort);
          resolve();
        }, delayMs);
        options.signal?.addEventListener("abort", onAbort, { once: true });
      });
    }
  }
}

export type UiDirectiveHandler = (directive: JsonObject) => void | Promise<void>;
export type ToolRequestHandler = (
  request: JsonObject
) => JsonObject | Promise<JsonObject>;

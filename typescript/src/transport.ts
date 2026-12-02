import { randomUUID } from "node:crypto";
import type { NovinApiErrorOptions, NovinClientOptions, RequestOptions } from "./types.ts";

export const SDK_VERSION = "1.0.0";

const RETRYABLE_STATUS_CODES = new Set([429, 502, 503, 504]);
const MAX_ERROR_DETAIL_LENGTH = 512;
const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_RETRIES = 2;
const DEFAULT_RETRY_BASE_DELAY_MS = 200;
const DEFAULT_RETRY_MAX_DELAY_MS = 5_000;

function sanitizeDetail(raw: string): string {
  const collapsed = raw
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [REDACTED]")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/\s{2,}/g, " ")
    .trim();
  if (!collapsed) {
    return "Request failed";
  }
  if (collapsed.length <= MAX_ERROR_DETAIL_LENGTH) {
    return collapsed;
  }
  return `${collapsed.slice(0, MAX_ERROR_DETAIL_LENGTH - 3)}...`;
}

export class NovinApiError extends Error {
  readonly statusCode: number;
  readonly detail: string;
  readonly errorCode: string | null;
  readonly requestId: string | null;
  readonly retryAfterMs: number | null;

  constructor(options: NovinApiErrorOptions) {
    const safeDetail = sanitizeDetail(options.detail || `HTTP ${options.statusCode}`);
    super(`Novin API HTTP ${options.statusCode}: ${safeDetail}`);
    this.name = "NovinApiError";
    this.statusCode = Math.trunc(options.statusCode);
    this.detail = safeDetail;
    this.errorCode = options.errorCode ? String(options.errorCode).slice(0, 128) : null;
    this.requestId = options.requestId ? String(options.requestId).slice(0, 128) : null;
    this.retryAfterMs =
      typeof options.retryAfterMs === "number" && Number.isFinite(options.retryAfterMs)
        ? Math.max(0, Math.trunc(options.retryAfterMs))
        : null;
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return (
      `NovinApiError(statusCode=${this.statusCode}, ` +
      `errorCode=${JSON.stringify(this.errorCode)}, ` +
      `requestId=${JSON.stringify(this.requestId)}, ` +
      `detail=${JSON.stringify(this.detail)})`
    );
  }
}

export function encodePathSegment(value: string, label: string): string {
  const cleaned = String(value ?? "").trim();
  if (!cleaned) {
    throw new Error(`${label} must be a non-empty string`);
  }
  return encodeURIComponent(cleaned);
}

function validateBaseUrl(rawUrl: string, allowInsecureHttp: boolean): string {
  let parsed: URL;
  try {
    parsed = new URL(String(rawUrl ?? "").trim());
  } catch {
    throw new Error("baseUrl must be a valid URL");
  }
  if (parsed.username || parsed.password) {
    throw new Error("baseUrl must not embed credentials");
  }
  if (parsed.protocol === "https:") {
    // Allowed unconditionally.
  } else if (parsed.protocol === "http:") {
    if (!allowInsecureHttp) {
      throw new Error(
        "HTTPS is required by default; pass allowInsecureHttp: true to opt into plain HTTP"
      );
    }
  } else {
    throw new Error(`Unsupported baseUrl protocol: ${parsed.protocol}`);
  }
  const pathname = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${pathname}`;
}

function buildRequestUrl(
  baseUrl: string,
  path: string,
  params?: Record<string, string | number | boolean | null | undefined>
): string {
  const normalizedPath = String(path ?? "");
  if (!normalizedPath.startsWith("/") || normalizedPath.startsWith("//")) {
    throw new Error(`Request path must be a relative path starting with '/': ${normalizedPath}`);
  }
  const url = new URL(`${baseUrl}${normalizedPath}`);
  if (params) {
    for (const [key, value] of Object.entries(params)) {
      if (value !== undefined && value !== null) {
        url.searchParams.set(key, String(value));
      }
    }
  }
  return url.toString();
}

function isRedirectError(err: unknown): boolean {
  if (!(err instanceof Error)) {
    return false;
  }
  if (err.message.toLowerCase().includes("redirect")) {
    return true;
  }
  const cause = (err as { cause?: unknown }).cause;
  return cause instanceof Error && cause.message.toLowerCase().includes("redirect");
}

function parseRetryAfterMs(headerValue: string | null, maxDelayMs: number): number | null {
  if (!headerValue) {
    return null;
  }
  const trimmed = headerValue.trim();
  if (!trimmed) {
    return null;
  }
  const seconds = Number(trimmed);
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.min(maxDelayMs, Math.round(seconds * 1000));
  }
  const parsedDate = Date.parse(trimmed);
  if (Number.isFinite(parsedDate)) {
    const delta = parsedDate - Date.now();
    return Math.max(0, Math.min(maxDelayMs, delta));
  }
  return null;
}

function computeBackoffDelayMs(attempt: number, baseDelayMs: number, maxDelayMs: number): number {
  const exp = Math.min(maxDelayMs, baseDelayMs * 2 ** attempt);
  const jitterFactor = 0.5 + Math.random() * 0.5;
  return Math.max(0, Math.min(maxDelayMs, Math.round(exp * jitterFactor)));
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new Error("Request aborted"));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason ?? new Error("Request aborted"));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function findHeaderIgnoreCase(headers: Record<string, string>, target: string): string | undefined {
  const lower = target.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      return v;
    }
  }
  return undefined;
}

function deleteHeaderIgnoreCase(headers: Record<string, string>, target: string): void {
  const lower = target.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) {
      delete headers[key];
    }
  }
}

function setHeaderIgnoreCase(headers: Record<string, string>, name: string, value: string): void {
  deleteHeaderIgnoreCase(headers, name);
  headers[name] = value;
}

async function parseErrorAndThrow(response: Response): Promise<never> {
  const headerReqId =
    response.headers.get("x-request-id") ?? response.headers.get("request-id") ?? null;
  let detail = response.statusText || `HTTP ${response.status}`;
  let errorCode: string | null = null;
  let requestId: string | null = headerReqId;

  const rawText = await response.text().catch(() => "");
  if (rawText) {
    try {
      const parsed: unknown = JSON.parse(rawText);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const record = parsed as Record<string, unknown>;
        const rawDetail = record.detail ?? record.message ?? record.error;
        if (typeof rawDetail === "string" && rawDetail.trim()) {
          detail = rawDetail;
        } else if (rawDetail !== undefined && rawDetail !== null) {
          detail = JSON.stringify(rawDetail);
        }
        const rawCode = record.error_code ?? record.code ?? (typeof record.error === "string" ? record.error : null);
        if (typeof rawCode === "string" && rawCode.trim()) {
          errorCode = rawCode.trim();
        }
        if (!requestId && typeof record.request_id === "string" && record.request_id.trim()) {
          requestId = record.request_id.trim();
        }
      } else {
        detail = rawText;
      }
    } catch {
      detail = rawText;
    }
  }

  const retryAfterMs = parseRetryAfterMs(response.headers.get("retry-after"), 10_000);
  throw new NovinApiError({
    statusCode: response.status,
    detail,
    errorCode,
    requestId,
    retryAfterMs,
  });
}

export class NovinTransport {
  #apiKey: string;
  #fetchImpl: typeof fetch;
  readonly baseUrl: string;
  readonly allowInsecureHttp: boolean;
  readonly timeoutMs: number;
  readonly maxRetries: number;
  readonly retryBaseDelayMs: number;
  readonly retryMaxDelayMs: number;
  readonly userAgent: string;

  constructor(options: NovinClientOptions) {
    const allowHttp = options.allowInsecureHttp ?? Boolean(options.fetchImpl);
    this.allowInsecureHttp = options.allowInsecureHttp === true;
    this.baseUrl = validateBaseUrl(options.baseUrl, allowHttp);
    this.#apiKey = String(options.apiKey ?? "").trim();
    this.#fetchImpl = options.fetchImpl ?? globalThis.fetch;
    if (typeof this.#fetchImpl !== "function") {
      throw new Error("A fetch implementation is required (Node >= 22.6.0 or fetchImpl option)");
    }
    const timeout = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (!Number.isFinite(timeout) || timeout <= 0) {
      throw new RangeError("timeoutMs must be a positive finite number");
    }
    this.timeoutMs = timeout;

    const retries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
    this.maxRetries = Number.isFinite(retries) ? Math.max(0, Math.min(5, Math.floor(retries))) : DEFAULT_MAX_RETRIES;

    const baseDelay = options.retryBaseDelayMs ?? DEFAULT_RETRY_BASE_DELAY_MS;
    this.retryBaseDelayMs = Number.isFinite(baseDelay) && baseDelay >= 0 ? baseDelay : DEFAULT_RETRY_BASE_DELAY_MS;

    const maxDelay = options.retryMaxDelayMs ?? DEFAULT_RETRY_MAX_DELAY_MS;
    this.retryMaxDelayMs = Number.isFinite(maxDelay) && maxDelay >= 0 ? maxDelay : DEFAULT_RETRY_MAX_DELAY_MS;

    this.userAgent = options.userAgent?.trim() || `novin-sdk-typescript/${SDK_VERSION}`;
  }

  get hasApiKey(): boolean {
    return this.#apiKey.length > 0;
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return `NovinTransport(baseUrl=${JSON.stringify(this.baseUrl)}, hasApiKey=${this.hasApiKey})`;
  }

  toJSON(): { baseUrl: string; hasApiKey: boolean } {
    return {
      baseUrl: this.baseUrl,
      hasApiKey: this.hasApiKey,
    };
  }

  async request<T = unknown>(
    method: string,
    path: string,
    jsonBody?: unknown,
    options?: RequestOptions
  ): Promise<T> {
    const upperMethod = method.toUpperCase();
    const url = buildRequestUrl(this.baseUrl, path, options?.params);

    const headers: Record<string, string> = {
      Accept: "application/json",
      "User-Agent": this.userAgent,
    };
    if (this.#apiKey && !options?.skipAuth) {
      headers.Authorization = `Bearer ${this.#apiKey}`;
    }
    if (options?.headers) {
      for (const [k, v] of Object.entries(options.headers)) {
        if (v !== undefined && v !== null) {
          setHeaderIgnoreCase(headers, k, String(v));
        }
      }
    }

    let serializedBody: BodyInit | undefined;
    if (jsonBody !== undefined) {
      if (typeof jsonBody === "string") {
        serializedBody = jsonBody;
      } else if (jsonBody instanceof Uint8Array) {
        serializedBody = Buffer.from(jsonBody);
      } else {
        serializedBody = JSON.stringify(jsonBody);
        setHeaderIgnoreCase(
          headers,
          "Content-Type",
          findHeaderIgnoreCase(headers, "content-type") ?? "application/json"
        );
      }
    }

    // Mutating POSTs always receive a stable UUIDv4 Idempotency-Key across retries.
    if (upperMethod === "POST") {
      const explicitKey =
        options?.idempotencyKey?.trim() || findHeaderIgnoreCase(headers, "idempotency-key")?.trim();
      setHeaderIgnoreCase(headers, "Idempotency-Key", explicitKey || randomUUID());
    }

    let lastError: unknown;
    for (let attempt = 0; attempt <= this.maxRetries; attempt += 1) {
      const timeoutSignal = AbortSignal.timeout(this.timeoutMs);
      const signal = options?.signal
        ? AbortSignal.any([options.signal, timeoutSignal])
        : timeoutSignal;

      try {
        const response = await this.#fetchImpl(url, {
          method: upperMethod,
          headers,
          body: serializedBody,
          redirect: "error",
          signal,
        });

        if (response.status >= 400) {
          if (RETRYABLE_STATUS_CODES.has(response.status) && attempt < this.maxRetries) {
            await response.body?.cancel().catch(() => {});
            const retryAfterMs = parseRetryAfterMs(
              response.headers.get("retry-after"),
              this.retryMaxDelayMs
            );
            const delayMs =
              retryAfterMs ??
              computeBackoffDelayMs(attempt, this.retryBaseDelayMs, this.retryMaxDelayMs);
            await sleep(delayMs, options?.signal);
            continue;
          }
          await parseErrorAndThrow(response);
        }

        if (response.status === 204) {
          return {} as T;
        }

        const text = await response.text();
        if (!text) {
          return {} as T;
        }
        try {
          return JSON.parse(text) as T;
        } catch {
          return text as unknown as T;
        }
      } catch (err) {
        if (err instanceof NovinApiError) {
          throw err;
        }
        if (isRedirectError(err)) {
          throw new Error("HTTP redirects are blocked to prevent credential leakage");
        }
        if (options?.signal?.aborted) {
          throw err;
        }
        lastError = err;
        if (attempt < this.maxRetries) {
          const delayMs = computeBackoffDelayMs(
            attempt,
            this.retryBaseDelayMs,
            this.retryMaxDelayMs
          );
          await sleep(delayMs, options?.signal);
          continue;
        }
        throw err;
      }
    }

    throw lastError;
  }

  async openStream(
    path: string,
    options?: RequestOptions & { lastEventId?: string }
  ): Promise<Response> {
    const url = buildRequestUrl(this.baseUrl, path, options?.params);
    const headers: Record<string, string> = {
      Accept: "text/event-stream",
      "User-Agent": this.userAgent,
    };
    if (this.#apiKey) {
      headers.Authorization = `Bearer ${this.#apiKey}`;
    }
    if (options?.lastEventId) {
      headers["Last-Event-ID"] = options.lastEventId;
    }
    if (options?.headers) {
      for (const [k, v] of Object.entries(options.headers)) {
        if (v !== undefined) {
          setHeaderIgnoreCase(headers, k, String(v));
        }
      }
    }
    let response: Response;
    try {
      response = await this.#fetchImpl(url, {
        method: "GET",
        headers,
        redirect: "error",
        signal: options?.signal,
      });
    } catch (err) {
      if (isRedirectError(err)) {
        throw new Error("HTTP redirects are blocked to prevent credential leakage");
      }
      throw err;
    }
    if (response.status >= 300 && response.status < 400) {
      throw new NovinApiError({
        statusCode: response.status,
        detail: "HTTP redirects are blocked to prevent credential leakage",
        errorCode: "redirect_blocked",
      });
    }
    if (response.status >= 400) {
      await parseErrorAndThrow(response);
    }
    return response;
  }

  async putPresigned(
    uploadUrl: string,
    data: Uint8Array,
    headers?: Record<string, string>,
    signal?: AbortSignal
  ): Promise<void> {
    const cleaned = String(uploadUrl ?? "").trim();
    if (!cleaned) {
      throw new Error("uploadUrl must be a non-empty URL");
    }
    if (cleaned.startsWith("//")) {
      throw new Error("uploadUrl must not be protocol-relative");
    }
    const isRelative = cleaned.startsWith("/");
    const targetUrl = isRelative ? `${this.baseUrl}${cleaned}` : cleaned;
    const parsedTarget = new URL(targetUrl);
    if (parsedTarget.protocol === "https:") {
      // Allowed unconditionally.
    } else if (parsedTarget.protocol === "http:") {
      if (!isRelative && !this.allowInsecureHttp) {
        throw new Error("HTTPS is required for presigned uploadUrl by default");
      }
    } else {
      throw new Error(`Unsupported uploadUrl protocol: ${parsedTarget.protocol}`);
    }
    if (parsedTarget.username || parsedTarget.password) {
      throw new Error("uploadUrl must not embed credentials");
    }
    const reqHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers ?? {})) {
      if (k.toLowerCase() !== "authorization" && v !== undefined && v !== null) {
        reqHeaders[k] = String(v);
      }
    }
    // Never attach the Novin Bearer token to third-party presigned storage URLs.
    let response: Response;
    try {
      response = await this.#fetchImpl(targetUrl, {
        method: "PUT",
        headers: reqHeaders,
        body: Buffer.from(data),
        redirect: "error",
        signal,
      });
    } catch (err) {
      if (isRedirectError(err)) {
        throw new Error("HTTP redirects are blocked to prevent credential leakage");
      }
      throw err;
    }
    if (response.status >= 300 && response.status < 400) {
      throw new NovinApiError({
        statusCode: response.status,
        detail: "HTTP redirects are blocked to prevent credential leakage",
        errorCode: "redirect_blocked",
      });
    }
    if (response.status >= 400) {
      await parseErrorAndThrow(response);
    }
  }
}

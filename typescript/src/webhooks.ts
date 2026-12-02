import { createHmac, timingSafeEqual } from "node:crypto";
import type {
  BuildWebhookHeadersOptions,
  HeaderMap,
  VerifiedWebhook,
  VerifyWebhookOptions,
  WebhookHeaders,
} from "./types.ts";

export class WebhookVerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WebhookVerificationError";
  }
}

function toBytes(rawBody: Uint8Array | string): Buffer {
  if (typeof rawBody === "string") {
    return Buffer.from(rawBody, "utf8");
  }
  return Buffer.from(rawBody);
}

function getHeader(headers: HeaderMap, name: string): string {
  if (headers instanceof Headers) {
    return (headers.get(name) ?? "").trim();
  }
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target && v !== undefined) {
      const value = Array.isArray(v) ? v[0] : v;
      return String(value ?? "").trim();
    }
  }
  return "";
}

function hmacHex(secret: string, payload: Buffer): string {
  return createHmac("sha256", Buffer.from(secret, "utf8")).update(payload).digest("hex");
}

function constantTimeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

export function signV1Rotated(
  rawBody: Uint8Array | string,
  secret: string,
  timestamp: number
): string {
  const ts = Math.trunc(timestamp);
  const prefix = Buffer.from(`${ts}.`, "ascii");
  const signed = Buffer.concat([prefix, toBytes(rawBody)]);
  return hmacHex(secret, signed);
}

export function buildWebhookHeaders(
  rawBody: Uint8Array | string,
  options: BuildWebhookHeadersOptions
): WebhookHeaders {
  const secret = String(options.secret ?? "").trim();
  if (!secret) {
    throw new Error("secret is required");
  }
  const ts =
    options.timestamp !== undefined ? Math.trunc(options.timestamp) : Math.floor(Date.now() / 1000);
  const sigs = [`v1=${signV1Rotated(rawBody, secret, ts)}`];
  const prev = String(options.previousSecret ?? "").trim();
  if (prev) {
    sigs.push(`v1=${signV1Rotated(rawBody, prev, ts)}`);
  }

  const headers: WebhookHeaders = {
    "Content-Type": "application/json",
    "X-Novin-Event": options.eventType ?? "verdict.initial",
    "X-Novin-Timestamp": String(ts),
    "X-Novin-Signature-256": `t=${ts},${sigs.join(",")}`,
  };
  if (options.deliveryId) {
    headers["X-Novin-Delivery-Id"] = options.deliveryId;
  }
  if (options.loopToken) {
    headers["X-Novin-Loop-Token"] = options.loopToken;
  }
  if (options.siteId) {
    headers["X-Novin-Site-Id"] = options.siteId;
  }
  if (options.cameraId) {
    headers["X-Novin-Camera-Id"] = options.cameraId;
  }
  if (options.destinationId) {
    headers["X-Novin-Destination-Id"] = options.destinationId;
  }
  return headers;
}

function checkFreshness(tsVal: number, toleranceSec: number, nowTs?: number): void {
  if (toleranceSec < 0) {
    return;
  }
  const current = nowTs !== undefined ? Math.trunc(nowTs) : Math.floor(Date.now() / 1000);
  if (Math.abs(current - tsVal) > toleranceSec) {
    throw new WebhookVerificationError("webhook timestamp outside tolerance window");
  }
}

function parsePayload(rawBody: Buffer): unknown {
  if (rawBody.length === 0) {
    return null;
  }
  try {
    return JSON.parse(rawBody.toString("utf8"));
  } catch {
    return null;
  }
}

function extractPayloadField(payload: unknown, field: "site_id" | "camera_id"): string {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return "";
  }
  const record = payload as Record<string, unknown>;
  const top = record[field];
  if (typeof top === "string" && top.trim()) {
    return top.trim();
  }
  const nestedEvent = record.event;
  if (nestedEvent && typeof nestedEvent === "object" && !Array.isArray(nestedEvent)) {
    const nestedVal = (nestedEvent as Record<string, unknown>)[field];
    if (typeof nestedVal === "string" && nestedVal.trim()) {
      return nestedVal.trim();
    }
  }
  return "";
}

function enforceContextConsistency(
  payload: unknown,
  siteIdHeader: string,
  cameraIdHeader: string
): { siteId: string; cameraId: string } {
  const bodySiteId = extractPayloadField(payload, "site_id");
  const bodyCameraId = extractPayloadField(payload, "camera_id");
  if (siteIdHeader && bodySiteId && bodySiteId !== siteIdHeader) {
    throw new WebhookVerificationError("X-Novin-Site-Id does not match signed payload");
  }
  if (cameraIdHeader && bodyCameraId && bodyCameraId !== cameraIdHeader) {
    throw new WebhookVerificationError("X-Novin-Camera-Id does not match signed payload");
  }
  return {
    siteId: siteIdHeader || bodySiteId,
    cameraId: cameraIdHeader || bodyCameraId,
  };
}

function finalizeVerified(
  scheme: "v1_rotated" | "v2" | "legacy",
  tsVal: number | null,
  headers: HeaderMap,
  body: Buffer,
  options?: VerifyWebhookOptions
): VerifiedWebhook {
  const eventName = getHeader(headers, "X-Novin-Event");
  const deliveryId = getHeader(headers, "X-Novin-Delivery-Id");
  const siteIdHeader = getHeader(headers, "X-Novin-Site-Id");
  const cameraIdHeader = getHeader(headers, "X-Novin-Camera-Id");
  const payload = parsePayload(body);

  const { siteId, cameraId } = enforceContextConsistency(payload, siteIdHeader, cameraIdHeader);

  if (options?.replayCheck) {
    if (!deliveryId) {
      throw new WebhookVerificationError(
        "X-Novin-Delivery-Id is required when replayCheck is enabled"
      );
    }
    if (!options.replayCheck(deliveryId)) {
      throw new WebhookVerificationError("replayed X-Novin-Delivery-Id rejected");
    }
  }

  return {
    scheme,
    timestamp: tsVal,
    event: eventName,
    deliveryId,
    siteId,
    cameraId,
    payload,
  };
}

export function verifyWebhookSignature(
  rawBody: Uint8Array | string,
  headers: HeaderMap,
  secret: string,
  options?: VerifyWebhookOptions
): VerifiedWebhook {
  const cleanSecret = String(secret ?? "").trim();
  if (!cleanSecret) {
    throw new WebhookVerificationError("verification secret is required");
  }

  const body = toBytes(rawBody);
  const toleranceSec = options?.toleranceSec ?? 300;
  const nowTs = options?.nowTs;
  const allowLegacy = options?.allowLegacy ?? false;

  const sig256 = getHeader(headers, "X-Novin-Signature-256");
  if (sig256) {
    let tsVal: number | null = null;
    const v1Sigs: string[] = [];
    for (const part of sig256.split(",")) {
      const item = part.trim();
      const eqIdx = item.indexOf("=");
      if (!item || eqIdx === -1) {
        continue;
      }
      const k = item.slice(0, eqIdx).trim();
      const v = item.slice(eqIdx + 1).trim();
      if (k === "t" && /^\d+$/.test(v)) {
        tsVal = Number.parseInt(v, 10);
      } else if (k === "v1" && v) {
        v1Sigs.push(v);
      }
    }
    if (tsVal === null || v1Sigs.length === 0) {
      throw new WebhookVerificationError("malformed X-Novin-Signature-256 header");
    }
    checkFreshness(tsVal, toleranceSec, nowTs);
    const expected = signV1Rotated(body, cleanSecret, tsVal);
    let matched = false;
    for (const candidate of v1Sigs) {
      if (constantTimeEqual(candidate, expected)) {
        matched = true;
      }
    }
    if (!matched) {
      throw new WebhookVerificationError("invalid X-Novin-Signature-256");
    }
    return finalizeVerified("v1_rotated", tsVal, headers, body, options);
  }

  const sigV2 = getHeader(headers, "X-Novin-Signature-V2");
  const tsHeader = getHeader(headers, "X-Novin-Timestamp");
  if (sigV2) {
    if (!/^\d+$/.test(tsHeader)) {
      throw new WebhookVerificationError("X-Novin-Timestamp is required with X-Novin-Signature-V2");
    }
    const tsVal = Number.parseInt(tsHeader, 10);
    checkFreshness(tsVal, toleranceSec, nowTs);
    const provided = sigV2.toLowerCase().startsWith("sha256=")
      ? sigV2.slice("sha256=".length)
      : sigV2;
    const expected = signV1Rotated(body, cleanSecret, tsVal);
    if (!provided || !constantTimeEqual(provided, expected)) {
      throw new WebhookVerificationError("invalid X-Novin-Signature-V2");
    }
    return finalizeVerified("v2", tsVal, headers, body, options);
  }

  const sigLegacy = getHeader(headers, "X-Novin-Signature");
  if (sigLegacy) {
    if (!allowLegacy) {
      throw new WebhookVerificationError("legacy X-Novin-Signature is disabled");
    }
    const expected = hmacHex(cleanSecret, body);
    if (!constantTimeEqual(sigLegacy, expected)) {
      throw new WebhookVerificationError("invalid X-Novin-Signature");
    }
    const tsVal = /^\d+$/.test(tsHeader) ? Number.parseInt(tsHeader, 10) : null;
    return finalizeVerified("legacy", tsVal, headers, body, options);
  }

  throw new WebhookVerificationError("no supported Novin webhook signature header present");
}

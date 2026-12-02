import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  CameraBridge,
  NovinApiError,
  NovinClient,
  WebhookVerificationError,
  buildWebhookHeaders,
  parseSseLines,
  validateUiDirective,
  verifyWebhookSignature,
  type SseEvent,
} from "../src/index.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SPEC_PATH = path.resolve(__dirname, "..", "..", "spec", "conformance.json");

interface ConformanceFile {
  signing_vectors: Array<{
    id: string;
    raw_body: string;
    secret: string;
    previous_secret: string;
    event_type: string;
    delivery_id: string;
    timestamp: number;
    expected_signature_256: string;
    expected_timestamp: string;
  }>;
  verification_vectors: Array<{
    id: string;
    raw_body: string;
    headers: Record<string, string>;
    secret: string;
    now_ts: number;
    tolerance_sec: number;
    allow_legacy: boolean;
    replay_seen_ids?: string[];
    expected_ok: boolean;
    expected_scheme?: string;
    expected_event?: string;
    expected_delivery_id?: string;
  }>;
  sse_vectors: Array<{
    id: string;
    raw_lines: string[];
    expected_events: Array<{ id: string; event: string; data: unknown }>;
    expected_last_event_id: string;
  }>;
  ui_directive_vectors: Array<{
    id: string;
    action: string;
    camera_ids: string[];
    expected_valid: boolean;
  }>;
}

test("v1 conformance: webhook signing/verification, SSE parser, and UI directive bounds", () => {
  const spec = JSON.parse(fs.readFileSync(SPEC_PATH, "utf8")) as ConformanceFile;

  for (const vec of spec.signing_vectors) {
    const headers = buildWebhookHeaders(vec.raw_body, {
      secret: vec.secret,
      previousSecret: vec.previous_secret,
      eventType: vec.event_type,
      deliveryId: vec.delivery_id,
      timestamp: vec.timestamp,
    });
    assert.equal(headers["X-Novin-Signature-256"], vec.expected_signature_256, vec.id);
    assert.equal(headers["X-Novin-Timestamp"], vec.expected_timestamp, vec.id);
  }

  for (const vec of spec.verification_vectors) {
    const replayCheck = vec.replay_seen_ids
      ? ((seen) => (deliveryId: string) => {
          if (seen.has(deliveryId)) return false;
          seen.add(deliveryId);
          return true;
        })(new Set(vec.replay_seen_ids))
      : undefined;

    if (vec.expected_ok) {
      const res = verifyWebhookSignature(vec.raw_body, vec.headers, vec.secret, {
        toleranceSec: vec.tolerance_sec,
        nowTs: vec.now_ts,
        allowLegacy: vec.allow_legacy,
        replayCheck,
      });
      assert.equal(res.scheme, vec.expected_scheme, vec.id);
      assert.equal(res.event, vec.expected_event, vec.id);
      assert.equal(res.deliveryId, vec.expected_delivery_id, vec.id);
    } else {
      assert.throws(
        () =>
          verifyWebhookSignature(vec.raw_body, vec.headers, vec.secret, {
            toleranceSec: vec.tolerance_sec,
            nowTs: vec.now_ts,
            allowLegacy: vec.allow_legacy,
            replayCheck,
          }),
        WebhookVerificationError,
        vec.id
      );
    }
  }

  for (const vec of spec.sse_vectors) {
    const parsed = parseSseLines(vec.raw_lines);
    assert.equal(parsed.length, vec.expected_events.length, vec.id);
    for (let i = 0; i < parsed.length; i += 1) {
      assert.equal(parsed[i]?.id, vec.expected_events[i]?.id);
      assert.equal(parsed[i]?.event, vec.expected_events[i]?.event);
      assert.deepEqual(parsed[i]?.data, vec.expected_events[i]?.data);
    }
    const lastId = [...parsed].reverse().find((e) => e.id)?.id;
    assert.equal(lastId, vec.expected_last_event_id);
  }
  for (const vec of spec.ui_directive_vectors) {
    assert.equal(validateUiDirective(vec.action, vec.camera_ids), vec.expected_valid, vec.id);
  }
  assert.equal(validateUiDirective("open_cameras", []), false, "reject_open_cameras_empty");
  assert.equal(validateUiDirective("open_cameras", ["  "]), false, "reject_open_cameras_blank");
  assert.equal(validateUiDirective("show_suggestion", []), true, "allow_non_camera_empty");
});

test("v1 resources: VMS-only incidents.steer, media, provider, incidents, and absent admin and investigations resources", async () => {
  const calls: Array<{ method: string; path: string }> = [];
  const steerBodies: unknown[] = [];
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const method = (init?.method ?? "GET").toUpperCase();
    calls.push({ method, path: url.pathname });
    if (url.pathname === "/api/v1/incidents/evt-1/steer") {
      steerBodies.push(JSON.parse(String(init?.body ?? "{}")));
      return new Response(
        JSON.stringify({ accepted: true, incident_id: "evt-1", message_id: "m1", sequence: 1 }),
        { status: 202, headers: { "Content-Type": "application/json" } }
      );
    }
    if (url.pathname === "/api/v1/media/upload-url") {
      return new Response(
        JSON.stringify({
          media_ref: "mref_ts_1",
          upload_url: "/api/v1/media/uploads/tok_ts",
          method: "PUT",
          headers: { "Content-Type": "image/jpeg" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  const client = new NovinClient({
    baseUrl: "https://api.novin.uk",
    apiKey: "nvn_test_example_key",
    fetchImpl,
  });

  const mediaRef = await client.media.uploadBytes(new Uint8Array([0xff, 0xd8, 0xff]), "image/jpeg");
  assert.equal(mediaRef, "mref_ts_1");

  await client.health();
  await client.ingest.submit({ brand_id: "acme", camera_id: "cam-1", event_type: "motion" });
  await client.ingest.get("job-1");
  await client.incidents.list({ limit: 10 });
  await client.incidents.get("evt-1");
  await client.incidents.updates("evt-1", { sinceSeq: 1 });
  await client.incidents.steer("evt-1", { message: "Check dock 3", actor: "op-1", cameraIds: ["cam-3"] });
  await client.steerIncident("evt-1", { message: "Check west gate", cameraIds: ["cam-4"] });
  await client.provider.setUiCapabilities({ enabled: true, maxCamerasOnScreen: 4 });
  await client.provider.getUiCapabilities();
  await client.provider.register({ cameras: [{ camera_id: "cam-1" }] });
  await client.provider.get();
  await client.provider.heartbeat({ siteId: "site-1" });
  await client.provider.submitToolResult("tc-1", { status: "ok", mediaRef });
  await client.sites.upsert("site-1", {
    site_name: "North Depot",
    keyholders: [{ name: "Alex Morgan", phone: "+447700900123", priority: 1 }],
    webhook_url: "https://arc-vms.example/webhooks/novin",
  });
  await client.sites.get("site-1");

  assert.equal("investigations" in client, false);
  assert.equal("apiKeys" in client, false);
  assert.equal("sites" in client, true);
  assert.equal("destinations" in client, false);
  assert.equal("deliveries" in client, false);
  assert.equal("feedback" in client.incidents, false);
  assert.equal("command" in client.incidents, false);

  assert.ok(calls.some((c) => c.method === "POST" && c.path === "/api/v1/incidents/evt-1/steer"));
  assert.ok(calls.some((c) => c.method === "POST" && c.path === "/api/v1/integrations/tool-results/tc-1"));
  assert.ok(calls.some((c) => c.method === "PUT" && c.path === "/api/v1/sites/site-1"));
  assert.ok(calls.some((c) => c.method === "GET" && c.path === "/api/v1/sites/site-1"));
  assert.deepEqual(steerBodies, [
    { message: "Check dock 3", actor: "op-1", camera_ids: ["cam-3"] },
    { message: "Check west gate", camera_ids: ["cam-4"] },
  ]);

  // Verify webhook verifier rejects missing signatures standalone
  const raw = '{"event":{"event_id":"evt-1"}}';
  assert.throws(
    () => verifyWebhookSignature(raw, {}, "whsec_example_secret"),
    WebhookVerificationError
  );
});

test("v1 stream: flushes trailing SSE event on EOF without trailing blank line", async () => {
  const fetchImpl: typeof fetch = async () => {
    const encoder = new TextEncoder();
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode('id: ev_ts_eof\nevent: verdict.initial\ndata: {"ok":true}\n'));
        controller.close();
      },
    });
    return new Response(body, {
      status: 200,
      headers: { "Content-Type": "text/event-stream" },
    });
  };
  const client = new NovinClient({
    baseUrl: "https://api.novin.uk",
    apiKey: "nvn_test_example_key",
    fetchImpl,
  });
  const received: Array<{ id: string; event: string; data: unknown }> = [];
  for await (const ev of client.stream.subscribe({ reconnect: false, maxEvents: 1 })) {
    received.push({ id: ev.id, event: ev.event, data: ev.data });
  }
  assert.equal(received.length, 1);
  assert.equal(received[0]?.id, "ev_ts_eof");
  assert.deepEqual(received[0]?.data, { ok: true });
});

test("v1 stream & upload security: EOF no-newline, 401 fail-fast, bounded empty reconnect, upload URL guards", async () => {
  // 1. EOF without trailing newline still flushes final buffered SSE event
  const cNoNl = new NovinClient({
    baseUrl: "https://api.novin.uk",
    apiKey: "nvn_test_key",
    fetchImpl: async () => {
      const enc = new TextEncoder();
      const body = new ReadableStream<Uint8Array>({
        start(ctrl) {
          ctrl.enqueue(enc.encode('id: ev_no_nl\nevent: verdict.initial\ndata: {"ok":true}'));
          ctrl.close();
        },
      });
      return new Response(body, { status: 200, headers: { "Content-Type": "text/event-stream" } });
    },
  });
  const noNlEvents: Array<{ id: string; event: string; data: unknown }> = [];
  for await (const ev of cNoNl.stream.subscribe({ reconnect: false })) {
    noNlEvents.push({ id: ev.id, event: ev.event, data: ev.data });
  }
  assert.equal(noNlEvents.length, 1);
  assert.equal(noNlEvents[0]?.id, "ev_no_nl");
  assert.deepEqual(noNlEvents[0]?.data, { ok: true });

  // 2. 401 auth failure on SSE fails immediately without retry storm
  let hits401 = 0;
  const c401 = new NovinClient({
    baseUrl: "https://api.novin.uk",
    apiKey: "nvn_test_bad",
    fetchImpl: async () => {
      hits401 += 1;
      return new Response(JSON.stringify({ detail: "unauthorized" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      });
    },
  });
  await assert.rejects(
    async () => {
      for await (const _ of c401.stream.subscribe({
        reconnect: true,
        maxReconnects: 3,
        reconnectDelayMs: 50,
      })) {
        // noop
      }
    },
    (err: unknown) => err instanceof NovinApiError && err.statusCode === 401
  );
  assert.equal(hits401, 1);

  // 3. Empty 200 SSE stream stops cleanly after maxReconnects (no infinite loop)
  let emptyHits = 0;
  const cEmpty = new NovinClient({
    baseUrl: "https://api.novin.uk",
    apiKey: "nvn_test_key",
    fetchImpl: async () => {
      emptyHits += 1;
      const body = new ReadableStream<Uint8Array>({
        start(ctrl) {
          ctrl.close();
        },
      });
      return new Response(body, { status: 200, headers: { "Content-Type": "text/event-stream" } });
    },
  });
  const emptyEvents: unknown[] = [];
  for await (const ev of cEmpty.stream.subscribe({
    reconnect: true,
    maxReconnects: 2,
    reconnectDelayMs: 50,
  })) {
    emptyEvents.push(ev);
  }
  assert.equal(emptyEvents.length, 0);
  assert.equal(emptyHits, 3); // initial + 2 reconnects

  // 4. putPresigned rejects insecure http:// and protocol-relative // upload_url
  let putHits = 0;
  const cUpload = new NovinClient({
    baseUrl: "https://api.novin.uk",
    apiKey: "nvn_test_key",
    allowInsecureHttp: false,
    fetchImpl: async (input) => {
      const u = String(input);
      if (u.includes("/media/upload-url")) {
        return new Response(
          JSON.stringify({ media_ref: "m1", upload_url: "http://insecure.example/put", headers: {} }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      putHits += 1;
      return new Response("{}", { status: 200 });
    },
  });
  await assert.rejects(
    () => cUpload.media.uploadBytes(new Uint8Array([0xff, 0xd8, 0xff]), "image/jpeg"),
    /HTTPS is required/i
  );
  assert.equal(putHits, 0);

  const cProtoRel = new NovinClient({
    baseUrl: "https://api.novin.uk",
    apiKey: "nvn_test_key",
    fetchImpl: async (input) => {
      const u = String(input);
      if (u.includes("/media/upload-url")) {
        return new Response(
          JSON.stringify({ media_ref: "m2", upload_url: "//evil.example/put", headers: {} }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      putHits += 1;
      return new Response("{}", { status: 200 });
    },
  });
  await assert.rejects(
    () => cProtoRel.media.uploadBytes(new Uint8Array([0xff, 0xd8, 0xff]), "image/jpeg"),
    /protocol-relative/i
  );
  assert.equal(putHits, 0);
});

test("v1 CameraBridge: auto-register, UI caps, heartbeat, presigned PUT without Bearer, tool error fallback, validated UI directive, verdict", async () => {
  const calls: Array<{ method: string; url: string }> = [];
  const toolResults: Record<string, Record<string, unknown>> = {};
  const presignedPuts: Array<{ url: string; bytes: Uint8Array; hasAuth: boolean }> = [];
  const heartbeats: unknown[] = [];
  const directives: unknown[] = [];
  const verdicts: SseEvent[] = [];

  const ssePayload = [
    'event: ready\ndata: {"brand_id":"acme","cursor":0}\n\n',
    'id: ev_1\nevent: tool.request\ndata: {"call_id":"tc_still_1","tool":"camera.still","camera_id":"cam-1","upload_url":"https://uploads.novin.example/uploads/acme/still1.jpg","upload_headers":{"Content-Type":"image/jpeg"},"media_ref":"mref_still_1"}\n\n',
    'id: ev_2\nevent: tool.request\ndata: {"call_id":"tc_clip_1","tool":"camera.clip","camera_id":"cam-1","upload_url":"https://uploads.novin.example/uploads/acme/clip1.mp4","upload_headers":{"Content-Type":"video/mp4"},"media_ref":"mref_clip_1"}\n\n',
    'id: ev_3\nevent: tool.request\ndata: {"call_id":"tc_list_1","tool":"camera.list"}\n\n',
    'id: ev_4\nevent: tool.request\ndata: {"call_id":"tc_ptz_1","tool":"camera.ptz","camera_id":"cam-1","args":{"preset":"gate"}}\n\n',
    'id: ev_5\nevent: tool.request\ndata: {"call_id":"tc_err_1","tool":"camera.still","camera_id":"cam-fail"}\n\n',
    'id: ev_6\nevent: ui.directive\ndata: {"action":"open_cameras","camera_ids":["cam-1"]}\n\n',
    'id: ev_7\nevent: ui.directive\ndata: {"action":"open_cameras","camera_ids":[]}\n\n',
    'id: ev_8\nevent: verdict.initial\ndata: {"event":{"event_id":"evt-9"},"response":{"action":"alert"}}\n\n',
  ].join("");

  const fetchImpl: typeof fetch = async (input, init) => {
    const urlStr = String(input);
    const url = new URL(urlStr);
    const method = (init?.method ?? "GET").toUpperCase();
    calls.push({ method, url: urlStr });

    if (url.hostname === "uploads.novin.example") {
      const hdrs = new Headers(init?.headers);
      const bodyBytes =
        init?.body instanceof Uint8Array
          ? new Uint8Array(init.body)
          : new Uint8Array(Buffer.from(String(init?.body ?? "")));
      presignedPuts.push({
        url: urlStr,
        bytes: bodyBytes,
        hasAuth: hdrs.has("authorization"),
      });
      return new Response("ok", { status: 200 });
    }
    if (url.pathname === "/api/v1/integrations/provider/heartbeat") {
      heartbeats.push(JSON.parse(String(init?.body ?? "{}")));
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (url.pathname === "/api/v1/incidents/stream") {
      const enc = new TextEncoder();
      const body = new ReadableStream<Uint8Array>({
        start(ctrl) {
          ctrl.enqueue(enc.encode(ssePayload));
          ctrl.close();
        },
      });
      return new Response(body, { status: 200, headers: { "Content-Type": "text/event-stream" } });
    }
    if (url.pathname.startsWith("/api/v1/integrations/tool-results/")) {
      const cid = url.pathname.split("/").pop() ?? "";
      toolResults[cid] = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      return new Response(JSON.stringify({ accepted: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  const client = new NovinClient({
    baseUrl: "https://api.novin.uk",
    apiKey: "nvn_test_bridge_secret",
    fetchImpl,
  });

  const bridge = new CameraBridge(client, {
    cameras: [{ camera_id: "cam-1", name: "North Gate" }],
    siteId: "site-alpha",
    integrationId: "vms-bridge-ts",
    heartbeatTtlSec: 60,
    heartbeatIntervalMs: 20,
    uiCapabilities: { enabled: true, maxCamerasOnScreen: 4 },
    onCaptureStill: async (req) => {
      await new Promise((r) => setTimeout(r, 30));
      if (req.camera_id === "cam-fail") {
        throw new Error("RTSP offline");
      }
      return new Uint8Array([0xff, 0xd8, 0xff, 0xe0]);
    },
    onCaptureClip: async () => new Uint8Array([0x00, 0x00, 0x00, 0x18]),
    onPtz: async (req) => ({ moved_to: (req.args as Record<string, unknown>)?.preset }),
    onUiDirective: (d) => {
      directives.push(d);
    },
    onVerdict: (ev) => {
      verdicts.push(ev);
    },
  });

  await bridge.run({ reconnect: false, maxEvents: 8 });

  assert.ok(calls.some((c) => c.method === "PUT" && c.url.endsWith("/api/v1/integrations/provider")));
  assert.ok(calls.some((c) => c.method === "PUT" && c.url.endsWith("/api/v1/integrations/capabilities")));
  assert.ok(heartbeats.length >= 1);
  assert.deepEqual(heartbeats[0], { site_id: "site-alpha", integration_id: "vms-bridge-ts" });

  assert.equal(presignedPuts.length, 2);
  assert.equal(presignedPuts[0]?.url, "https://uploads.novin.example/uploads/acme/still1.jpg");
  assert.equal(presignedPuts[0]?.hasAuth, false);
  assert.equal(presignedPuts[1]?.url, "https://uploads.novin.example/uploads/acme/clip1.mp4");
  assert.equal(presignedPuts[1]?.hasAuth, false);

  assert.equal(toolResults.tc_still_1?.status, "ok");
  assert.equal(toolResults.tc_still_1?.media_ref, "mref_still_1");
  assert.equal(toolResults.tc_clip_1?.status, "ok");
  assert.equal(toolResults.tc_clip_1?.media_ref, "mref_clip_1");
  assert.equal(toolResults.tc_list_1?.status, "ok");
  assert.deepEqual((toolResults.tc_list_1?.data as Record<string, unknown>)?.cameras, [
    { camera_id: "cam-1", name: "North Gate" },
  ]);
  assert.equal(toolResults.tc_ptz_1?.status, "ok");
  assert.deepEqual(toolResults.tc_ptz_1?.data, { moved_to: "gate" });
  assert.equal(toolResults.tc_err_1?.status, "error");
  assert.match(String(toolResults.tc_err_1?.error_message ?? ""), /RTSP offline/);

  assert.equal(directives.length, 1);
  assert.deepEqual((directives[0] as Record<string, unknown>)?.camera_ids, ["cam-1"]);
  assert.equal(verdicts.length, 1);
  assert.equal(verdicts[0]?.event, "verdict.initial");
});

test("v1 stream 24/7 resilience: unlimited maxReconnects=-1 survives transient 503/429/502/504/Retry-After/EOF drops while 3xx/401/403/404/422 fail fast", async () => {
  // 1. maxReconnects: -1 survives 7 consecutive drops (exceeding default cap of 5) and honors Retry-After
  let attempts = 0;
  let tsBefore429 = 0;
  let tsAfter429 = 0;
  const cUnlimited = new NovinClient({
    baseUrl: "https://api.novin.uk",
    apiKey: "nvn_test_24x7",
    fetchImpl: async () => {
      attempts += 1;
      if (attempts === 1) {
        return new Response(JSON.stringify({ detail: "deploying" }), {
          status: 503,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (attempts === 2) {
        tsBefore429 = Date.now();
        return new Response(JSON.stringify({ detail: "rate limited" }), {
          status: 429,
          headers: { "Content-Type": "application/json", "Retry-After": "0.06" },
        });
      }
      if (attempts === 3) {
        tsAfter429 = Date.now();
        return new Response("bad gateway", { status: 502 });
      }
      if (attempts === 4) {
        return new Response("gateway timeout", { status: 504 });
      }
      if (attempts === 5) {
        throw new TypeError("simulated transient network drop");
      }
      if (attempts <= 7) {
        const emptyBody = new ReadableStream<Uint8Array>({
          start(ctrl) {
            ctrl.close();
          },
        });
        return new Response(emptyBody, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        });
      }
      const enc = new TextEncoder();
      const body = new ReadableStream<Uint8Array>({
        start(ctrl) {
          ctrl.enqueue(
            enc.encode('id: ev_ts_24x7\nevent: verdict.initial\ndata: {"recovered":true}\n\n')
          );
          ctrl.close();
        },
      });
      return new Response(body, {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      });
    },
  });

  const received: SseEvent[] = [];
  for await (const ev of cUnlimited.stream.subscribe({
    reconnect: true,
    maxReconnects: -1,
    maxEvents: 1,
    reconnectDelayMs: 10,
  })) {
    received.push(ev);
  }
  assert.equal(attempts, 8);
  assert.equal(received.length, 1);
  assert.equal(received[0]?.id, "ev_ts_24x7");
  assert.deepEqual(received[0]?.data, { recovered: true });
  assert.ok(tsAfter429 - tsBefore429 >= 45, "Expected Retry-After delay (~60ms) after 429");

  // 2. Finite maxReconnects=1 throws NovinApiError(503) after 2 attempts (initial + 1 reconnect)
  let hits503 = 0;
  const c503 = new NovinClient({
    baseUrl: "https://api.novin.uk",
    apiKey: "nvn_test_503",
    fetchImpl: async () => {
      hits503 += 1;
      return new Response(JSON.stringify({ detail: "service unavailable" }), {
        status: 503,
        headers: { "Content-Type": "application/json", "Retry-After": "0" },
      });
    },
  });
  await assert.rejects(
    async () => {
      for await (const _ of c503.stream.subscribe({
        reconnect: true,
        maxReconnects: 1,
        reconnectDelayMs: 10,
      })) {
        // noop
      }
    },
    (err: unknown) => err instanceof NovinApiError && err.statusCode === 503
  );
  assert.equal(hits503, 2);

  // 3. Fail-fast (zero retries) on 302, 401, 403, 404, 422 even when maxReconnects=-1
  for (const status of [302, 401, 403, 404, 422]) {
    let fatalHits = 0;
    const cFatal = new NovinClient({
      baseUrl: "https://api.novin.uk",
      apiKey: "nvn_test_fatal",
      fetchImpl: async () => {
        fatalHits += 1;
        return new Response(JSON.stringify({ detail: `fatal ${status}` }), {
          status,
          headers:
            status === 302
              ? { Location: "https://evil.example/stream" }
              : { "Content-Type": "application/json" },
        });
      },
    });
    await assert.rejects(
      async () => {
        for await (const _ of cFatal.stream.subscribe({
          reconnect: true,
          maxReconnects: -1,
          reconnectDelayMs: 10,
        })) {
          // noop
        }
      },
      (err: unknown) => err instanceof NovinApiError && err.statusCode === status
    );
    assert.equal(fatalHits, 1, `Expected zero retries on HTTP ${status}`);
  }
});

test("v1 CameraBridge 24/7 resilience: heartbeat 404 auto re-registers (+ UI capabilities) and defaults to unlimited SSE reconnects", async () => {
  let registerCount = 0;
  let uiCapsCount = 0;
  let heartbeatCount = 0;
  let streamAttempts = 0;
  let healed = false;
  const errors: unknown[] = [];
  const verdicts: SseEvent[] = [];

  const fetchImpl: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const method = (init?.method ?? "GET").toUpperCase();

    if (method === "PUT" && url.pathname === "/api/v1/integrations/provider") {
      registerCount += 1;
      return new Response(JSON.stringify({ provider: { site_id: "site-heal" } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (method === "PUT" && url.pathname === "/api/v1/integrations/capabilities") {
      uiCapsCount += 1;
      return new Response(JSON.stringify({ capabilities: { enabled: true } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (method === "POST" && url.pathname === "/api/v1/integrations/provider/heartbeat") {
      heartbeatCount += 1;
      if (heartbeatCount === 1) {
        return new Response(JSON.stringify({ detail: "provider registration expired" }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        });
      }
      healed = true;
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (method === "GET" && url.pathname === "/api/v1/incidents/stream") {
      streamAttempts += 1;
      // Fail 6+ times (> old default 5) until heartbeat 404 self-heal completes.
      if (streamAttempts <= 6 || !healed) {
        return new Response(JSON.stringify({ detail: "reconnecting" }), {
          status: 503,
          headers: { "Content-Type": "application/json", "Retry-After": "0.015" },
        });
      }
      const enc = new TextEncoder();
      const body = new ReadableStream<Uint8Array>({
        start(ctrl) {
          ctrl.enqueue(
            enc.encode('id: ev_ts_healed\nevent: verdict.initial\ndata: {"action":"alert"}\n\n')
          );
          ctrl.close();
        },
      });
      return new Response(body, {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      });
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  const client = new NovinClient({
    baseUrl: "https://api.novin.uk",
    apiKey: "nvn_test_heal_ts",
    fetchImpl,
  });

  const bridge = new CameraBridge(client, {
    cameras: [{ camera_id: "cam-1", name: "Front Gate" }],
    siteId: "site-heal",
    integrationId: "vms-heal-ts",
    heartbeatTtlSec: 30,
    heartbeatIntervalMs: 20,
    uiCapabilities: { enabled: true, maxCamerasOnScreen: 4 },
    onVerdict: (ev) => {
      verdicts.push(ev);
    },
    onError: (err) => {
      errors.push(err);
    },
  });

  // Omit maxReconnects to verify CameraBridge.run defaults to -1 (unlimited).
  await bridge.run({ maxEvents: 1, reconnectDelayMs: 10 });

  assert.equal(registerCount, 2);
  assert.equal(uiCapsCount, 2);
  assert.ok(heartbeatCount >= 2, `Expected >=2 heartbeats, got ${heartbeatCount}`);
  assert.ok(streamAttempts >= 7, `Expected >=7 stream attempts, got ${streamAttempts}`);
  assert.deepEqual(errors, []);
  assert.equal(verdicts.length, 1);
  assert.equal(verdicts[0]?.id, "ev_ts_healed");
});

test("v1 sites context upsert/get and ingest alarm + keyholders + callback_url returning escalation", async () => {
  const recorded: Array<{ method: string; path: string; body: unknown }> = [];

  const sitePayload = {
    site_name: "London Logistics Hub",
    site_type: "warehouse",
    timezone: "Europe/London",
    expected_hours: "Mon-Fri 07:00-19:00",
    keyholders: [
      {
        name: "Alex Morgan",
        phone: "+447700900123",
        role: "primary_keyholder",
        priority: 1,
        channels: ["phone", "sms"] as Array<"phone" | "sms">,
        notify_on: ["alert", "review"] as Array<"alert" | "review">,
      },
    ],
    response_policy: { after_hours_people: "escalate", talk_down: true },
    webhook_url: "https://arc-vms.example/webhooks/novin",
  };

  const ingestPayload = {
    brand_id: "acme",
    site_id: "site/london-01",
    camera_id: "cam-gate-1",
    source_system: "arc-vms",
    integration_id: "arc-connector-01",
    alarm: {
      event_type: "perimeter_intrusion",
      zone: "North Gate",
      alarm_code: "BA",
      panel_id: "panel-01",
      armed_state: "armed",
      priority: "high",
    },
    keyholders: [
      {
        name: "Jamie Patel",
        phone: "+447700900456",
        priority: 1,
      },
    ],
    callback_url: "https://arc-vms.example/callbacks/case-1",
    deliver_to: ["https://arc-vms.example/hooks/dispatch"],
    upstream_observations: { summary: "Person near perimeter fence", detections: [] },
    hints: { suspected_threat_class: "intrusion", operator_confidence_floor: 0.75 },
  };

  const fetchImpl: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const method = (init?.method ?? "GET").toUpperCase();
    const rawBody = init?.body ? String(init.body) : "";
    const body = rawBody ? (JSON.parse(rawBody) as unknown) : null;
    recorded.push({ method, path: url.pathname, body });

    if (url.pathname === "/api/v1/sites/site%2Flondon-01") {
      return new Response(
        JSON.stringify({
          site_id: "site/london-01",
          brand_id: "acme",
          webhook_verified: true,
          ...sitePayload,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    if (url.pathname === "/api/v1/ingest") {
      return new Response(
        JSON.stringify({
          job_id: "job-ts-esc-1",
          status: "completed",
          response: { action: "alert", threat_level: "high" },
          escalation: {
            required: true,
            recommended_action: "escalate_keyholder",
            callback_url: "https://arc-vms.example/callbacks/case-1",
            keyholders: [{ name: "Jamie Patel", phone: "+447700900456", priority: 1 }],
          },
          reasoning: { decision_basis: "verified_intrusion" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  const client = new NovinClient({
    baseUrl: "https://api.novin.uk",
    apiKey: "nvn_test_example_key",
    fetchImpl,
  });

  const upserted = await client.sites.upsert("site/london-01", sitePayload);
  assert.equal(upserted.site_id, "site/london-01");
  assert.equal(upserted.expected_hours, "Mon-Fri 07:00-19:00");
  assert.equal(upserted.keyholders?.[0]?.phone, "+447700900123");
  assert.equal(upserted.webhook_url, "https://arc-vms.example/webhooks/novin");

  const fetched = await client.sites.get("site/london-01");
  assert.equal(fetched.site_name, "London Logistics Hub");

  const ingested = await client.ingest.submit(ingestPayload);
  assert.equal(ingested.job_id, "job-ts-esc-1");
  assert.equal(ingested.escalation?.required, true);
  assert.equal(ingested.escalation?.recommended_action, "escalate_keyholder");
  assert.equal(ingested.escalation?.keyholders[0]?.name, "Jamie Patel");
  assert.equal(ingested.escalation?.callback_url, "https://arc-vms.example/callbacks/case-1");
  assert.equal(ingested.reasoning?.decision_basis, "verified_intrusion");

  assert.equal(recorded.length, 3);
  assert.equal(recorded[0]?.method, "PUT");
  assert.equal(recorded[0]?.path, "/api/v1/sites/site%2Flondon-01");
  assert.deepEqual(recorded[0]?.body, sitePayload);
  assert.equal(recorded[1]?.method, "GET");
  assert.equal(recorded[1]?.path, "/api/v1/sites/site%2Flondon-01");
  assert.equal(recorded[2]?.method, "POST");
  assert.equal(recorded[2]?.path, "/api/v1/ingest");
  assert.deepEqual(recorded[2]?.body, ingestPayload);
});

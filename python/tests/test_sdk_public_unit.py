"""Standalone public unit & conformance tests for Novin Python SDK v1.0.0.

Zero internal dependencies — runs identically inside the public novin-sdk repo.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest
from novin_sdk import (
    AsyncCameraBridge,
    AsyncNovinClient,
    NovinApiError,
    NovinClient,
    SseEvent,
    WebhookVerificationError,
    build_webhook_headers,
    parse_sse_lines,
    validate_ui_directive,
    verify_webhook_signature,
)

SPEC_PATH = Path(__file__).resolve().parents[2] / "spec" / "conformance.json"


def _load_spec() -> dict:
    return json.loads(SPEC_PATH.read_text(encoding="utf-8"))


def test_conformance_sse_and_ui_directive_vectors() -> None:
    spec = _load_spec()
    for vec in spec["sse_vectors"]:
        parsed = list(parse_sse_lines(vec["raw_lines"]))
        assert len(parsed) == len(vec["expected_events"])
        for got, exp in zip(parsed, vec["expected_events"], strict=True):
            assert got.id == exp["id"]
            assert got.event == exp["event"]
            assert got.data == exp["data"]
        last_ids = [ev.id for ev in parsed if ev.id]
        assert last_ids[-1] == vec["expected_last_event_id"]

    for vec in spec["ui_directive_vectors"]:
        assert validate_ui_directive(vec["action"], vec["camera_ids"]) is vec["expected_valid"]
    assert validate_ui_directive("open_cameras", []) is False
    assert validate_ui_directive("open_cameras", ["   "]) is False
    assert validate_ui_directive("show_suggestion", []) is True


def test_conformance_webhook_vectors_standalone() -> None:
    spec = _load_spec()
    for vec in spec["signing_vectors"]:
        headers = build_webhook_headers(
            vec["raw_body"].encode("utf-8"),
            secret=vec["secret"],
            previous_secret=vec["previous_secret"],
            event_type=vec["event_type"],
            delivery_id=vec["delivery_id"],
            timestamp=vec["timestamp"],
        )
        assert headers["X-Novin-Signature-256"] == vec["expected_signature_256"], vec["id"]
        assert headers["X-Novin-Timestamp"] == vec["expected_timestamp"], vec["id"]

    for vec in spec["verification_vectors"]:
        seen = set(vec.get("replay_seen_ids") or [])
        replay_fn = (
            (lambda did, s=seen: did not in s)
            if "replay_seen_ids" in vec
            else None
        )
        if vec["expected_ok"]:
            res = verify_webhook_signature(
                vec["raw_body"].encode("utf-8"),
                vec["headers"],
                vec["secret"],
                tolerance_sec=vec["tolerance_sec"],
                now_ts=vec["now_ts"],
                allow_legacy=vec["allow_legacy"],
                replay_check=replay_fn,
            )
            assert res["scheme"] == vec["expected_scheme"], vec["id"]
        else:
            with pytest.raises(WebhookVerificationError):
                verify_webhook_signature(
                    vec["raw_body"].encode("utf-8"),
                    vec["headers"],
                    vec["secret"],
                    tolerance_sec=vec["tolerance_sec"],
                    now_ts=vec["now_ts"],
                    allow_legacy=vec["allow_legacy"],
                    replay_check=replay_fn,
                )


def test_v1_resources_route_and_payload_parity() -> None:
    seen_calls: list[tuple[str, str]] = []
    steer_bodies: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_calls.append((request.method, request.url.path))
        if request.url.path == "/api/v1/incidents/evt-1/steer":
            steer_bodies.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(
                202,
                json={"accepted": True, "incident_id": "evt-1", "message_id": "m1", "sequence": 1},
            )
        if request.url.path == "/api/v1/media/upload-url":
            return httpx.Response(
                200,
                json={
                    "media_ref": "mref_123",
                    "upload_url": "/api/v1/media/uploads/tok123",
                    "method": "PUT",
                    "headers": {"Content-Type": "image/jpeg"},
                },
            )
        if request.url.path.startswith("/api/v1/media/uploads/"):
            assert "authorization" not in {k.lower() for k in request.headers}
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(200, json={"ok": True})

    with NovinClient(
        "https://api.novin.uk",
        api_key="nvn_test_example_key",
        transport=httpx.MockTransport(handler),
    ) as client:
        client.health()
        assert client.media.upload_bytes(b"\xff\xd8\xff\xe0test", content_type="image/jpeg") == "mref_123"
        client.ingest.submit({"brand_id": "acme", "camera_id": "cam-1", "event_type": "motion"})
        client.ingest.get("job-1")
        client.incidents.list(limit=10)
        client.incidents.get("evt-1")
        client.incidents.updates("evt-1", since_seq=1)
        client.incidents.steer("evt-1", message="Check bay 2", actor="op-1", camera_ids=["cam-2"])
        client.steer_incident("evt-1", message="Also check east gate", camera_ids=["cam-3"])
        client.provider.set_ui_capabilities(enabled=True, max_cameras_on_screen=4)
        client.provider.get_ui_capabilities()
        client.provider.register(cameras=[{"camera_id": "cam-1", "name": "Gate"}])
        client.provider.get()
        client.provider.heartbeat(site_id="site-1")
        client.provider.submit_tool_result("tc-1", status="ok", media_ref="mref_123")
        client.sites.upsert("site-1", {"site_name": "North Depot"})
        client.sites.get("site-1")

        for removed in (
            "investigations",
            "api_keys",
            "destinations",
            "deliveries",
            "submit_feedback",
            "list_sites",
            "list_destinations",
            "create_destination",
            "dispatch_destinations",
            "send_incident_command",
            "post_arc_disposition",
            "post_hub_ingress",
        ):
            assert not hasattr(client, removed)
        assert not hasattr(client.incidents, "feedback")
        assert not hasattr(client.incidents, "command")
        assert not hasattr(client.webhooks, "post_arc_disposition")
        assert not hasattr(client.webhooks, "post_hub_ingress")

    assert ("GET", "/health") in seen_calls
    assert ("POST", "/api/v1/ingest") in seen_calls
    assert ("GET", "/api/v1/ingest/job-1") in seen_calls
    assert ("GET", "/api/v1/incidents") in seen_calls
    assert ("GET", "/api/v1/incidents/evt-1") in seen_calls
    assert ("GET", "/api/v1/incidents/evt-1/updates") in seen_calls
    assert ("POST", "/api/v1/incidents/evt-1/steer") in seen_calls
    assert ("POST", "/api/v1/integrations/tool-results/tc-1") in seen_calls
    assert ("PUT", "/api/v1/sites/site-1") in seen_calls
    assert ("GET", "/api/v1/sites/site-1") in seen_calls
    assert steer_bodies == [
        {"message": "Check bay 2", "actor": "op-1", "camera_ids": ["cam-2"]},
        {"message": "Also check east gate", "camera_ids": ["cam-3"]},
    ]

    async_client = AsyncNovinClient("https://api.novin.uk", api_key="nvn_test_example_key")
    assert not hasattr(async_client, "investigations")
    assert hasattr(async_client, "sites")
    assert hasattr(async_client.incidents, "steer")
    assert hasattr(async_client, "steer_incident")


def test_async_provider_dispatch_sse_event_guards() -> None:
    submitted: list[dict] = []
    directives: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        submitted.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"accepted": True})

    async def _run() -> None:
        async with AsyncNovinClient(
            "https://api.novin.uk",
            api_key="nvn_test_example_key",
            transport=httpx.MockTransport(handler),
        ) as client:
            # Valid 2-camera ui.directive executes callback
            r1 = await client.provider.dispatch_sse_event(
                SseEvent(
                    id="ev_1",
                    event="ui.directive",
                    data={"action": "open_cameras", "camera_ids": ["cam-1", "cam-2"]},
                ),
                on_ui_directive=lambda d: directives.append(d),
            )
            assert r1 == {"handled": True, "event": "ui.directive"}
            # Forbidden resolve action is ignored safely
            r2 = await client.provider.dispatch_sse_event(
                SseEvent(
                    id="ev_2",
                    event="ui.directive",
                    data={"action": "resolve_alarm", "camera_ids": ["cam-1"]},
                ),
                on_ui_directive=lambda d: directives.append(d),
            )
            assert r2 == {"ignored": True, "reason": "invalid_ui_directive"}
            # tool.request submits tool result
            r3 = await client.provider.dispatch_sse_event(
                SseEvent(
                    id="ev_3",
                    event="tool.request",
                    data={"call_id": "tc_42", "tool": "camera.still", "camera_id": "cam-1"},
                ),
                on_tool_request=lambda req: {"status": "ok", "media_ref": "mref_ok"},
            )
            assert r3 == {"accepted": True}

    asyncio.run(_run())
    assert len(directives) == 1
    assert len(submitted) == 1
    assert submitted[0]["media_ref"] == "mref_ok"


def test_python_sdk_path_segment_encoding_and_async_sse_eof_flush() -> None:
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url.raw_path.decode("ascii")))
        if request.url.path == "/api/v1/incidents/stream":
            # No trailing blank line to verify EOF flush!
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                content=b'id: ev_eof_1\nevent: verdict.initial\ndata: {"ok":true}\n',
            )
        return httpx.Response(200, json={"ok": True})

    with NovinClient(
        "https://api.novin.uk",
        api_key="nvn_test_example_key",
        transport=httpx.MockTransport(handler),
    ) as client:
        client.incidents.get("../other?admin=1")
        client.provider.submit_tool_result("tc/1?x=2", status="ok")

    assert "/api/v1/incidents/..%2Fother%3Fadmin%3D1" in seen_urls
    assert "/api/v1/integrations/tool-results/tc%2F1%3Fx%3D2" in seen_urls

    async def _collect_eof() -> list[SseEvent]:
        async with AsyncNovinClient(
            "https://api.novin.uk",
            api_key="nvn_test_example_key",
            transport=httpx.MockTransport(handler),
        ) as aclient:
            events: list[SseEvent] = []
            async for ev in aclient.stream.subscribe(reconnect=False, max_events=1):
                events.append(ev)
            return events

    evs = asyncio.run(_collect_eof())
    assert len(evs) == 1
    assert evs[0].id == "ev_eof_1"
    assert evs[0].data == {"ok": True}


def test_python_sdk_upload_and_stream_security_guards() -> None:
    # 1. Protocol-relative upload_url is rejected before any PUT request
    put_hits = 0

    def handler_proto_rel(request: httpx.Request) -> httpx.Response:
        nonlocal put_hits
        if request.url.path == "/api/v1/media/upload-url":
            return httpx.Response(
                200,
                json={"media_ref": "m1", "upload_url": "//evil.example/steal", "headers": {}},
            )
        put_hits += 1
        return httpx.Response(200, json={"ok": True})

    with (
        NovinClient(
            "https://api.novin.uk",
            api_key="nvn_test_secret",
            transport=httpx.MockTransport(handler_proto_rel),
        ) as client,
        pytest.raises(ValueError, match="protocol-relative"),
    ):
        client.media.upload_bytes(b"\xff\xd8\xff")
    assert put_hits == 0

    # 2. Insecure http:// presigned upload_url is rejected by default
    def handler_http_upload(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"media_ref": "m2", "upload_url": "http://insecure.example/put", "headers": {}},
        )

    with (
        NovinClient(
            "https://api.novin.uk",
            api_key="nvn_test_secret",
            transport=httpx.MockTransport(handler_http_upload),
        ) as client,
        pytest.raises(ValueError, match="HTTPS is required"),
    ):
        client.media.upload_bytes(b"\xff\xd8\xff")

    # 3. 302 redirect on presigned upload raises NovinApiError(redirect_blocked)
    def handler_upload_302(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/media/upload-url":
            return httpx.Response(
                200,
                json={"media_ref": "m3", "upload_url": "/api/v1/media/uploads/tok", "headers": {}},
            )
        return httpx.Response(302, headers={"Location": "https://evil.example/upload"})

    with NovinClient(
        "https://api.novin.uk",
        api_key="nvn_test_secret",
        transport=httpx.MockTransport(handler_upload_302),
    ) as client:
        with pytest.raises(NovinApiError) as exc_info:
            client.media.upload_bytes(b"\xff\xd8\xff")
        assert exc_info.value.status_code == 302
        assert exc_info.value.error_code == "redirect_blocked"

    # 4. 302 redirect on SSE stream fails immediately with redirect_blocked (no infinite loop)
    stream_302_hits = 0

    def handler_stream_302(request: httpx.Request) -> httpx.Response:
        nonlocal stream_302_hits
        stream_302_hits += 1
        return httpx.Response(302, headers={"Location": "https://evil.example/stream"})

    with NovinClient(
        "https://api.novin.uk",
        api_key="nvn_test_secret",
        transport=httpx.MockTransport(handler_stream_302),
    ) as client:
        with pytest.raises(NovinApiError) as exc_info:
            list(client.stream.subscribe(reconnect=True, max_reconnects=2, reconnect_delay_sec=0.01))
        assert exc_info.value.status_code == 302
        assert exc_info.value.error_code == "redirect_blocked"
    assert stream_302_hits == 1

    # 5. Empty 200 SSE stream respects max_reconnects instead of looping forever
    empty_hits = 0

    def handler_empty_sse(request: httpx.Request) -> httpx.Response:
        nonlocal empty_hits
        empty_hits += 1
        return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=b"")

    with NovinClient(
        "https://api.novin.uk",
        api_key="nvn_test_secret",
        transport=httpx.MockTransport(handler_empty_sse),
    ) as client:
        evs = list(client.stream.subscribe(reconnect=True, max_reconnects=2, reconnect_delay_sec=0.01))
        assert evs == []
    assert empty_hits == 3  # initial + 2 reconnects


def test_async_camera_bridge_end_to_end() -> None:
    calls: list[tuple[str, str]] = []
    tool_results: dict[str, dict] = {}
    presigned_puts: list[tuple[str, bytes, dict[str, str]]] = []
    directives: list[dict] = []
    verdicts: list[SseEvent] = []
    heartbeats: list[dict] = []

    sse_payload = (
        b'event: ready\ndata: {"brand_id":"acme","cursor":0}\n\n'
        b'id: ev_1\nevent: tool.request\ndata: {"call_id":"tc_still_1","tool":"camera.still","camera_id":"cam-1","upload_url":"https://uploads.novin.example/uploads/acme/still1.jpg","upload_headers":{"Content-Type":"image/jpeg"},"media_ref":"mref_still_1"}\n\n'
        b'id: ev_2\nevent: tool.request\ndata: {"call_id":"tc_clip_1","tool":"camera.clip","camera_id":"cam-1","upload_url":"https://uploads.novin.example/uploads/acme/clip1.mp4","upload_headers":{"Content-Type":"video/mp4"},"media_ref":"mref_clip_1"}\n\n'
        b'id: ev_3\nevent: tool.request\ndata: {"call_id":"tc_list_1","tool":"camera.list"}\n\n'
        b'id: ev_4\nevent: tool.request\ndata: {"call_id":"tc_ptz_1","tool":"camera.ptz","camera_id":"cam-1","args":{"preset":"gate"}}\n\n'
        b'id: ev_5\nevent: tool.request\ndata: {"call_id":"tc_err_1","tool":"camera.still","camera_id":"cam-fail"}\n\n'
        b'id: ev_6\nevent: ui.directive\ndata: {"action":"open_cameras","camera_ids":["cam-1"]}\n\n'
        b'id: ev_7\nevent: ui.directive\ndata: {"action":"open_cameras","camera_ids":[]}\n\n'
        b'id: ev_8\nevent: verdict.initial\ndata: {"event":{"event_id":"evt-9"},"response":{"action":"alert"}}\n\n'
    )

    def api_handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == "/api/v1/integrations/provider/heartbeat":
            heartbeats.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"ok": True})
        if request.url.path == "/api/v1/incidents/stream":
            return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=sse_payload)
        if request.url.path.startswith("/api/v1/integrations/tool-results/"):
            cid = request.url.path.rsplit("/", 1)[-1]
            tool_results[cid] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, json={"accepted": True})
        return httpx.Response(200, json={"ok": True})

    def upload_handler(request: httpx.Request) -> httpx.Response:
        assert "authorization" not in {k.lower() for k in request.headers}
        presigned_puts.append((str(request.url), bytes(request.content), dict(request.headers)))
        return httpx.Response(200, text="ok")

    async def _run() -> None:
        async with AsyncNovinClient(
            "https://api.novin.uk",
            api_key="nvn_test_bridge_secret",
            transport=httpx.MockTransport(api_handler),
        ) as client:
            async def capture_still(req: dict) -> bytes:
                await asyncio.sleep(0.03)
                if req.get("camera_id") == "cam-fail":
                    raise RuntimeError("RTSP offline")
                return b"\xff\xd8\xff\xe0still"

            async def capture_clip(req: dict) -> bytes:
                return b"\x00\x00\x00\x18ftypmp42"

            async def handle_ptz(req: dict) -> dict:
                return {"moved_to": req["args"]["preset"]}

            bridge = AsyncCameraBridge(
                client,
                cameras=[{"camera_id": "cam-1", "name": "North Gate"}],
                site_id="site-alpha",
                integration_id="vms-bridge-1",
                heartbeat_ttl_sec=60,
                heartbeat_interval_sec=0.02,
                ui_capabilities={"enabled": True, "max_cameras_on_screen": 4},
                on_capture_still=capture_still,
                on_capture_clip=capture_clip,
                on_ptz=handle_ptz,
                on_ui_directive=lambda d: directives.append(d),
                on_verdict=lambda ev: verdicts.append(ev),
                upload_transport=httpx.MockTransport(upload_handler),
            )
            await bridge.run(reconnect=False, max_events=8)

    asyncio.run(_run())

    assert ("PUT", "/api/v1/integrations/provider") in calls
    assert ("PUT", "/api/v1/integrations/capabilities") in calls
    assert len(heartbeats) >= 1
    assert heartbeats[0] == {"site_id": "site-alpha", "integration_id": "vms-bridge-1"}

    assert len(presigned_puts) == 2
    assert presigned_puts[0][0] == "https://uploads.novin.example/uploads/acme/still1.jpg"
    assert presigned_puts[0][1] == b"\xff\xd8\xff\xe0still"
    assert presigned_puts[1][0] == "https://uploads.novin.example/uploads/acme/clip1.mp4"

    assert tool_results["tc_still_1"]["status"] == "ok"
    assert tool_results["tc_still_1"]["media_ref"] == "mref_still_1"
    assert tool_results["tc_clip_1"]["status"] == "ok"
    assert tool_results["tc_clip_1"]["media_ref"] == "mref_clip_1"
    assert tool_results["tc_list_1"]["status"] == "ok"
    assert tool_results["tc_list_1"]["data"]["cameras"] == [{"camera_id": "cam-1", "name": "North Gate"}]
    assert tool_results["tc_ptz_1"]["status"] == "ok"
    assert tool_results["tc_ptz_1"]["data"] == {"moved_to": "gate"}
    assert tool_results["tc_err_1"]["status"] == "error"
    assert "RTSP offline" in tool_results["tc_err_1"]["error_message"]

    assert len(directives) == 1
    assert directives[0]["camera_ids"] == ["cam-1"]
    assert len(verdicts) == 1
    assert verdicts[0].event == "verdict.initial"


def test_sync_and_async_sse_unlimited_reconnect_and_transient_backoff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Sync SSE: max_reconnects=-1 survives 7 consecutive drops (503, 429+Retry-After, 502, 504, TransportError, EOFs)
    sync_sleeps: list[float] = []
    monkeypatch.setattr("novin_sdk.stream.time.sleep", lambda s: sync_sleeps.append(s))

    sync_attempts = 0

    def sync_handler(request: httpx.Request) -> httpx.Response:
        nonlocal sync_attempts
        sync_attempts += 1
        if sync_attempts == 1:
            return httpx.Response(503, text="deploying")
        if sync_attempts == 2:
            return httpx.Response(429, headers={"Retry-After": "1.5"}, text="slow down")
        if sync_attempts == 3:
            return httpx.Response(502, text="bad gateway")
        if sync_attempts == 4:
            return httpx.Response(504, text="gateway timeout")
        if sync_attempts == 5:
            raise httpx.ConnectError("simulated network drop", request=request)
        if sync_attempts <= 7:
            return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=b"")
        return httpx.Response(
            200,
            headers={"Content-Type": "text/event-stream"},
            content=b'id: ev_sync_ok\nevent: verdict.initial\ndata: {"recovered":true}\n\n',
        )

    with NovinClient(
        "https://api.novin.uk",
        api_key="nvn_test_secret",
        transport=httpx.MockTransport(sync_handler),
    ) as client:
        evs = list(
            client.stream.subscribe(
                reconnect=True,
                max_reconnects=-1,
                max_events=1,
                reconnect_delay_sec=0.05,
            )
        )
    assert sync_attempts == 8
    assert len(evs) == 1
    assert evs[0].id == "ev_sync_ok"
    assert evs[0].data == {"recovered": True}
    assert len(sync_sleeps) == 7
    # 2nd failure had Retry-After: 1.5
    assert sync_sleeps[1] == pytest.approx(1.5)

    # 2. Async SSE: max_reconnects=-1 survives 7 consecutive drops + honors Retry-After
    async_sleeps: list[float] = []

    async def fake_async_sleep(delay: float) -> None:
        async_sleeps.append(delay)

    monkeypatch.setattr("novin_sdk.stream.asyncio.sleep", fake_async_sleep)

    async_attempts = 0

    def async_handler(request: httpx.Request) -> httpx.Response:
        nonlocal async_attempts
        async_attempts += 1
        if async_attempts == 1:
            return httpx.Response(503, text="deploying")
        if async_attempts == 2:
            return httpx.Response(429, headers={"Retry-After": "2.0"}, text="rate limited")
        if async_attempts == 3:
            return httpx.Response(502, text="bad gateway")
        if async_attempts == 4:
            return httpx.Response(504, text="gateway timeout")
        if async_attempts == 5:
            raise httpx.ConnectError("simulated async drop", request=request)
        if async_attempts <= 7:
            return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=b"")
        return httpx.Response(
            200,
            headers={"Content-Type": "text/event-stream"},
            content=b'id: ev_async_ok\nevent: verdict.updated\ndata: {"ok":true}\n\n',
        )

    async def _collect_async() -> list[SseEvent]:
        async with AsyncNovinClient(
            "https://api.novin.uk",
            api_key="nvn_test_secret",
            transport=httpx.MockTransport(async_handler),
        ) as aclient:
            out: list[SseEvent] = []
            async for ev in aclient.stream.subscribe(
                reconnect=True,
                max_reconnects=-1,
                max_events=1,
                reconnect_delay_sec=0.05,
            ):
                out.append(ev)
            return out

    aevs = asyncio.run(_collect_async())
    assert async_attempts == 8
    assert len(aevs) == 1
    assert aevs[0].id == "ev_async_ok"
    assert len(async_sleeps) == 7
    assert async_sleeps[1] == pytest.approx(2.0)

    # 3. Finite max_reconnects raises NovinApiError on persistent 503 after exhausting retries
    hits_503 = 0

    def handler_503(request: httpx.Request) -> httpx.Response:
        nonlocal hits_503
        hits_503 += 1
        return httpx.Response(503, text="unavailable")

    with NovinClient(
        "https://api.novin.uk",
        api_key="nvn_test_secret",
        transport=httpx.MockTransport(handler_503),
    ) as client:
        with pytest.raises(NovinApiError) as exc_info:
            list(client.stream.subscribe(reconnect=True, max_reconnects=1, reconnect_delay_sec=0.01))
        assert exc_info.value.status_code == 503
    assert hits_503 == 2  # initial + 1 reconnect

    # 4. Fail-fast (zero retries) on 3xx, 401, 403, 404, 422 even when max_reconnects=-1
    for fatal_status in (302, 401, 403, 404, 422):
        sync_fatal_hits = 0

        def make_fatal_handler(code: int, counter_box: list[int]):
            def _h(request: httpx.Request) -> httpx.Response:
                counter_box[0] += 1
                return httpx.Response(code, text=f"fatal {code}")
            return _h

        box = [0]
        with NovinClient(
            "https://api.novin.uk",
            api_key="nvn_test_secret",
            transport=httpx.MockTransport(make_fatal_handler(fatal_status, box)),
        ) as client:
            with pytest.raises(NovinApiError) as exc_info:
                list(client.stream.subscribe(reconnect=True, max_reconnects=-1, reconnect_delay_sec=0.01))
            assert exc_info.value.status_code == fatal_status
        sync_fatal_hits = box[0]
        assert sync_fatal_hits == 1, f"sync SSE must fail fast on {fatal_status}"

        abox = [0]

        async def _run_fatal_async(code: int, cbox: list[int]) -> None:
            async with AsyncNovinClient(
                "https://api.novin.uk",
                api_key="nvn_test_secret",
                transport=httpx.MockTransport(make_fatal_handler(code, cbox)),
            ) as aclient:
                with pytest.raises(NovinApiError) as exc_info:
                    async for _ in aclient.stream.subscribe(
                        reconnect=True,
                        max_reconnects=-1,
                        reconnect_delay_sec=0.01,
                    ):
                        pass
                assert exc_info.value.status_code == code

        asyncio.run(_run_fatal_async(fatal_status, abox))
        assert abox[0] == 1, f"async SSE must fail fast on {fatal_status}"


def test_async_camera_bridge_heartbeat_404_self_heals_and_defaults_unlimited() -> None:
    register_count = 0
    ui_caps_count = 0
    heartbeat_count = 0
    stream_attempts = 0
    errors: list[Exception] = []
    verdicts: list[SseEvent] = []

    async def _run() -> None:
        healed_event = asyncio.Event()

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal register_count, ui_caps_count, heartbeat_count, stream_attempts
            if request.method == "PUT" and request.url.path == "/api/v1/integrations/provider":
                register_count += 1
                return httpx.Response(200, json={"provider": {"site_id": "site-heal"}})
            if request.method == "PUT" and request.url.path == "/api/v1/integrations/capabilities":
                ui_caps_count += 1
                return httpx.Response(200, json={"capabilities": {"enabled": True}})
            if request.method == "POST" and request.url.path == "/api/v1/integrations/provider/heartbeat":
                heartbeat_count += 1
                if heartbeat_count == 1:
                    return httpx.Response(404, json={"detail": "provider registration expired"})
                healed_event.set()
                return httpx.Response(200, json={"ok": True})
            if request.method == "GET" and request.url.path == "/api/v1/incidents/stream":
                stream_attempts += 1
                # Fail 6 times (> old default 5) and wait until heartbeat 404 self-heal completes.
                if stream_attempts <= 6 or not healed_event.is_set():
                    return httpx.Response(503, text="reconnecting")
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/event-stream"},
                    content=b'id: ev_healed\nevent: verdict.initial\ndata: {"action":"alert"}\n\n',
                )
            return httpx.Response(200, json={"ok": True})

        async with AsyncNovinClient(
            "https://api.novin.uk",
            api_key="nvn_test_heal_key",
            transport=httpx.MockTransport(handler),
        ) as client:
            bridge = AsyncCameraBridge(
                client,
                cameras=[{"camera_id": "cam-1", "name": "Front Gate"}],
                site_id="site-heal",
                integration_id="vms-heal-py",
                heartbeat_ttl_sec=30,
                heartbeat_interval_sec=0.02,
                ui_capabilities={"enabled": True, "max_cameras_on_screen": 4},
                on_verdict=lambda ev: verdicts.append(ev),
                on_error=lambda exc: errors.append(exc),
            )
            # Omit max_reconnects to verify AsyncCameraBridge.run defaults to -1 (unlimited).
            await bridge.run(max_events=1, reconnect_delay_sec=0.005)

    asyncio.run(_run())

    assert register_count == 2
    assert ui_caps_count == 2
    assert heartbeat_count >= 2
    assert stream_attempts >= 7
    assert errors == []
    assert len(verdicts) == 1
    assert verdicts[0].id == "ev_healed"


def test_sites_context_and_ingest_escalation_sync_and_async() -> None:
    seen_requests: list[tuple[str, str, dict | None, str | None]] = []
    site_payload = {
        "site_name": "London Logistics Hub",
        "site_type": "warehouse",
        "timezone": "Europe/London",
        "expected_hours": "Mon-Fri 07:00-19:00",
        "keyholders": [
            {
                "name": "Alex Morgan",
                "phone": "+447700900123",
                "role": "primary_keyholder",
                "priority": 1,
                "channels": ["phone", "sms"],
                "notify_on": ["alert", "review"],
            }
        ],
        "response_policy": {"after_hours_people": "escalate", "talk_down": True},
        "webhook_url": "https://arc-vms.example/webhooks/novin",
    }
    ingest_payload = {
        "brand_id": "acme",
        "site_id": "site/london-01",
        "camera_id": "cam-gate-1",
        "source_system": "arc-vms",
        "integration_id": "arc-connector-01",
        "alarm": {
            "event_type": "perimeter_intrusion",
            "zone": "North Gate",
            "alarm_code": "BA",
            "panel_id": "panel-01",
            "armed_state": "armed",
            "priority": "high",
        },
        "keyholders": [
            {
                "name": "Jamie Patel",
                "phone": "+447700900456",
                "priority": 1,
            }
        ],
        "callback_url": "https://arc-vms.example/callbacks/case-1",
        "deliver_to": ["https://arc-vms.example/hooks/dispatch"],
        "upstream_observations": {"summary": "Person near perimeter fence", "detections": []},
        "hints": {"suspected_threat_class": "intrusion", "operator_confidence_floor": 0.75},
    }
    escalation_obj = {
        "required": True,
        "recommended_action": "escalate_keyholder",
        "callback_url": "https://arc-vms.example/callbacks/case-1",
        "keyholders": [
            {"name": "Jamie Patel", "phone": "+447700900456", "priority": 1},
        ],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        raw_path = request.url.raw_path.decode("ascii")
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        seen_requests.append((request.method, raw_path, body, request.headers.get("x-trace-id")))
        if raw_path == "/api/v1/sites/site%2Flondon-01":
            return httpx.Response(
                200,
                json={
                    "site_id": "site/london-01",
                    "brand_id": "acme",
                    "webhook_verified": True,
                    **site_payload,
                },
            )
        if raw_path == "/api/v1/ingest":
            return httpx.Response(
                200,
                json={
                    "job_id": "job-esc-1",
                    "status": "completed",
                    "response": {"action": "alert", "threat_level": "high"},
                    "escalation": escalation_obj,
                    "reasoning": {"decision_basis": "verified_intrusion"},
                },
            )
        return httpx.Response(200, json={"ok": True})

    with NovinClient(
        "https://api.novin.uk",
        api_key="nvn_test_example_key",
        transport=httpx.MockTransport(handler),
    ) as client:
        upserted = client.sites.upsert(
            "site/london-01",
            site_payload,
            headers={"X-Trace-Id": "trace-sync-put"},
        )
        assert upserted["site_id"] == "site/london-01"
        assert upserted["expected_hours"] == "Mon-Fri 07:00-19:00"
        assert upserted["keyholders"][0]["phone"] == "+447700900123"
        assert upserted["response_policy"]["talk_down"] is True
        assert upserted["webhook_url"] == "https://arc-vms.example/webhooks/novin"

        fetched = client.sites.get("site/london-01", headers={"X-Trace-Id": "trace-sync-get"})
        assert fetched["site_name"] == "London Logistics Hub"

        ingested = client.ingest.submit(ingest_payload)
        assert ingested["escalation"]["required"] is True
        assert ingested["escalation"]["recommended_action"] == "escalate_keyholder"
        assert ingested["escalation"]["keyholders"][0]["name"] == "Jamie Patel"
        assert ingested["reasoning"]["decision_basis"] == "verified_intrusion"

    async def _run_async() -> None:
        async with AsyncNovinClient(
            "https://api.novin.uk",
            api_key="nvn_test_example_key",
            transport=httpx.MockTransport(handler),
        ) as aclient:
            a_upserted = await aclient.sites.upsert(
                "site/london-01",
                site_payload,
                headers={"X-Trace-Id": "trace-async-put"},
            )
            assert a_upserted["webhook_url"] == "https://arc-vms.example/webhooks/novin"
            a_fetched = await aclient.sites.get(
                "site/london-01",
                headers={"X-Trace-Id": "trace-async-get"},
            )
            assert a_fetched["keyholders"][0]["name"] == "Alex Morgan"
            a_ingested = await aclient.ingest.submit(ingest_payload)
            assert a_ingested["escalation"]["recommended_action"] == "escalate_keyholder"

    asyncio.run(_run_async())

    assert ("PUT", "/api/v1/sites/site%2Flondon-01", site_payload, "trace-sync-put") in seen_requests
    assert ("GET", "/api/v1/sites/site%2Flondon-01", None, "trace-sync-get") in seen_requests
    assert ("PUT", "/api/v1/sites/site%2Flondon-01", site_payload, "trace-async-put") in seen_requests
    assert ("GET", "/api/v1/sites/site%2Flondon-01", None, "trace-async-get") in seen_requests
    ingest_calls = [req for req in seen_requests if req[1] == "/api/v1/ingest"]
    assert len(ingest_calls) == 2
    assert ingest_calls[0][2] == ingest_payload

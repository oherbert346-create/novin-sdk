using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Novin.Sdk;
using Xunit;

namespace Novin.Sdk.Tests;

public sealed class NovinSdkTests
{
    private static string LocateConformanceJson()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "spec", "conformance.json");
            if (File.Exists(candidate))
                return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException("Could not locate spec/conformance.json from " + AppContext.BaseDirectory);
    }

    private static JsonDocument LoadConformance() =>
        JsonDocument.Parse(File.ReadAllText(LocateConformanceJson()));

    private sealed record CapturedRequest(
        HttpMethod Method,
        Uri Uri,
        Dictionary<string, string> Headers,
        Dictionary<string, string> ContentHeaders,
        byte[] BodyBytes,
        string BodyText
    );

    private sealed class MockHttpHandler : HttpMessageHandler
    {
        private readonly Func<CapturedRequest, int, CancellationToken, Task<HttpResponseMessage>> _responder;
        private int _count;

        public ConcurrentQueue<CapturedRequest> Requests { get; } = new();

        public MockHttpHandler(Func<CapturedRequest, int, CancellationToken, Task<HttpResponseMessage>> responder)
        {
            _responder = responder;
        }

        public MockHttpHandler(Func<CapturedRequest, int, HttpResponseMessage> responder)
            : this((req, idx, _) => Task.FromResult(responder(req, idx)))
        {
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var bodyBytes = request.Content is not null
                ? await request.Content.ReadAsByteArrayAsync(cancellationToken)
                : Array.Empty<byte>();
            var bodyText = Encoding.UTF8.GetString(bodyBytes);

            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var h in request.Headers)
                headers[h.Key] = string.Join(", ", h.Value);

            var contentHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (request.Content is not null)
            {
                foreach (var h in request.Content.Headers)
                    contentHeaders[h.Key] = string.Join(", ", h.Value);
            }

            var captured = new CapturedRequest(
                request.Method,
                request.RequestUri!,
                headers,
                contentHeaders,
                bodyBytes,
                bodyText);
            Requests.Enqueue(captured);
            var idx = Interlocked.Increment(ref _count);
            return await _responder(captured, idx, cancellationToken);
        }
    }

    private static HttpResponseMessage JsonResponse(HttpStatusCode status, string json) =>
        new(status)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };

    // =========================================================================
    // 1. Conformance Suite (Dynamically Loaded from spec/conformance.json)
    // =========================================================================

    [Fact]
    public void Conformance_AllSigningVectorsMatchExactly()
    {
        using var doc = LoadConformance();
        var vectors = doc.RootElement.GetProperty("signing_vectors");
        var count = 0;

        foreach (var vec in vectors.EnumerateArray())
        {
            count++;
            var id = vec.GetProperty("id").GetString()!;
            var rawBody = Encoding.UTF8.GetBytes(vec.GetProperty("raw_body").GetString()!);
            var secret = vec.GetProperty("secret").GetString()!;
            var prevSecret = vec.GetProperty("previous_secret").GetString()!;
            var eventType = vec.GetProperty("event_type").GetString()!;
            var deliveryId = vec.GetProperty("delivery_id").GetString()!;
            var ts = vec.GetProperty("timestamp").GetInt64();
            var expectedSig = vec.GetProperty("expected_signature_256").GetString()!;
            var expectedTs = vec.GetProperty("expected_timestamp").GetString()!;

            var headers = WebhookSecurity.BuildHeaders(new BuildWebhookHeadersOptions(
                RawBody: rawBody,
                Secret: secret,
                EventType: eventType,
                DeliveryId: deliveryId,
                Timestamp: ts,
                PreviousSecret: string.IsNullOrEmpty(prevSecret) ? null : prevSecret));

            Assert.True(headers.TryGetValue("X-Novin-Signature-256", out var actualSig), id);
            Assert.Equal(expectedSig, actualSig);
            Assert.Equal(expectedTs, headers["X-Novin-Timestamp"]);
            Assert.Equal(eventType, headers["X-Novin-Event"]);
            Assert.Equal(deliveryId, headers["X-Novin-Delivery-Id"]);
        }

        Assert.Equal(2, count);
    }

    [Fact]
    public void Conformance_AllVerificationVectorsPassBothThrowingAndNonThrowing()
    {
        using var doc = LoadConformance();
        var vectors = doc.RootElement.GetProperty("verification_vectors");
        var count = 0;

        foreach (var vec in vectors.EnumerateArray())
        {
            count++;
            var id = vec.GetProperty("id").GetString()!;
            var rawBody = Encoding.UTF8.GetBytes(vec.GetProperty("raw_body").GetString()!);
            var secret = vec.GetProperty("secret").GetString()!;
            var nowTs = vec.GetProperty("now_ts").GetInt64();
            var toleranceSec = vec.GetProperty("tolerance_sec").GetInt32();
            var allowLegacy = vec.GetProperty("allow_legacy").GetBoolean();
            var expectedOk = vec.GetProperty("expected_ok").GetBoolean();

            var headers = new Dictionary<string, string>();
            foreach (var prop in vec.GetProperty("headers").EnumerateObject())
            {
                headers[prop.Name] = prop.Value.GetString()!;
            }

            Func<string, bool>? replayCheck = null;
            if (vec.TryGetProperty("replay_seen_ids", out var seenEl))
            {
                var seen = new HashSet<string>(
                    seenEl.EnumerateArray().Select(e => e.GetString()!),
                    StringComparer.Ordinal);
                replayCheck = deliveryId => !seen.Contains(deliveryId);
            }

            var opts = new VerifyWebhookOptions(
                RawBody: rawBody,
                Headers: headers,
                Secret: secret,
                ToleranceSec: toleranceSec,
                NowTs: nowTs,
                AllowLegacy: allowLegacy,
                ReplayCheck: replayCheck);

            var result = WebhookSecurity.VerifySignature(opts);
            Assert.True(result.Ok == expectedOk, $"Vector {id}: expected Ok={expectedOk}, got Ok={result.Ok} ({result.ErrorCategory}: {result.Message})");

            if (expectedOk)
            {
                Assert.Equal(vec.GetProperty("expected_scheme").GetString(), result.Scheme);
                Assert.Equal(vec.GetProperty("expected_event").GetString(), result.Event);
                Assert.Equal(vec.GetProperty("expected_delivery_id").GetString(), result.DeliveryId);

                var verified = WebhookSecurity.Verify(opts);
                Assert.True(verified.Ok, id);
                Assert.Equal(result.Scheme, verified.Scheme);
            }
            else
            {
                var expectedCategory = vec.GetProperty("expected_error_category").GetString()!;
                Assert.Equal(expectedCategory, result.ErrorCategory);

                var ex = Assert.Throws<WebhookVerificationException>(() => WebhookSecurity.Verify(opts));
                Assert.Equal(expectedCategory, ex.ErrorCategory);
            }
        }

        Assert.Equal(19, count);
    }

    [Fact]
    public async Task Conformance_AllSseVectorsMatchLinesAndAsyncStream()
    {
        using var doc = LoadConformance();
        var vectors = doc.RootElement.GetProperty("sse_vectors");
        var count = 0;

        foreach (var vec in vectors.EnumerateArray())
        {
            count++;
            var lines = vec.GetProperty("raw_lines").EnumerateArray().Select(e => e.GetString()!).ToList();
            var expectedEvents = vec.GetProperty("expected_events").EnumerateArray().ToList();
            var expectedLastId = vec.GetProperty("expected_last_event_id").GetString()!;

            var fromLines = StreamResource.ParseSseLines(lines).ToList();
            Assert.Equal(expectedEvents.Count, fromLines.Count);

            var joined = string.Join("\n", lines) + "\n";
            using var ms = new MemoryStream(Encoding.UTF8.GetBytes(joined));
            var fromStream = new List<SseEvent>();
            await foreach (var ev in StreamResource.ParseSseStreamAsync(ms))
                fromStream.Add(ev);

            Assert.Equal(expectedEvents.Count, fromStream.Count);

            var lastId = string.Empty;
            for (var i = 0; i < expectedEvents.Count; i++)
            {
                var exp = expectedEvents[i];
                var expId = exp.GetProperty("id").GetString()!;
                var expEv = exp.GetProperty("event").GetString()!;
                var expDataRaw = exp.GetProperty("data").GetRawText();

                foreach (var actual in new[] { fromLines[i], fromStream[i] })
                {
                    Assert.Equal(expId, actual.Id);
                    Assert.Equal(expEv, actual.Event);
                    Assert.Equal(
                        JsonSerializer.Serialize(JsonDocument.Parse(expDataRaw).RootElement),
                        JsonSerializer.Serialize(actual.Data));
                }

                if (!string.IsNullOrEmpty(fromStream[i].Id))
                    lastId = fromStream[i].Id;
            }

            Assert.Equal(expectedLastId, lastId);
        }

        Assert.True(count >= 1);
    }

    [Fact]
    public void Conformance_AllUiDirectiveVectorsMatchExactly()
    {
        using var doc = LoadConformance();
        var vectors = doc.RootElement.GetProperty("ui_directive_vectors");
        var count = 0;

        foreach (var vec in vectors.EnumerateArray())
        {
            count++;
            var id = vec.GetProperty("id").GetString()!;
            var action = vec.GetProperty("action").GetString()!;
            var cameras = vec.GetProperty("camera_ids").EnumerateArray().Select(e => e.GetString()!).ToList();
            var expected = vec.GetProperty("expected_valid").GetBoolean();

            Assert.True(
                StreamResource.ValidateUiDirective(action, cameras) == expected,
                $"UI vector {id} mismatch");
            Assert.True(
                WebhookSecurity.ValidateUiDirective(action, cameras) == expected,
                $"WebhookSecurity UI vector {id} mismatch");
        }

        Assert.Equal(5, count);
        // Non-open_cameras allowed actions permit 0..4 cameras.
        Assert.True(StreamResource.ValidateUiDirective("show_suggestion", Array.Empty<string>()));
        Assert.True(StreamResource.ValidateUiDirective("open_investigation_panel", new[] { "cam-1" }));
        Assert.False(StreamResource.ValidateUiDirective("highlight_evidence", new[] { "c1", "c2", "c3", "c4", "c5" }));
    }

    [Fact]
    public async Task Conformance_AllToolBridgeVectorsUploadWithoutAuthAndPostExpectedResultPath()
    {
        using var doc = LoadConformance();
        var vectors = doc.RootElement.GetProperty("tool_bridge_vectors");
        var count = 0;

        foreach (var vec in vectors.EnumerateArray())
        {
            count++;
            var reqJson = vec.GetProperty("request").GetRawText();
            var expectedPath = vec.GetProperty("expected_result_path").GetString()!;
            var toolReq = JsonSerializer.Deserialize<ToolRequestPayload>(reqJson, NovinTransport.JsonOptions)!;

            var handler = new MockHttpHandler((req, _) =>
            {
                if (req.Method == HttpMethod.Put)
                {
                    Assert.False(req.Headers.ContainsKey("Authorization"), "External presigned PUT MUST NOT include Authorization header");
                    Assert.Equal("image/jpeg", req.ContentHeaders["Content-Type"]);
                    return new HttpResponseMessage(HttpStatusCode.OK);
                }
                Assert.Equal(HttpMethod.Post, req.Method);
                Assert.Equal(expectedPath, req.Uri.AbsolutePath);
                Assert.Equal("Bearer nvn_test_secret", req.Headers["Authorization"]);
                return JsonResponse(HttpStatusCode.OK, $"{{\"ok\":true,\"accepted\":true,\"call_id\":\"{toolReq.CallId}\",\"status\":\"ok\"}}");
            });

            using var client = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_test_secret"), handler);
            using var bridge = new NovinCameraBridge(
                client,
                new CameraBridgeOptions(
                    SiteId: toolReq.SiteId ?? "site-alpha",
                    Cameras: new[] { new CameraMetadata(toolReq.CameraId ?? "cam-north", Name: "North Gate") })
                {
                    OnCaptureStillAsync = (r, _) => Task.FromResult(new ToolCaptureResult(new byte[] { 0xFF, 0xD8, 0xFF, 0xD9 }, "image/jpeg"))
                });

            await bridge.HandleToolRequestAsync(toolReq);

            var reqs = handler.Requests.ToArray();
            Assert.Equal(2, reqs.Length);
            Assert.Equal(HttpMethod.Put, reqs[0].Method);
            Assert.Equal(toolReq.UploadUrl, reqs[0].Uri.AbsoluteUri);
            Assert.Equal(HttpMethod.Post, reqs[1].Method);
            Assert.Equal(expectedPath, reqs[1].Uri.AbsolutePath);
            using var posted = JsonDocument.Parse(reqs[1].BodyText);
            Assert.Equal("ok", posted.RootElement.GetProperty("status").GetString());
            Assert.Equal(toolReq.MediaRef, posted.RootElement.GetProperty("media_ref").GetString());
        }

        Assert.True(count >= 1);
    }

    // =========================================================================
    // 2. All 15 Public Operations & Namespaced Resources
    // =========================================================================

    [Fact]
    public async Task All15Operations_RouteCorrectlyWithQueryParamsEncodingAndDtos()
    {
        var handler = new MockHttpHandler((req, _) =>
        {
            var path = req.Uri.AbsolutePath;
            return (req.Method.Method, path) switch
            {
                ("GET", "/health") => JsonResponse(HttpStatusCode.OK, "{\"status\":\"ok\",\"service\":\"novin\",\"version\":\"1.0.0\"}"),
                ("POST", "/api/v1/media/upload-url") => JsonResponse(HttpStatusCode.OK, "{\"media_ref\":\"mref_1\",\"upload_url\":\"https://storage.example/u/1\",\"method\":\"PUT\",\"headers\":{\"x-amz-acl\":\"private\"},\"content_type\":\"image/jpeg\",\"max_bytes\":10485760,\"expires_at\":\"2026-12-02T01:00:00Z\",\"data_region\":\"eu\"}"),
                ("PUT", "/u/1") => new HttpResponseMessage(HttpStatusCode.OK),
                ("POST", "/api/v1/ingest") => JsonResponse(HttpStatusCode.Accepted, "{\"status\":\"pending\",\"job_id\":\"job_123\",\"event_id\":\"evt_123\",\"external_ref\":\"ext-1\",\"poll_url\":\"/api/v1/ingest/job_123\"}"),
                ("GET", "/api/v1/ingest/job%2F123") => JsonResponse(HttpStatusCode.OK, "{\"status\":\"completed\",\"job_id\":\"job/123\",\"event_id\":\"evt_123\",\"brand_id\":\"acme\",\"site_id\":\"site-1\",\"camera_id\":\"cam-1\"}"),
                ("GET", "/api/v1/incidents") => JsonResponse(HttpStatusCode.OK, "{\"incidents\":[{\"job_id\":\"job_123\",\"status\":\"completed\"}],\"next_cursor\":\"2026-12-01T00:00:00Z\"}"),
                ("GET", "/api/v1/incidents/job_123") => JsonResponse(HttpStatusCode.OK, "{\"job_id\":\"job_123\",\"status\":\"completed\"}"),
                ("GET", "/api/v1/incidents/evt_123/updates") => JsonResponse(HttpStatusCode.OK, "{\"event_id\":\"evt_123\",\"identifier\":\"evt_123\",\"latest_seq\":5,\"updates\":[]}"),
                ("POST", "/api/v1/incidents/inc_123/steer") => JsonResponse(HttpStatusCode.Accepted, "{\"accepted\":true,\"incident_id\":\"inc_123\",\"message_id\":\"msg_1\",\"sequence\":1,\"delivered\":\"live\",\"camera_ids\":[\"cam-1\",\"cam-2\"]}"),
                ("GET", "/api/v1/incidents/stream") => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("event: ready\ndata: {\"brand_id\":\"acme\"}\n\n", Encoding.UTF8, "text/event-stream")
                },
                ("GET", "/api/v1/integrations/capabilities") => JsonResponse(HttpStatusCode.OK, "{\"allowed_actions\":[\"open_cameras\"],\"capabilities\":{\"enabled\":true}}"),
                ("PUT", "/api/v1/integrations/capabilities") => JsonResponse(HttpStatusCode.OK, "{\"allowed_actions\":[\"open_cameras\"],\"capabilities\":{\"enabled\":true}}"),
                ("GET", "/api/v1/integrations/provider") => JsonResponse(HttpStatusCode.OK, "{\"brand_id\":\"acme\",\"count\":1,\"providers\":[]}"),
                ("PUT", "/api/v1/integrations/provider") => JsonResponse(HttpStatusCode.OK, "{\"provider\":{\"site_id\":\"site-1\"},\"supported_tools\":[\"camera.still\"]}"),
                ("POST", "/api/v1/integrations/provider/heartbeat") => JsonResponse(HttpStatusCode.OK, "{\"ok\":true,\"provider\":{\"site_id\":\"site-1\"}}"),
                ("POST", "/api/v1/integrations/tool-results/tc_99") => JsonResponse(HttpStatusCode.OK, "{\"ok\":true,\"accepted\":true,\"call_id\":\"tc_99\",\"status\":\"ok\"}"),
                _ => throw new InvalidOperationException($"Unexpected request: {req.Method} {req.Uri}")
            };
        });

        using var client = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_live_key"), handler);

        // 1. Health
        var health = await client.HealthAsync();
        Assert.Equal("ok", health.Status);
        Assert.Equal("1.0.0", health.Version);

        // 2. Upload URL + Bytes (zero auth leak on PUT)
        var intent = await client.UploadMediaBytesAsync(new byte[] { 1, 2, 3, 4 }, "image/jpeg", "eu", 300, "idem-upload");
        Assert.Equal("mref_1", intent.MediaRef);

        // 3. Ingest
        var ingest = await client.IngestEventAsync(new IngestEventRequest(
            BrandId: "acme",
            Site: new SitePlacement("site-1", "cam-1", "north", "HQ"),
            Identity: new IdentityEnvelope("suid-1", "cuid-1", "vs-1", "vc-1", "conn-1"),
            ExternalRef: "ext-1",
            MediaRefs: new[] { "mref_1" },
            HeadlessMode: true,
            SourceSystem: "milestone",
            IntegrationId: "int-1",
            Context: new Dictionary<string, object?> { ["trigger_type"] = "motion" }),
            idempotencyKey: "idem-ingest");
        Assert.Equal("job_123", ingest.JobId);

        // 4. Get Ingest Job (URL-encoded segment)
        var job = await client.GetIngestJobAsync("job/123");
        Assert.Equal("completed", job.Status);

        // 5. List Incidents (all 10 query params)
        var listed = await client.ListIncidentsAsync(new ListIncidentsQuery(
            BrandId: "acme",
            Limit: 25,
            SiteId: "site-1",
            CameraId: "cam-1",
            Cursor: "2026-12-02T00:00:00Z",
            Action: "alert",
            ExternalRef: "ext-1",
            Status: "completed",
            Since: "2026-12-01T00:00:00Z",
            Until: "2026-12-02T00:00:00Z"));
        Assert.Equal(JsonValueKind.Array, listed.GetProperty("incidents").ValueKind);

        // 6. Get Incident (with wait_ms)
        var inc = await client.GetIncidentAsync("job_123", waitMs: 2500);
        Assert.Equal("job_123", inc.GetProperty("job_id").GetString());

        // 7. Get Incident Updates
        var updates = await client.GetIncidentUpdatesAsync("evt_123", new IncidentUpdatesQuery(SinceSeq: 3, Limit: 100, WaitMs: 1500));
        Assert.Equal(5, updates.GetProperty("latest_seq").GetInt32());

        // 8. Steer Incident
        var steer = await client.SteerIncidentAsync("inc_123", new SteerIncidentRequest("Check rear door", "op-1", new[] { "cam-1", "cam-2" }), "idem-steer");
        Assert.True(steer.Accepted);
        Assert.Equal("live", steer.Delivered);

        // 9. Stream Open
        using (var streamResp = await client.OpenIncidentStreamAsync(new StreamSubscribeOptions(
            LastEventId: "ev_1",
            SiteId: "site-1",
            IntegrationId: "int-1",
            Events: new[] { "verdict.initial", "ui.directive" },
            MaxEvents: 10,
            KeepaliveSec: 5.5)))
        {
            Assert.Equal(HttpStatusCode.OK, streamResp.StatusCode);
        }

        // 10 & 11. UI Capabilities GET + PUT
        var caps = await client.GetUiCapabilitiesAsync("int-1");
        Assert.Equal(JsonValueKind.Array, caps.GetProperty("allowed_actions").ValueKind);
        var setCaps = await client.SetUiCapabilitiesAsync(new UiCapabilitiesRequest("int-1", true, new[] { "open_cameras" }, 4, false));
        Assert.True(setCaps.GetProperty("capabilities").GetProperty("enabled").GetBoolean());

        // 12, 13, 14, 15. Provider GET, PUT, Heartbeat, Tool Result
        var prov = await client.GetProviderAsync("site-1");
        Assert.Equal(1, prov.GetProperty("count").GetInt32());
        await client.RegisterProviderAsync(new RegisterProviderRequest(
            SiteId: "site-1",
            IntegrationId: "int-1",
            Capabilities: new[] { "camera.still" },
            Cameras: new[] { new CameraMetadata("cam-1", "Gate", "site-1", "north", true, false, new[] { "camera.still" }, "online") }));
        await client.HeartbeatProviderAsync(new ProviderHeartbeatRequest("site-1", "int-1"), "idem-hb");
        await client.SubmitToolResultAsync("tc_99", new SubmitToolResultRequest("ok", MediaRef: "mref_1"), "idem-tr");

        var reqs = handler.Requests.ToArray();
        // Verify /health did not send Authorization
        Assert.False(reqs[0].Headers.ContainsKey("Authorization"));
        // Verify external PUT did not send Authorization
        Assert.Equal(HttpMethod.Put, reqs[2].Method);
        Assert.False(reqs[2].Headers.ContainsKey("Authorization"));
        Assert.Equal("private", reqs[2].Headers["x-amz-acl"]);
        // Verify all 10 query params on /api/v1/incidents
        var listUri = reqs[5].Uri.Query;
        Assert.Contains("brand_id=acme", listUri);
        Assert.Contains("limit=25", listUri);
        Assert.Contains("site_id=site-1", listUri);
        Assert.Contains("camera_id=cam-1", listUri);
        Assert.Contains("cursor=", listUri);
        Assert.Contains("action=alert", listUri);
        Assert.Contains("external_ref=ext-1", listUri);
        Assert.Contains("status=completed", listUri);
        Assert.Contains("since=", listUri);
        Assert.Contains("until=", listUri);
        // Verify wait_ms on GET /api/v1/incidents/{job_id}
        Assert.Contains("wait_ms=2500", reqs[6].Uri.Query);
        // Verify query params on /updates
        Assert.Contains("since_seq=3", reqs[7].Uri.Query);
        Assert.Contains("limit=100", reqs[7].Uri.Query);
        Assert.Contains("wait_ms=1500", reqs[7].Uri.Query);
        // Verify SSE query params and Last-Event-ID
        var sseReq = reqs[9];
        Assert.Equal("ev_1", sseReq.Headers["Last-Event-ID"]);
        Assert.Contains("site_id=site-1", sseReq.Uri.Query);
        Assert.Contains("integration_id=int-1", sseReq.Uri.Query);
        Assert.Contains("events=verdict.initial%2Cui.directive", sseReq.Uri.Query);
        Assert.Contains("max_events=10", sseReq.Uri.Query);
        Assert.Contains("keepalive_sec=5.5", sseReq.Uri.Query);
        // Verify provider & capabilities query params
        Assert.Contains("integration_id=int-1", reqs[10].Uri.Query);
        Assert.Contains("site_id=site-1", reqs[12].Uri.Query);
    }

    [Fact]
    public async Task SitesUpsertGetAndIngestAlarmEscalationRoundTrip()
    {
        var handler = new MockHttpHandler((req, _) =>
        {
            var path = req.Uri.AbsolutePath;
            return (req.Method.Method, path) switch
            {
                ("PUT", "/api/v1/sites/site%2Fwest") => JsonResponse(
                    HttpStatusCode.OK,
                    """
                    {
                      "site_id": "site/west",
                      "brand_id": "acme",
                      "site_name": "London Logistics Hub",
                      "site_type": "warehouse",
                      "expected_hours": "Mon-Fri 07:00-19:00",
                      "timezone": "Europe/London",
                      "brief": "Loading bay locked after 19:00.",
                      "cameras": ["cam-gate-1", "cam-yard-2"],
                      "site_policies": ["No foot traffic in yard after 20:00"],
                      "critical_assets": ["Copper store"],
                      "restricted_zones": ["Loading bay"],
                      "high_value_zones": ["Main vault"],
                      "known_benign_patterns": ["Waste truck Tuesdays 03:00-03:30"],
                      "authorized_contractors": [{"name": "Sam Patel", "company": "NorthGrid HVAC"}],
                      "keyholders": [
                        {
                          "name": "Alex Morgan",
                          "phone": "+447700900123",
                          "role": "primary_keyholder",
                          "priority": 1,
                          "notify_on": ["alert", "review"],
                          "channels": ["phone", "sms"],
                          "email": "alex@acme.example",
                          "notes": "Confirm site passphrase"
                        }
                      ],
                      "response_policy": {"after_hours_people": "escalate", "loiter_minutes": 3},
                      "temporary_notes": ["Scaffolding on north wall until Friday"],
                      "webhook_url": "https://arc.acme.example/novin/cases",
                      "webhook_verified": true,
                      "destinations": [{"url": "https://arc.acme.example/novin/cases", "kind": "json", "live": true}],
                      "needs_context": false,
                      "updated_at": "2026-12-02T18:00:00Z"
                    }
                    """),
                ("GET", "/api/v1/sites/site%2Fwest") => JsonResponse(
                    HttpStatusCode.OK,
                    """
                    {
                      "site_id": "site/west",
                      "brand_id": "acme",
                      "site_name": "London Logistics Hub",
                      "expected_hours": "Mon-Fri 07:00-19:00",
                      "keyholders": [
                        {
                          "name": "Alex Morgan",
                          "phone": "+447700900123",
                          "role": "primary_keyholder",
                          "priority": 1,
                          "notify_on": ["alert"],
                          "channels": ["phone"]
                        }
                      ],
                      "response_policy": {"after_hours_people": "escalate"},
                      "webhook_url": "https://arc.acme.example/novin/cases",
                      "webhook_verified": true,
                      "needs_context": false
                    }
                    """),
                ("POST", "/api/v1/ingest") => JsonResponse(
                    HttpStatusCode.OK,
                    """
                    {
                      "status": "completed",
                      "job_id": "job_alarm_1",
                      "event_id": "evt_alarm_1",
                      "brand_id": "acme",
                      "site_id": "site/west",
                      "camera_id": "cam-gate-1",
                      "response": {"action": "alert", "threat_level": "high", "confidence": 0.94, "summary": "Forced entry at loading bay"},
                      "reasoning": {"decision_basis": "after_hours_intrusion", "explanation": "Person crossed locked perimeter gate after 19:00."},
                      "escalation": {
                        "required": true,
                        "recommended_action": "escalate_keyholder",
                        "callback_url": "https://arc.acme.example/callbacks/evt-alarm-1",
                        "keyholders": [
                          {
                            "name": "Alex Morgan",
                            "phone": "+447700900123",
                            "role": "primary_keyholder",
                            "priority": 1,
                            "notify_on": ["alert", "review"],
                            "channels": ["phone", "sms"]
                          }
                        ]
                      }
                    }
                    """),
                _ => throw new InvalidOperationException($"Unexpected request: {req.Method} {req.Uri}")
            };
        });

        using var client = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_test_site_key"), handler);

        var keyholder = new KeyholderContact(
            Name: "Alex Morgan",
            Phone: "+447700900123",
            Role: "primary_keyholder",
            Priority: 1,
            NotifyOn: new[] { "alert", "review" },
            Channels: new[] { "phone", "sms" },
            Email: "alex@acme.example",
            Notes: "Confirm site passphrase");

        var upserted = await client.Sites.UpsertAsync(
            "site/west",
            new SiteContextRequest(
                SiteName: "London Logistics Hub",
                SiteType: "warehouse",
                ExpectedHours: "Mon-Fri 07:00-19:00",
                Timezone: "Europe/London",
                Brief: "Loading bay locked after 19:00.",
                Cameras: new[] { "cam-gate-1", "cam-yard-2" },
                SitePolicies: new[] { "No foot traffic in yard after 20:00" },
                CriticalAssets: new[] { "Copper store" },
                RestrictedZones: new[] { "Loading bay" },
                HighValueZones: new[] { "Main vault" },
                KnownBenignPatterns: new[] { "Waste truck Tuesdays 03:00-03:30" },
                AuthorizedContractors: new IReadOnlyDictionary<string, object?>[]
                {
                    new Dictionary<string, object?> { ["name"] = "Sam Patel", ["company"] = "NorthGrid HVAC" }
                },
                Keyholders: new[] { keyholder },
                ResponsePolicy: new Dictionary<string, object?> { ["after_hours_people"] = "escalate", ["loiter_minutes"] = 3 },
                TemporaryNotes: new[] { "Scaffolding on north wall until Friday" },
                WebhookUrl: "https://arc.acme.example/novin/cases",
                Destinations: new[]
                {
                    new SiteDestination(
                        Url: "https://arc.acme.example/novin/cases",
                        Kind: "json",
                        AuthHeader: "Authorization",
                        AuthValue: "Bearer dest-token",
                        Live: true)
                }),
            idempotencyKey: "idem-site-upsert");

        Assert.Equal("site/west", upserted.SiteId);
        Assert.Equal("London Logistics Hub", upserted.SiteName);
        Assert.Equal("Mon-Fri 07:00-19:00", upserted.ExpectedHours);
        Assert.Equal("https://arc.acme.example/novin/cases", upserted.WebhookUrl);
        Assert.True(upserted.WebhookVerified);
        Assert.NotNull(upserted.Keyholders);
        Assert.Single(upserted.Keyholders!);
        Assert.Equal("Alex Morgan", upserted.Keyholders![0].Name);
        Assert.Equal("+447700900123", upserted.Keyholders![0].Phone);
        Assert.NotNull(upserted.ResponsePolicy);
        Assert.Equal("escalate", upserted.ResponsePolicy!["after_hours_people"].GetString());

        var fetched = await client.Sites.GetAsync("site/west");
        Assert.Equal("site/west", fetched.SiteId);
        Assert.Equal("Mon-Fri 07:00-19:00", fetched.ExpectedHours);
        Assert.Equal("https://arc.acme.example/novin/cases", fetched.WebhookUrl);
        Assert.NotNull(fetched.Keyholders);
        Assert.Equal("+447700900123", fetched.Keyholders![0].Phone);

        var ingest = await client.Ingest.SubmitAsync(new IngestEventRequest(
            BrandId: "acme",
            Site: new SitePlacement("site/west", "cam-gate-1", "loading-bay", "London Logistics Hub"),
            ExternalRef: "arc-alarm-42",
            MediaRefs: new[] { "mref_1" },
            SourceSystem: "arc-vms",
            IntegrationId: "arc-connector-01",
            Alarm: new AlarmContext(
                AlarmCode: "BA",
                EventType: "perimeter_intrusion",
                Zone: "Loading Bay West",
                PanelId: "panel-01",
                ArmedState: "armed",
                Priority: "high",
                TriggeredAt: "2026-12-02T22:15:00Z"),
            Keyholders: new[] { keyholder },
            CallbackUrl: "https://arc.acme.example/callbacks/evt-alarm-1",
            DeliverTo: new[] { "https://arc.acme.example/backup-sink" },
            UpstreamObservations: new Dictionary<string, object?>
            {
                ["summary"] = "Person detected near roller door",
                ["upstream_verdict"] = "motion_person"
            },
            Hints: new Dictionary<string, object?>
            {
                ["suspected_threat_class"] = "intrusion",
                ["operator_confidence_floor"] = 0.75
            }));

        Assert.Equal("completed", ingest.Status);
        Assert.NotNull(ingest.Escalation);
        Assert.True(ingest.Escalation!.Required);
        Assert.Equal("escalate_keyholder", ingest.Escalation.RecommendedAction);
        Assert.Equal("https://arc.acme.example/callbacks/evt-alarm-1", ingest.Escalation.CallbackUrl);
        Assert.NotNull(ingest.Escalation.Keyholders);
        Assert.Single(ingest.Escalation.Keyholders!);
        Assert.Equal("Alex Morgan", ingest.Escalation.Keyholders![0].Name);
        Assert.Equal("+447700900123", ingest.Escalation.Keyholders![0].Phone);
        Assert.True(ingest.Reasoning.HasValue);
        Assert.Equal("after_hours_intrusion", ingest.Reasoning!.Value.GetProperty("decision_basis").GetString());

        var reqs = handler.Requests.ToArray();
        Assert.Equal(3, reqs.Length);
        Assert.Equal("idem-site-upsert", reqs[0].Headers["Idempotency-Key"]);
        using var putDoc = JsonDocument.Parse(reqs[0].BodyText);
        Assert.Equal("Mon-Fri 07:00-19:00", putDoc.RootElement.GetProperty("expected_hours").GetString());
        Assert.Equal("https://arc.acme.example/novin/cases", putDoc.RootElement.GetProperty("webhook_url").GetString());
        Assert.Equal("Alex Morgan", putDoc.RootElement.GetProperty("keyholders")[0].GetProperty("name").GetString());
        Assert.Equal("escalate", putDoc.RootElement.GetProperty("response_policy").GetProperty("after_hours_people").GetString());

        using var postDoc = JsonDocument.Parse(reqs[2].BodyText);
        Assert.Equal("BA", postDoc.RootElement.GetProperty("alarm").GetProperty("alarm_code").GetString());
        Assert.Equal("https://arc.acme.example/callbacks/evt-alarm-1", postDoc.RootElement.GetProperty("callback_url").GetString());
        Assert.Equal("https://arc.acme.example/backup-sink", postDoc.RootElement.GetProperty("deliver_to")[0].GetString());
        Assert.Equal("Alex Morgan", postDoc.RootElement.GetProperty("keyholders")[0].GetProperty("name").GetString());
        Assert.Equal("intrusion", postDoc.RootElement.GetProperty("hints").GetProperty("suspected_threat_class").GetString());
        Assert.Equal("motion_person", postDoc.RootElement.GetProperty("upstream_observations").GetProperty("upstream_verdict").GetString());
    }

    // =========================================================================
    // 3. Transport Hardening: Retries, Idempotency, Redirects, HTTPS, Errors
    // =========================================================================

    [Fact]
    public async Task Transport_RetriesTransientErrorsAndPreservesStableIdempotencyKey()
    {
        var seenKeys = new List<string>();
        var handler = new MockHttpHandler((req, attempt) =>
        {
            seenKeys.Add(req.Headers["Idempotency-Key"]);
            if (attempt == 1)
            {
                var r = JsonResponse(HttpStatusCode.TooManyRequests, "{\"detail\":\"rate limited\"}");
                r.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromMilliseconds(20));
                return r;
            }
            if (attempt == 2)
            {
                var r = JsonResponse(HttpStatusCode.ServiceUnavailable, "{\"detail\":\"temporarily unavailable\"}");
                r.Headers.RetryAfter = new RetryConditionHeaderValue(DateTimeOffset.UtcNow.AddMilliseconds(30));
                return r;
            }
            return JsonResponse(HttpStatusCode.Accepted, "{\"status\":\"pending\",\"job_id\":\"job_retry_ok\"}");
        });

        using var client = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_test_k", MaxRetries: 3), handler);
        var res = await client.IngestEventAsync(new IngestEventRequest("acme"));
        Assert.Equal("job_retry_ok", res.JobId);
        Assert.Equal(3, seenKeys.Count);
        Assert.True(Guid.TryParse(seenKeys[0], out _));
        Assert.Equal(seenKeys[0], seenKeys[1]);
        Assert.Equal(seenKeys[1], seenKeys[2]);
    }

    [Fact]
    public async Task Transport_RetriesPerAttemptTimeoutAndHttpRequestException()
    {
        var seenKeys = new List<string>();
        var handler = new MockHttpHandler(async (req, attempt, ct) =>
        {
            seenKeys.Add(req.Headers["Idempotency-Key"]);
            if (attempt == 1)
            {
                await Task.Delay(TimeSpan.FromSeconds(5), ct);
            }
            if (attempt == 2)
            {
                throw new HttpRequestException("simulated socket reset");
            }
            return JsonResponse(HttpStatusCode.Accepted, "{\"status\":\"pending\",\"job_id\":\"job_after_timeout\"}");
        });

        using var client = new NovinClient(
            new NovinClientOptions("https://api.novin.example", "nvn_test_k", Timeout: TimeSpan.FromMilliseconds(80), MaxRetries: 2),
            handler);
        var res = await client.IngestEventAsync(new IngestEventRequest("acme"), idempotencyKey: "caller-key-1");
        Assert.Equal("job_after_timeout", res.JobId);
        Assert.Equal(new[] { "caller-key-1", "caller-key-1", "caller-key-1" }, seenKeys);
    }

    [Fact]
    public void Transport_RetryAfterCapsAtFiveSecondsForDeltaAndHttpDate()
    {
        using var deltaResp = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
        deltaResp.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(120));
        Assert.Equal(TimeSpan.FromSeconds(5), NovinTransport.ComputeRetryDelay(deltaResp, 0));

        using var dateResp = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
        dateResp.Headers.RetryAfter = new RetryConditionHeaderValue(DateTimeOffset.UtcNow.AddMinutes(10));
        Assert.Equal(TimeSpan.FromSeconds(5), NovinTransport.ComputeRetryDelay(dateResp, 0));
    }

    [Fact]
    public async Task Transport_BlocksRedirectsOnRestSseAndPresignedPut()
    {
        var handler = new MockHttpHandler((_, _) =>
        {
            var resp = new HttpResponseMessage(HttpStatusCode.TemporaryRedirect);
            resp.Headers.Location = new Uri("https://evil.example/steal");
            return resp;
        });

        using var client = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_live_secret"), handler);

        var restEx = await Assert.ThrowsAsync<NovinApiException>(() => client.HealthAsync());
        Assert.Equal(307, restEx.StatusCode);
        Assert.Equal("redirect_blocked", restEx.ErrorCode);

        var sseEx = await Assert.ThrowsAsync<NovinApiException>(() => client.OpenIncidentStreamAsync());
        Assert.Equal(307, sseEx.StatusCode);
        Assert.Equal("redirect_blocked", sseEx.ErrorCode);

        var putEx = await Assert.ThrowsAsync<NovinApiException>(() =>
            client.Media.PutPresignedBytesAsync("https://storage.example/obj", new byte[] { 1, 2 }, "image/jpeg"));
        Assert.Equal(307, putEx.StatusCode);
        Assert.Equal("redirect_blocked", putEx.ErrorCode);
    }

    [Fact]
    public async Task Transport_EnforcesHttpsNoProtocolRelativeNoCredentialsAndRelativeUploadAuthOnly()
    {
        Assert.Throws<ArgumentException>(() => new NovinClient(new NovinClientOptions("http://api.novin.example")));
        Assert.Throws<ArgumentException>(() => new NovinClient(new NovinClientOptions("//api.novin.example")));
        Assert.Throws<ArgumentException>(() => new NovinClient(new NovinClientOptions("https://user:pass@api.novin.example")));
        Assert.Throws<ArgumentException>(() => new NovinClient(new NovinClientOptions("ftp://api.novin.example")));

        // AllowInsecureHttp permits http://
        var handler = new MockHttpHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK));
        using var strictClient = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_secret"), handler);

        // Presigned URL security checks
        await Assert.ThrowsAsync<ArgumentException>(() =>
            strictClient.Media.PutPresignedBytesAsync("http://storage.example/a", new byte[] { 1 }, "image/jpeg"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            strictClient.Media.PutPresignedBytesAsync("//storage.example/a", new byte[] { 1 }, "image/jpeg"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            strictClient.Media.PutPresignedBytesAsync("https://u:p@storage.example/a", new byte[] { 1 }, "image/jpeg"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            strictClient.Media.PutPresignedBytesAsync("/api/v1/other/path", new byte[] { 1 }, "image/jpeg"));

        // External https:// presigned PUT sends ZERO Authorization (even if caller smuggles one in headers)
        await strictClient.Media.PutPresignedBytesAsync(
            "https://storage.example/bucket/obj.jpg",
            new byte[] { 1, 2, 3 },
            "image/jpeg",
            new Dictionary<string, string> { ["Authorization"] = "Bearer smuggled" });

        // Relative dev/test /api/v1/media/uploads/... path DOES attach Authorization
        await strictClient.Media.PutPresignedBytesAsync(
            "/api/v1/media/uploads/dev_123",
            new byte[] { 4, 5, 6 },
            "image/jpeg");

        var reqs = handler.Requests.ToArray();
        Assert.Equal(2, reqs.Length);
        Assert.False(reqs[0].Headers.ContainsKey("Authorization"));
        Assert.Equal("Bearer nvn_secret", reqs[1].Headers["Authorization"]);
        Assert.Equal("https://api.novin.example/api/v1/media/uploads/dev_123", reqs[1].Uri.AbsoluteUri);
    }

    [Fact]
    public async Task Transport_SanitizesBearerTokensCollapsesWhitespaceAndExtractsRfc7807AndValidation422()
    {
        var handler = new MockHttpHandler((req, _) =>
        {
            if (req.Uri.AbsolutePath.Contains("rfc"))
            {
                var r = JsonResponse(
                    HttpStatusCode.Unauthorized,
                    "{\"detail\":\"Invalid token Bearer nvn_live_supersecret123\\r\\n\\tplease re-auth\",\"error_code\":\"invalid_api_key\"}");
                r.Headers.TryAddWithoutValidation("X-Request-ID", "req_abc_1");
                return r;
            }
            return JsonResponse(
                HttpStatusCode.UnprocessableEntity,
                "{\"detail\":[{\"loc\":[\"body\",\"message\"],\"msg\":\"Field required\",\"type\":\"missing\"},{\"loc\":[\"body\",\"camera_ids\"],\"msg\":\"List should have at most 4 items\",\"type\":\"too_long\"}]}");
        });

        using var client = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_live_supersecret123"), handler);

        var ex1 = await Assert.ThrowsAsync<NovinApiException>(() => client.GetIngestJobAsync("rfc"));
        Assert.Equal(401, ex1.StatusCode);
        Assert.Equal("invalid_api_key", ex1.ErrorCode);
        Assert.Equal("req_abc_1", ex1.RequestId);
        Assert.DoesNotContain("nvn_live_supersecret123", ex1.Message);
        Assert.Contains("Bearer [REDACTED]", ex1.Message);
        Assert.DoesNotContain("\r", ex1.Message);
        Assert.DoesNotContain("\n", ex1.Message);
        Assert.DoesNotContain("\t", ex1.Message);

        var ex2 = await Assert.ThrowsAsync<NovinApiException>(() => client.GetIngestJobAsync("val422"));
        Assert.Equal(422, ex2.StatusCode);
        Assert.Equal("validation_error", ex2.ErrorCode);
        Assert.Contains("body.message: Field required", ex2.Message);
        Assert.Contains("body.camera_ids: List should have at most 4 items", ex2.Message);
    }

    [Fact]
    public void Transport_EncodeSegmentRejectsBlankAndEscapesSpecialChars()
    {
        Assert.Throws<ArgumentException>(() => NovinTransport.EncodeSegment("", "jobId"));
        Assert.Throws<ArgumentException>(() => NovinTransport.EncodeSegment("   ", "jobId"));
        Assert.Equal("inc%2F1%202%3Fa%3Db", NovinTransport.EncodeSegment("inc/1 2?a=b", "incidentId"));
    }

    // =========================================================================
    // 4. SSE Streaming: EOF Flush, Last-Event-ID Resume, Fail-Fast, Unlimited
    // =========================================================================

    [Fact]
    public async Task Sse_FlushesEofFrameWithoutTrailingNewlineAndResumesWithLastEventId()
    {
        var seenLastIds = new List<string>();
        var handler = new MockHttpHandler((req, attempt) =>
        {
            seenLastIds.Add(req.Headers.TryGetValue("Last-Event-ID", out var lid) ? lid : "");
            if (attempt == 1)
            {
                // Intentionally NO trailing blank line / newline on EOF
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        "id: ev_1\nevent: verdict.initial\ndata: {\"action\":\"review\"}",
                        Encoding.UTF8,
                        "text/event-stream")
                };
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    "id: ev_2\nevent: verdict.updated\ndata: {\"action\":\"alert\"}\n\n",
                    Encoding.UTF8,
                    "text/event-stream")
            };
        });

        using var client = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_test_k"), handler);
        var received = new List<SseEvent>();
        await foreach (var ev in client.Stream.SubscribeAsync(new StreamSubscribeOptions(
            Reconnect: true,
            MaxReconnects: 1,
            ReconnectDelay: TimeSpan.FromMilliseconds(10))))
        {
            received.Add(ev);
        }

        Assert.Equal(2, received.Count);
        Assert.Equal("ev_1", received[0].Id);
        Assert.Equal("verdict.initial", received[0].Event);
        Assert.Equal("ev_2", received[1].Id);
        Assert.Equal("verdict.updated", received[1].Event);
        Assert.Equal(new[] { "", "ev_1" }, seenLastIds);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.UnprocessableEntity)]
    public async Task Sse_FailsFastWithoutReconnectOnNonRetryable4xx(HttpStatusCode status)
    {
        var attempts = 0;
        var handler = new MockHttpHandler((_, _) =>
        {
            attempts++;
            return JsonResponse(status, "{\"detail\":\"fatal auth/config error\"}");
        });

        using var client = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_bad"), handler);
        var ex = await Assert.ThrowsAsync<NovinApiException>(async () =>
        {
            await foreach (var _ in client.Stream.SubscribeAsync(new StreamSubscribeOptions(
                Reconnect: true,
                MaxReconnects: 5,
                ReconnectDelay: TimeSpan.FromMilliseconds(5))))
            {
            }
        });

        Assert.Equal((int)status, ex.StatusCode);
        Assert.Equal(1, attempts);
    }

    [Fact]
    public async Task Sse_SupportsUnlimitedReconnectsWhenMaxReconnectsNegative()
    {
        var attempts = 0;
        var handler = new MockHttpHandler((_, _) =>
        {
            attempts++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    $"id: ev_{attempts}\nevent: verdict.updated\ndata: {{\"n\":{attempts}}}\n\n",
                    Encoding.UTF8,
                    "text/event-stream")
            };
        });

        using var client = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_k"), handler);
        using var cts = new CancellationTokenSource();
        var ids = new List<string>();
        await foreach (var ev in client.Stream.SubscribeAsync(
            new StreamSubscribeOptions(Reconnect: true, MaxReconnects: -1, ReconnectDelay: TimeSpan.FromMilliseconds(5)),
            cts.Token))
        {
            ids.Add(ev.Id);
            if (ids.Count >= 3)
                break;
        }

        Assert.Equal(new[] { "ev_1", "ev_2", "ev_3" }, ids);
    }

    [Fact]
    public async Task Sse_UnlimitedReconnectsSurvivesManyConsecutiveDropsAndTransientErrors()
    {
        var attempts = 0;
        var handler = new MockHttpHandler((_, attempt) =>
        {
            attempts = attempt;
            if (attempt == 1)
                return JsonResponse(HttpStatusCode.ServiceUnavailable, "{\"detail\":\"deploying\"}");
            if (attempt == 2)
                return JsonResponse(HttpStatusCode.TooManyRequests, "{\"detail\":\"rate limited\"}");
            if (attempt == 3)
                return JsonResponse(HttpStatusCode.BadGateway, "{\"detail\":\"bad gateway\"}");
            if (attempt == 4)
                return JsonResponse(HttpStatusCode.GatewayTimeout, "{\"detail\":\"gateway timeout\"}");
            if (attempt == 5)
                throw new HttpRequestException("simulated transient drop");
            if (attempt <= 7)
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(string.Empty, Encoding.UTF8, "text/event-stream")
                };
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    "id: ev_recovered\nevent: verdict.initial\ndata: {\"recovered\":true}\n\n",
                    Encoding.UTF8,
                    "text/event-stream")
            };
        });

        using var client = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_k"), handler);
        var received = new List<SseEvent>();
        await foreach (var ev in client.Stream.SubscribeAsync(new StreamSubscribeOptions(
            Reconnect: true,
            MaxReconnects: -1,
            MaxEvents: 1,
            ReconnectDelay: TimeSpan.FromMilliseconds(5))))
        {
            received.Add(ev);
        }

        Assert.Equal(8, attempts);
        Assert.Single(received);
        Assert.Equal("ev_recovered", received[0].Id);
        Assert.True(received[0].Data.GetProperty("recovered").GetBoolean());
    }

    // =========================================================================
    // 5. Turnkey NovinCameraBridge Lifecycle, Validation & Error/Timeout Fallbacks
    // =========================================================================

    [Fact]
    public void CameraBridge_RejectsRtspUrlsAndEmbeddedCredentialsLocally()
    {
        var handler = new MockHttpHandler((_, _) => JsonResponse(HttpStatusCode.OK, "{}"));
        using var client = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_k"), handler);

        Assert.Throws<ArgumentException>(() => new NovinCameraBridge(
            client,
            new CameraBridgeOptions("site-1", new[] { new CameraMetadata("cam-1", Name: "rtsp://10.0.0.5/stream1") })));

        Assert.Throws<ArgumentException>(() => new NovinCameraBridge(
            client,
            new CameraBridgeOptions("site-1", new[] { new CameraMetadata("cam-1", Zone: "admin:secret123@192.168.1.9") })));

        Assert.Throws<ArgumentException>(() => new NovinCameraBridge(
            client,
            new CameraBridgeOptions("site-1", new[] { new CameraMetadata("cam-1", Name: "https://user:pass@cam.local/live") })));

        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task CameraBridge_FullLifecycleHandlesToolsUiDirectivesVerdictsAndHeartbeats()
    {
        var heartbeats = 0;
        var toolResults = new ConcurrentDictionary<string, JsonElement>();
        var putAuthHeaders = new ConcurrentBag<bool>();

        var ssePayload = string.Join("\n", new[]
        {
            "event: ready",
            "data: {\"brand_id\":\"acme\"}",
            "",
            "id: ev_1",
            "event: tool.request",
            "data: {\"call_id\":\"tc_still\",\"tool\":\"camera.still\",\"camera_id\":\"cam-1\",\"site_id\":\"site-1\",\"deadline_ms\":5000,\"upload_url\":\"https://uploads.novin.example/still.jpg\",\"upload_headers\":{\"Content-Type\":\"image/jpeg\"},\"media_ref\":\"mref_still\"}",
            "",
            "id: ev_2",
            "event: tool.request",
            "data: {\"call_id\":\"tc_list\",\"tool\":\"camera.list\",\"site_id\":\"site-1\",\"deadline_ms\":5000}",
            "",
            "id: ev_3",
            "event: tool.request",
            "data: {\"call_id\":\"tc_ptz\",\"tool\":\"camera.ptz\",\"camera_id\":\"cam-1\",\"site_id\":\"site-1\",\"deadline_ms\":5000}",
            "",
            "id: ev_4",
            "event: ui.directive",
            "data: {\"directive_id\":\"uid_ok\",\"action\":\"open_cameras\",\"camera_ids\":[\"cam-1\",\"cam-2\"]}",
            "",
            "id: ev_5",
            "event: ui.directive",
            "data: {\"directive_id\":\"uid_bad\",\"action\":\"resolve_alarm\",\"camera_ids\":[\"cam-1\"]}",
            "",
            "id: ev_6",
            "event: verdict.initial",
            "data: {\"event\":{\"event_id\":\"evt-9\"},\"response\":{\"action\":\"alert\"}}",
            ""
        });

        var handler = new MockHttpHandler((req, _) =>
        {
            if (req.Method == HttpMethod.Put && req.Uri.Host == "uploads.novin.example")
            {
                putAuthHeaders.Add(req.Headers.ContainsKey("Authorization"));
                return new HttpResponseMessage(HttpStatusCode.OK);
            }
            if (req.Method == HttpMethod.Put && req.Uri.AbsolutePath == "/api/v1/integrations/provider")
                return JsonResponse(HttpStatusCode.OK, "{\"provider\":{\"site_id\":\"site-1\"},\"supported_tools\":[\"camera.still\",\"camera.list\",\"camera.ptz\"]}");
            if (req.Method == HttpMethod.Put && req.Uri.AbsolutePath == "/api/v1/integrations/capabilities")
                return JsonResponse(HttpStatusCode.OK, "{\"allowed_actions\":[\"open_cameras\"],\"capabilities\":{\"enabled\":true}}");
            if (req.Method == HttpMethod.Post && req.Uri.AbsolutePath == "/api/v1/integrations/provider/heartbeat")
            {
                Interlocked.Increment(ref heartbeats);
                return JsonResponse(HttpStatusCode.OK, "{\"ok\":true,\"provider\":{\"site_id\":\"site-1\"}}");
            }
            if (req.Method == HttpMethod.Get && req.Uri.AbsolutePath == "/api/v1/incidents/stream")
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(ssePayload, Encoding.UTF8, "text/event-stream")
                };
            }
            if (req.Method == HttpMethod.Post && req.Uri.AbsolutePath.StartsWith("/api/v1/integrations/tool-results/", StringComparison.Ordinal))
            {
                var callId = req.Uri.AbsolutePath.Split('/').Last();
                using var doc = JsonDocument.Parse(req.BodyText);
                toolResults[callId] = doc.RootElement.Clone();
                return JsonResponse(HttpStatusCode.OK, $"{{\"ok\":true,\"accepted\":true,\"call_id\":\"{callId}\",\"status\":\"ok\"}}");
            }
            throw new InvalidOperationException($"Unexpected: {req.Method} {req.Uri}");
        });

        using var client = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_bridge_secret"), handler);
        var uiDirectives = new List<UiDirectivePayload>();
        var verdicts = new List<SseEvent>();

        using var bridge = new NovinCameraBridge(
            client,
            new CameraBridgeOptions(
                SiteId: "site-1",
                Cameras: new[] { new CameraMetadata("cam-1", "Front Gate", "site-1", "north", true, true) },
                IntegrationId: "milestone-01",
                HeartbeatTtlSec: 30,
                HeartbeatInterval: TimeSpan.FromMilliseconds(25),
                UiCapabilities: new UiCapabilitiesRequest("milestone-01", true, new[] { "open_cameras" }, 4, false),
                StreamOptions: new StreamSubscribeOptions(Reconnect: false))
            {
                OnCaptureStillAsync = async (_, ct) =>
                {
                    await Task.Delay(60, ct); // allow at least 1 heartbeat tick
                    return new ToolCaptureResult(new byte[] { 0xFF, 0xD8, 0xFF, 0xD9 }, "image/jpeg");
                },
                OnPtzAsync = (_, _) => Task.FromResult<IReadOnlyDictionary<string, object?>?>(
                    new Dictionary<string, object?> { ["preset"] = "gate_zoom" }),
                OnUiDirectiveAsync = (d, _) =>
                {
                    uiDirectives.Add(d);
                    return Task.CompletedTask;
                },
                OnVerdictAsync = (ev, _) =>
                {
                    verdicts.Add(ev);
                    return Task.CompletedTask;
                }
            });

        await bridge.RunAsync();

        Assert.True(heartbeats >= 1, "Expected background heartbeat loop to fire");
        Assert.Single(putAuthHeaders);
        Assert.False(putAuthHeaders.Single(), "External presigned PUT MUST NOT send Authorization header");

        Assert.Equal("ok", toolResults["tc_still"].GetProperty("status").GetString());
        Assert.Equal("mref_still", toolResults["tc_still"].GetProperty("media_ref").GetString());
        Assert.Equal("ok", toolResults["tc_list"].GetProperty("status").GetString());
        Assert.Equal("ok", toolResults["tc_ptz"].GetProperty("status").GetString());

        // Only valid open_cameras directive dispatched; human-only resolve_alarm blocked!
        Assert.Single(uiDirectives);
        Assert.Equal("uid_ok", uiDirectives[0].DirectiveId);

        Assert.Single(verdicts);
        Assert.Equal("verdict.initial", verdicts[0].Event);
    }

    [Fact]
    public async Task CameraBridge_SubmitsErrorStatusOnLocalCameraExceptionAndTimeout()
    {
        var toolResults = new ConcurrentDictionary<string, JsonElement>();
        var handler = new MockHttpHandler((req, _) =>
        {
            var callId = req.Uri.AbsolutePath.Split('/').Last();
            using var doc = JsonDocument.Parse(req.BodyText);
            toolResults[callId] = doc.RootElement.Clone();
            return JsonResponse(HttpStatusCode.OK, $"{{\"ok\":true,\"accepted\":true,\"call_id\":\"{callId}\",\"status\":\"error\"}}");
        });

        using var client = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_k"), handler);
        using var bridge = new NovinCameraBridge(
            client,
            new CameraBridgeOptions("site-1", new[] { new CameraMetadata("cam-1", "Gate") })
            {
                OnCaptureStillAsync = (_, _) => throw new InvalidOperationException("NVR offline Bearer nvn_should_redact"),
                OnCaptureClipAsync = async (_, ct) =>
                {
                    await Task.Delay(TimeSpan.FromSeconds(5), ct);
                    return new ToolCaptureResult(new byte[] { 0x00 }, "video/mp4");
                }
            });

        await bridge.HandleToolRequestAsync(new ToolRequestPayload("tc_err", "camera.still", "cam-1", "site-1", DeadlineMs: 2000));
        await bridge.HandleToolRequestAsync(new ToolRequestPayload("tc_timeout", "camera.clip", "cam-1", "site-1", DeadlineMs: 60));

        Assert.Equal("error", toolResults["tc_err"].GetProperty("status").GetString());
        Assert.Equal("camera_error", toolResults["tc_err"].GetProperty("error_code").GetString());
        var errMsg = toolResults["tc_err"].GetProperty("error_message").GetString()!;
        Assert.DoesNotContain("nvn_should_redact", errMsg);
        Assert.Contains("Bearer [REDACTED]", errMsg);

        Assert.Equal("error", toolResults["tc_timeout"].GetProperty("status").GetString());
        Assert.Equal("timeout", toolResults["tc_timeout"].GetProperty("error_code").GetString());
    }

    [Fact]
    public async Task CameraBridge_Heartbeat404SelfHealsByReRegisteringAndSyncingUiCapabilities()
    {
        var registerCount = 0;
        var uiCapsCount = 0;
        var heartbeatCount = 0;
        var healedAndHeartbeated = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var errors = new ConcurrentBag<Exception>();

        var handler = new MockHttpHandler(async (req, _, ct) =>
        {
            if (req.Method == HttpMethod.Put && req.Uri.AbsolutePath == "/api/v1/integrations/provider")
            {
                Interlocked.Increment(ref registerCount);
                return JsonResponse(HttpStatusCode.OK, "{\"provider\":{\"site_id\":\"site-heal\"}}");
            }
            if (req.Method == HttpMethod.Put && req.Uri.AbsolutePath == "/api/v1/integrations/capabilities")
            {
                Interlocked.Increment(ref uiCapsCount);
                return JsonResponse(HttpStatusCode.OK, "{\"allowed_actions\":[\"open_cameras\"],\"capabilities\":{\"enabled\":true}}");
            }
            if (req.Method == HttpMethod.Post && req.Uri.AbsolutePath == "/api/v1/integrations/provider/heartbeat")
            {
                var n = Interlocked.Increment(ref heartbeatCount);
                if (n == 1)
                {
                    return JsonResponse(HttpStatusCode.NotFound, "{\"detail\":\"provider registration expired\"}");
                }
                healedAndHeartbeated.TrySetResult(true);
                return JsonResponse(HttpStatusCode.OK, "{\"ok\":true}");
            }
            if (req.Method == HttpMethod.Get && req.Uri.AbsolutePath == "/api/v1/incidents/stream")
            {
                // Hold stream open until heartbeat 404 -> re-register -> 200 heartbeat completes.
                await healedAndHeartbeated.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        "id: ev_after_heal\nevent: verdict.initial\ndata: {\"action\":\"alert\"}\n\n",
                        Encoding.UTF8,
                        "text/event-stream")
                };
            }
            throw new InvalidOperationException($"Unexpected: {req.Method} {req.Uri}");
        });

        using var client = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_heal_key"), handler);
        var verdicts = new List<SseEvent>();
        using var bridge = new NovinCameraBridge(
            client,
            new CameraBridgeOptions(
                SiteId: "site-heal",
                Cameras: new[] { new CameraMetadata("cam-1", "Front Gate", "site-heal") },
                IntegrationId: "bridge-heal-1",
                HeartbeatTtlSec: 30,
                HeartbeatInterval: TimeSpan.FromMilliseconds(20),
                UiCapabilities: new UiCapabilitiesRequest("bridge-heal-1", true, new[] { "open_cameras" }, 4, false),
                StreamOptions: new StreamSubscribeOptions(Reconnect: false))
            {
                OnVerdictAsync = (ev, _) =>
                {
                    verdicts.Add(ev);
                    return Task.CompletedTask;
                },
                OnError = ex => errors.Add(ex),
            });

        await bridge.RunAsync();

        Assert.Equal(2, registerCount);
        Assert.Equal(2, uiCapsCount);
        Assert.True(heartbeatCount >= 2, $"Expected >=2 heartbeats, got {heartbeatCount}");
        Assert.Empty(errors);
        Assert.Single(verdicts);
        Assert.Equal("ev_after_heal", verdicts[0].Id);
    }

    [Fact]
    public async Task CameraBridge_DefaultsToUnlimitedSseReconnectsWhenStreamOptionsOmitted()
    {
        var streamConnections = 0;
        var verdicts = new List<SseEvent>();
        using var runCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        var handler = new MockHttpHandler((req, _) =>
        {
            if (req.Method == HttpMethod.Put && req.Uri.AbsolutePath == "/api/v1/integrations/provider")
                return JsonResponse(HttpStatusCode.OK, "{\"provider\":{\"site_id\":\"site-24x7\"}}");
            if (req.Method == HttpMethod.Post && req.Uri.AbsolutePath == "/api/v1/integrations/provider/heartbeat")
                return JsonResponse(HttpStatusCode.OK, "{\"ok\":true}");
            if (req.Method == HttpMethod.Get && req.Uri.AbsolutePath == "/api/v1/incidents/stream")
            {
                var conn = Interlocked.Increment(ref streamConnections);
                if (conn <= 6)
                {
                    // Emit ready (resets backoff to base 500ms) then drop connection 6 times (> default cap 5).
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent("event: ready\ndata: {\"ok\":true}\n\n", Encoding.UTF8, "text/event-stream")
                    };
                }
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        "id: ev_7th\nevent: verdict.initial\ndata: {\"action\":\"alert\"}\n\n",
                        Encoding.UTF8,
                        "text/event-stream")
                };
            }
            throw new InvalidOperationException($"Unexpected: {req.Method} {req.Uri}");
        });

        using var client = new NovinClient(new NovinClientOptions("https://api.novin.example", "nvn_24x7_key"), handler);
        using var bridge = new NovinCameraBridge(
            client,
            new CameraBridgeOptions(
                SiteId: "site-24x7",
                Cameras: new[] { new CameraMetadata("cam-1", "Gate", "site-24x7") })
            {
                OnVerdictAsync = (ev, _) =>
                {
                    verdicts.Add(ev);
                    runCts.Cancel();
                    return Task.CompletedTask;
                },
            });

        try
        {
            await bridge.RunAsync(runCts.Token);
        }
        catch (OperationCanceledException) when (runCts.IsCancellationRequested)
        {
            // Expected once verdict arrives after 6 drops.
        }

        Assert.Equal(7, streamConnections);
        Assert.Single(verdicts);
        Assert.Equal("ev_7th", verdicts[0].Id);
    }

    // =========================================================================
    // 6. Public Surface Parity & Absence of Removed Admin / Investigation APIs
    // =========================================================================

    [Fact]
    public void PublicSurfacePresentAndRemovedAdminAndInvestigationMethodsAbsent()
    {
        var clientType = typeof(NovinClient);

        var keptResources = new[] { "Media", "Ingest", "Incidents", "Sites", "Provider", "Stream", "Webhooks" };
        foreach (var prop in keptResources)
        {
            Assert.NotNull(clientType.GetProperty(prop));
        }

        var removedResources = new[] { "ApiKeys", "Destinations", "Deliveries", "Investigations" };
        foreach (var prop in removedResources)
        {
            Assert.Null(clientType.GetProperty(prop));
        }

        var keptMethods = new[]
        {
            "HealthAsync",
            "CreateMediaUploadUrlAsync",
            "UploadMediaBytesAsync",
            "IngestEventAsync",
            "GetIngestJobAsync",
            "ListIncidentsAsync",
            "GetIncidentAsync",
            "GetIncidentUpdatesAsync",
            "SteerIncidentAsync",
            "UpsertSiteAsync",
            "GetSiteAsync",
            "OpenIncidentStreamAsync",
            "StreamIncidentsAsync",
            "GetUiCapabilitiesAsync",
            "SetUiCapabilitiesAsync",
            "GetProviderAsync",
            "RegisterProviderAsync",
            "HeartbeatProviderAsync",
            "SubmitToolResultAsync",
            "DispatchSseEventAsync",
        };
        foreach (var name in keptMethods)
        {
            Assert.NotNull(clientType.GetMethod(name));
        }

        var removedMethods = new[]
        {
            "TriggerInvestigationAsync",
            "ListInvestigationsAsync",
            "GetInvestigationAsync",
            "SteerInvestigationAsync",
            "ControlInvestigationAsync",
            "ListApiKeysAsync",
            "CreateApiKeyAsync",
            "RotateApiKeyAsync",
            "RevokeApiKeyAsync",
            "ListSitesAsync",
            "DeleteSiteAsync",
            "ListDestinationsAsync",
            "CreateDestinationAsync",
            "UpdateDestinationAsync",
            "DeleteDestinationAsync",
            "RotateDestinationSecretAsync",
            "TestDestinationAsync",
            "DispatchDestinationsAsync",
            "ListDeliveriesAsync",
            "GetDeliveryHealthAsync",
            "ReplayDeliveryAsync",
            "SubmitFeedbackAsync",
            "SendIncidentCommandAsync",
            "PostArcDispositionAsync",
            "PostHubIngressAsync",
        };
        foreach (var name in removedMethods)
        {
            Assert.Null(clientType.GetMethod(name));
        }
    }

    // =========================================================================
    // 7. Live Origin/Main Round-Trip Smoke Test (Skips Cleanly When Unset)
    // =========================================================================

    [Fact]
    public async Task LiveOriginMainRoundTrip_WhenConfigured()
    {
        var baseUrl = Environment.GetEnvironmentVariable("NOVIN_LIVE_ROUNDTRIP_URL");
        if (string.IsNullOrWhiteSpace(baseUrl))
            return;

        var apiKey = Environment.GetEnvironmentVariable("NOVIN_LIVE_ROUNDTRIP_KEY")
            ?? throw new InvalidOperationException("NOVIN_LIVE_ROUNDTRIP_KEY must be set when NOVIN_LIVE_ROUNDTRIP_URL is configured.");
        var brandId = Environment.GetEnvironmentVariable("NOVIN_LIVE_ROUNDTRIP_BRAND")
            ?? throw new InvalidOperationException("NOVIN_LIVE_ROUNDTRIP_BRAND must be set when NOVIN_LIVE_ROUNDTRIP_URL is configured.");
        var siteId = Environment.GetEnvironmentVariable("NOVIN_LIVE_ROUNDTRIP_SITE")
            ?? throw new InvalidOperationException("NOVIN_LIVE_ROUNDTRIP_SITE must be set when NOVIN_LIVE_ROUNDTRIP_URL is configured.");

        var allowHttp = baseUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase);
        using var client = new NovinClient(new NovinClientOptions(baseUrl, apiKey, AllowInsecureHttp: allowHttp));

        // 1. Health
        var health = await client.HealthAsync();
        Assert.False(string.IsNullOrWhiteSpace(health.Status));

        // 2. Presigned media upload (minimal valid JPEG SOI/EOI)
        var jpegBytes = new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xFF, 0xD9 };
        var upload = await client.UploadMediaBytesAsync(jpegBytes, "image/jpeg");
        Assert.False(string.IsNullOrWhiteSpace(upload.MediaRef));

        // 3. Ingest
        var ingest = await client.IngestEventAsync(new IngestEventRequest(
            BrandId: brandId,
            Site: new SitePlacement(siteId, "cam-live-1"),
            ExternalRef: $"csharp-live-{Guid.NewGuid():N}",
            MediaRefs: new[] { upload.MediaRef },
            SourceSystem: "csharp-sdk-live-test"));
        Assert.False(string.IsNullOrWhiteSpace(ingest.JobId));

        // 4. Steer
        var steer = await client.SteerIncidentAsync(
            ingest.JobId!,
            new SteerIncidentRequest("Operator live smoke check", "sdk-ci", new[] { "cam-live-1" }));
        Assert.True(steer.Accepted);

        // 5. Register provider + Heartbeat + UI Capabilities
        var integrationId = $"csharp-live-{Guid.NewGuid():N}".Substring(0, 24);
        await client.RegisterProviderAsync(new RegisterProviderRequest(
            SiteId: siteId,
            IntegrationId: integrationId,
            Capabilities: new[] { "camera.list", "camera.still" },
            Cameras: new[] { new CameraMetadata("cam-live-1", "Live Test Camera", siteId, "zone-a", true, false) },
            HeartbeatTtlSec: 60));
        await client.HeartbeatProviderAsync(new ProviderHeartbeatRequest(siteId, integrationId));
        await client.SetUiCapabilitiesAsync(new UiCapabilitiesRequest(integrationId, true, new[] { "open_cameras", "show_suggestion" }, 4, false));

        // 6. SSE stream smoke + NovinCameraBridge tool/UI directive dispatch + Webhook round-trip
        using var sseCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var bridge = new NovinCameraBridge(
            client,
            new CameraBridgeOptions(siteId, new[] { new CameraMetadata("cam-live-1", "Live Test Camera", siteId) }, integrationId)
            {
                OnCaptureStillAsync = (_, _) => Task.FromResult(new ToolCaptureResult(jpegBytes, "image/jpeg")),
                OnUiDirectiveAsync = (_, _) => Task.CompletedTask,
                OnVerdictAsync = (_, _) => Task.CompletedTask,
            });

        var sawAnyEvent = false;
        try
        {
            await foreach (var ev in client.Stream.SubscribeAsync(
                new StreamSubscribeOptions(SiteId: siteId, IntegrationId: integrationId, MaxEvents: 1, KeepaliveSec: 1.0, Reconnect: false),
                sseCts.Token))
            {
                sawAnyEvent = true;
                await bridge.HandleEventAsync(ev, sseCts.Token);
                break;
            }
        }
        catch (OperationCanceledException)
        {
            // Live stream may emit ready quickly or time out cleanly if idle.
        }
        Assert.True(sawAnyEvent || sseCts.IsCancellationRequested);

        // 7. Webhook sign & verify round-trip
        var sampleBody = Encoding.UTF8.GetBytes($"{{\"event\":{{\"event_id\":\"evt-live\",\"site_id\":\"{siteId}\",\"camera_id\":\"cam-live-1\"}},\"response\":{{\"action\":\"alert\"}}}}");
        const string webhookSecret = "whsec_live_roundtrip_test";
        var deliveryId = $"deliv-{Guid.NewGuid():N}";
        var whHeaders = client.Webhooks.BuildHeaders(new BuildWebhookHeadersOptions(
            RawBody: sampleBody,
            Secret: webhookSecret,
            EventType: "verdict.ready",
            DeliveryId: deliveryId,
            SiteId: siteId,
            CameraId: "cam-live-1"));
        var verified = client.Webhooks.Verify(new VerifyWebhookOptions(sampleBody, whHeaders, webhookSecret));
        Assert.True(verified.Ok);
        Assert.Equal("v1_rotated", verified.Scheme);
    }
}

using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;

namespace Novin.Sdk;

public sealed class StreamResource
{
    private static readonly TimeSpan DefaultReconnectDelay = TimeSpan.FromMilliseconds(500);
    private static readonly TimeSpan MaxReconnectBackoff = TimeSpan.FromSeconds(15);

    private readonly NovinTransport _transport;

    internal StreamResource(NovinTransport transport)
    {
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
    }

    public static bool ValidateUiDirective(string action, IEnumerable<string>? cameraIds = null) =>
        WebhookSecurity.ValidateUiDirective(action, cameraIds);

    public static IEnumerable<SseEvent> ParseSseLines(IEnumerable<string> lines)
    {
        if (lines is null) throw new ArgumentNullException(nameof(lines));

        var eventId = string.Empty;
        var eventName = "message";
        var dataLines = new List<string>();

        foreach (var raw in lines)
        {
            var line = (raw ?? string.Empty).TrimEnd('\r', '\n');
            if (line.Length == 0)
            {
                if (dataLines.Count > 0)
                {
                    yield return BuildEvent(eventId, eventName, dataLines);
                }
                eventId = string.Empty;
                eventName = "message";
                dataLines.Clear();
                continue;
            }

            if (line[0] == ':')
                continue;

            ParseFieldLine(line, ref eventId, ref eventName, dataLines);
        }

        if (dataLines.Count > 0)
        {
            yield return BuildEvent(eventId, eventName, dataLines);
        }
    }

    public static async IAsyncEnumerable<SseEvent> ParseSseStreamAsync(
        Stream stream,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        if (stream is null) throw new ArgumentNullException(nameof(stream));

        var eventId = string.Empty;
        var eventName = "message";
        var dataLines = new List<string>();

        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);

        while (!ct.IsCancellationRequested)
        {
            var rawLine = await NetCompat.ReadLineAsync(reader, ct).ConfigureAwait(false);
            if (rawLine is null)
                break;

            var line = rawLine.TrimEnd('\r', '\n');
            if (line.Length == 0)
            {
                if (dataLines.Count > 0)
                {
                    yield return BuildEvent(eventId, eventName, dataLines);
                }
                eventId = string.Empty;
                eventName = "message";
                dataLines.Clear();
                continue;
            }

            if (line[0] == ':')
                continue;

            ParseFieldLine(line, ref eventId, ref eventName, dataLines);
        }

        // Flush EOF frame even without a trailing blank line/newline.
        if (dataLines.Count > 0)
        {
            yield return BuildEvent(eventId, eventName, dataLines);
        }
    }

    public Task<HttpResponseMessage> OpenAsync(
        StreamSubscribeOptions? options = null,
        CancellationToken ct = default)
    {
        var path = BuildStreamPath(options);
        return _transport.SendStreamAsync(path, options?.LastEventId, ct);
    }

    public async IAsyncEnumerable<SseEvent> SubscribeAsync(
        StreamSubscribeOptions? options = null,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        var opts = options ?? new StreamSubscribeOptions();
        var lastEventId = opts.LastEventId;
        var reconnectAttempts = 0;
        var consecutiveFailures = 0;
        var baseDelay = opts.ReconnectDelay is { } rd && rd > TimeSpan.Zero ? rd : DefaultReconnectDelay;
        var deliveredNonReady = 0;

        while (!ct.IsCancellationRequested)
        {
            HttpResponseMessage? resp = null;
            bool shouldReconnect = false;

            try
            {
                var path = BuildStreamPath(opts);
                resp = await _transport.SendStreamAsync(path, lastEventId, ct).ConfigureAwait(false);
            }
            catch (NovinApiException ex)
            {
                // Fail fast on redirects and non-retryable 4xx (401/403/404/422 etc.).
                var isRetryableStatus = ex.StatusCode == 429 || ex.StatusCode >= 500 || ex.StatusCode == 0;
                if (!isRetryableStatus || !CanReconnect(opts, reconnectAttempts))
                    throw;

                shouldReconnect = true;
            }
            catch (HttpRequestException) when (!ct.IsCancellationRequested)
            {
                if (!CanReconnect(opts, reconnectAttempts))
                    throw;

                shouldReconnect = true;
            }
            catch (IOException) when (!ct.IsCancellationRequested)
            {
                if (!CanReconnect(opts, reconnectAttempts))
                    throw;

                shouldReconnect = true;
            }

            if (shouldReconnect)
            {
                var delay = ComputeBackoff(baseDelay, consecutiveFailures);
                reconnectAttempts++;
                consecutiveFailures++;
                await Task.Delay(delay, ct).ConfigureAwait(false);
                continue;
            }

            if (resp is null)
                yield break;

            bool streamErrored = false;
            using (resp)
            {
                var stream = await NetCompat.ReadAsStreamAsync(resp.Content, ct).ConfigureAwait(false);
                var enumerator = ParseSseStreamAsync(stream, ct).GetAsyncEnumerator(ct);
                try
                {
                    while (!ct.IsCancellationRequested)
                    {
                        bool moved;
                        try
                        {
                            moved = await enumerator.MoveNextAsync().ConfigureAwait(false);
                        }
                        catch (Exception ex) when ((ex is IOException or HttpRequestException) && !ct.IsCancellationRequested)
                        {
                            streamErrored = true;
                            if (!CanReconnect(opts, reconnectAttempts))
                                throw;
                            break;
                        }

                        if (!moved)
                            break;

                        consecutiveFailures = 0;
                        var ev = enumerator.Current;
                        if (!string.IsNullOrEmpty(ev.Id))
                        {
                            lastEventId = ev.Id;
                        }
                        if (!string.Equals(ev.Event, "ready", StringComparison.OrdinalIgnoreCase))
                        {
                            deliveredNonReady++;
                        }

                        yield return ev;
                    }
                }
                finally
                {
                    await enumerator.DisposeAsync().ConfigureAwait(false);
                }
            }

            if (ct.IsCancellationRequested)
                yield break;

            if (!streamErrored && opts.MaxEvents is > 0 && deliveredNonReady >= opts.MaxEvents.Value)
                yield break;

            if (!CanReconnect(opts, reconnectAttempts))
                yield break;

            var reconnectDelay = ComputeBackoff(baseDelay, consecutiveFailures);
            reconnectAttempts++;
            consecutiveFailures++;
            await Task.Delay(reconnectDelay, ct).ConfigureAwait(false);
        }
    }

    private static bool CanReconnect(StreamSubscribeOptions opts, int reconnectAttempts)
    {
        if (!opts.Reconnect)
            return false;
        if (opts.MaxReconnects < 0)
            return true;
        return reconnectAttempts < opts.MaxReconnects;
    }

    private static TimeSpan ComputeBackoff(TimeSpan baseDelay, int failureIndex)
    {
        var factor = 1 << Math.Min(failureIndex, 5);
        var delay = TimeSpan.FromMilliseconds(baseDelay.TotalMilliseconds * factor);
        return delay > MaxReconnectBackoff ? MaxReconnectBackoff : delay;
    }

    private static string BuildStreamPath(StreamSubscribeOptions? options)
    {
        if (options is null)
            return "/api/v1/incidents/stream";

        var eventsJoined = options.Events is { Count: > 0 }
            ? string.Join(",", options.Events.Where(e => !string.IsNullOrWhiteSpace(e)).Select(e => e.Trim()))
            : null;

        var query = NovinTransport.BuildQuery(
            ("site_id", string.IsNullOrWhiteSpace(options.SiteId) ? null : options.SiteId!.Trim()),
            ("integration_id", string.IsNullOrWhiteSpace(options.IntegrationId) ? null : options.IntegrationId!.Trim()),
            ("events", string.IsNullOrWhiteSpace(eventsJoined) ? null : eventsJoined),
            ("max_events", options.MaxEvents is > 0 ? options.MaxEvents.Value.ToString(CultureInfo.InvariantCulture) : null),
            ("keepalive_sec", options.KeepaliveSec is > 0 ? options.KeepaliveSec.Value.ToString("0.###", CultureInfo.InvariantCulture) : null)
        );
        return $"/api/v1/incidents/stream{query}";
    }

    private static void ParseFieldLine(string line, ref string eventId, ref string eventName, List<string> dataLines)
    {
        var colon = line.IndexOf(':');
        var field = colon >= 0 ? line.Substring(0, colon) : line;
        var val = colon >= 0 ? line.Substring(colon + 1) : string.Empty;
        if (val.Length > 0 && val[0] == ' ')
            val = val.Substring(1);

        if (field == "id")
            eventId = val.Trim();
        else if (field == "event")
            eventName = string.IsNullOrWhiteSpace(val) ? "message" : val.Trim();
        else if (field == "data")
            dataLines.Add(val);
    }

    private static SseEvent BuildEvent(string id, string evName, List<string> dataLines)
    {
        var rawData = string.Join("\n", dataLines);
        JsonElement parsed;
        try
        {
            using var doc = JsonDocument.Parse(rawData);
            parsed = doc.RootElement.Clone();
        }
        catch
        {
            using var doc = JsonDocument.Parse(JsonSerializer.Serialize(rawData));
            parsed = doc.RootElement.Clone();
        }

        return new SseEvent(id, evName, parsed, rawData);
    }
}

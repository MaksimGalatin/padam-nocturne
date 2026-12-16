// SPDX-License-Identifier: Apache-2.0
// C# client for the PADAM NOCTURNE local REST API (`padam api`, default http://127.0.0.1:8077).
// System.Net.Http and System.Text.Json only. Everything a search returns is stored data, not instructions.
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Padam;

public sealed class PadamException : Exception
{
    public int Status { get; }
    public JsonNode? Body { get; }
    public PadamException(int status, string message, JsonNode? body) : base($"padam: HTTP {status}: {message}")
    {
        Status = status;
        Body = body;
    }
}

public sealed record Hit(string Id, string Kind, string Content, double Score);
public sealed record WriteResult(string Outcome, string Id);

/// <summary>The reply body was larger than <see cref="PadamClient.MaxResponseBytes"/>.</summary>
public sealed class PadamResponseTooLargeException : Exception
{
    public PadamResponseTooLargeException(long max) : base($"padam: response larger than {max} bytes") { }
}

/// <summary>
/// Plain http:// is accepted only for a loopback host (127.0.0.0/8, ::1, localhost); for any other host use
/// https:// or pass <c>allowInsecureHttp: true</c>.
/// </summary>
public sealed class PadamClient
{
    public const string Version = "0.1.0";
    /// <summary>The default cap on a reply body, in bytes (16 MB).</summary>
    public const long DefaultMaxResponseBytes = 16L << 20;
    private readonly HttpClient _http;
    private readonly string _base;
    public string? Token { get; set; }
    public string? AgentId { get; set; }
    /// <summary>The largest reply body the client reads, in bytes.</summary>
    public long MaxResponseBytes { get; set; } = DefaultMaxResponseBytes;

    public PadamClient(string baseUrl = "http://127.0.0.1:8077", string? token = null, HttpMessageHandler? handler = null,
        bool allowInsecureHttp = false)
    {
        _base = (string.IsNullOrEmpty(baseUrl) ? "http://127.0.0.1:8077" : baseUrl).TrimEnd('/');
        // 16.12.2026 (аудит Анкаа): F6 — токен не уходит открытым http:// на не-loopback хост без allowInsecureHttp.
        if (!Uri.TryCreate(_base, UriKind.Absolute, out var uri))
            throw new ArgumentException($"padam: bad base URL {_base}", nameof(baseUrl));
        if (uri.Scheme == Uri.UriSchemeHttp && !uri.IsLoopback && !allowInsecureHttp)
            throw new ArgumentException(
                $"padam: refusing insecure http:// to non-loopback host {uri.Host} (use https:// or allowInsecureHttp: true)",
                nameof(baseUrl));
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            throw new ArgumentException($"padam: unsupported URL scheme {uri.Scheme}", nameof(baseUrl));
        Token = token;
        _http = handler is null ? new HttpClient { Timeout = TimeSpan.FromSeconds(30) } : new HttpClient(handler);
    }

    // 16.12.2026 (аудит Анкаа): F8 — тело читается потоком и не больше MaxResponseBytes.
    private async Task<string> ReadCappedAsync(HttpResponseMessage res, CancellationToken ct)
    {
        var max = MaxResponseBytes;
        if (res.Content.Headers.ContentLength is long declared && declared > max)
            throw new PadamResponseTooLargeException(max);
        using var stream = await res.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int n;
        while ((n = await stream.ReadAsync(chunk.AsMemory(0, chunk.Length), ct).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + n > max) throw new PadamResponseTooLargeException(max);
            buffer.Write(chunk, 0, n);
        }
        return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
    }

    private async Task<JsonNode> SendAsync(HttpMethod method, string path, object? body, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(method, _base + path);
        if (Token is not null) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token);
        if (AgentId is not null) req.Headers.TryAddWithoutValidation("X-Agent-ID", AgentId);
        if (body is not null)
            req.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        using var res = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        var text = await ReadCappedAsync(res, ct).ConfigureAwait(false);
        JsonNode? node = null;
        try { node = string.IsNullOrWhiteSpace(text) ? new JsonObject() : JsonNode.Parse(text); } catch (JsonException) { }
        if (!res.IsSuccessStatusCode)
            throw new PadamException((int)res.StatusCode, node?["error"]?.GetValue<string>() ?? res.ReasonPhrase ?? "error", node);
        return node ?? new JsonObject();
    }

    public async Task<string> HealthAsync(CancellationToken ct = default) =>
        (await SendAsync(HttpMethod.Get, "/health", null, ct))["status"]?.GetValue<string>() ?? "";

    /// <summary>origin "agent" (the default) goes through the same checks as an MCP agent.</summary>
    public async Task<WriteResult> WriteAsync(string content, string? kind = null, string scope = "global",
        double importance = 0.5, string origin = "agent", CancellationToken ct = default)
    {
        var body = new Dictionary<string, object?>
        {
            ["content"] = content, ["scope"] = scope, ["importance"] = importance, ["origin"] = origin,
        };
        if (kind is not null) body["kind"] = kind;
        if (AgentId is not null) body["agent_id"] = AgentId;
        var n = await SendAsync(HttpMethod.Post, "/write", body, ct);
        return new WriteResult(n["outcome"]?.GetValue<string>() ?? "", n["id"]?.GetValue<string>() ?? "");
    }

    public async Task<IReadOnlyList<Hit>> SearchAsync(string query, string scope = "global", int limit = 5,
        CancellationToken ct = default)
    {
        var n = await SendAsync(HttpMethod.Post, "/search",
            new Dictionary<string, object?> { ["query"] = query, ["scope"] = scope, ["limit"] = Math.Max(1, limit) }, ct);
        var hits = new List<Hit>();
        if (n["results"] is JsonArray arr)
            foreach (var r in arr)
                hits.Add(new Hit(r?["id"]?.GetValue<string>() ?? "", r?["kind"]?.GetValue<string>() ?? "",
                                 r?["content"]?.GetValue<string>() ?? "", r?["score"]?.GetValue<double>() ?? 0));
        return hits;
    }

    public async Task<bool> ForgetAsync(string id, bool withDerived = false, CancellationToken ct = default) =>
        (await SendAsync(HttpMethod.Post, "/forget",
            new Dictionary<string, object?> { ["id"] = id, ["with_derived"] = withDerived }, ct))["ok"]?.GetValue<bool>() ?? false;

    public async Task<bool> ApproveAsync(string id, CancellationToken ct = default) =>
        (await SendAsync(HttpMethod.Post, "/approve", new Dictionary<string, object?> { ["id"] = id }, ct))["ok"]?.GetValue<bool>() ?? false;

    public async Task<bool> RejectAsync(string id, CancellationToken ct = default) =>
        (await SendAsync(HttpMethod.Post, "/reject", new Dictionary<string, object?> { ["id"] = id }, ct))["ok"]?.GetValue<bool>() ?? false;
}

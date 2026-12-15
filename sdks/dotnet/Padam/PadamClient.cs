// SPDX-License-Identifier: LicenseRef-PADAM-1.2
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

public sealed class PadamClient
{
    public const string Version = "0.1.0";
    private readonly HttpClient _http;
    private readonly string _base;
    public string? Token { get; set; }
    public string? AgentId { get; set; }

    public PadamClient(string baseUrl = "http://127.0.0.1:8077", string? token = null, HttpMessageHandler? handler = null)
    {
        _base = (string.IsNullOrEmpty(baseUrl) ? "http://127.0.0.1:8077" : baseUrl).TrimEnd('/');
        Token = token;
        _http = handler is null ? new HttpClient { Timeout = TimeSpan.FromSeconds(30) } : new HttpClient(handler);
    }

    private async Task<JsonNode> SendAsync(HttpMethod method, string path, object? body, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(method, _base + path);
        if (Token is not null) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token);
        if (AgentId is not null) req.Headers.TryAddWithoutValidation("X-Agent-ID", AgentId);
        if (body is not null)
            req.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        using var res = await _http.SendAsync(req, ct).ConfigureAwait(false);
        var text = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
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

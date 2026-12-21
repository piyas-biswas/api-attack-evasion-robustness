using System.Net.Http.Json;
using System.Text.Json.Serialization;

namespace Gateway;

public record DetectionResult(
    [property: JsonPropertyName("attack")] bool Attack,
    [property: JsonPropertyName("score")] double Score,
    [property: JsonPropertyName("variant")] string Variant,
    [property: JsonPropertyName("ms")] double Ms);

public class DetectionMiddleware
{
    private readonly RequestDelegate _next;
    private readonly IHttpClientFactory _factory;
    private readonly IConfiguration _cfg;
    private readonly ILogger<DetectionMiddleware> _log;
    private readonly LogService _logs;

    public DetectionMiddleware(RequestDelegate next, IHttpClientFactory factory,
                               IConfiguration cfg, ILogger<DetectionMiddleware> log, LogService logs)
    {
        _next = next; _factory = factory; _cfg = cfg; _log = log; _logs = logs;
    }

    public async Task InvokeAsync(HttpContext ctx)
    {
        ctx.Request.EnableBuffering();
        string body;
        using (var reader = new StreamReader(ctx.Request.Body, leaveOpen: true))
            body = await reader.ReadToEndAsync();
        ctx.Request.Body.Position = 0;
        if (body.Length > 65536) body = body[..65536];

        var query = ctx.Request.QueryString.Value ?? "";
        if (query.StartsWith('?')) query = query[1..];

        var variant = _cfg["Detector:Variant"] ?? "hardened";
        var threshold = _cfg.GetValue<double>("Detector:Threshold");
        var failOpen = _cfg.GetValue<bool>("Detector:FailOpen");

        double score = 0; bool attack = false; string status = "ok"; double modelMs = 0;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            var http = _factory.CreateClient("model");
            var res = await http.PostAsJsonAsync($"/predict?variant={variant}", new
            {
                method = ctx.Request.Method,
                path = ctx.Request.Path.Value,
                query,
                body
            });
            res.EnsureSuccessStatusCode();
            var r = await res.Content.ReadFromJsonAsync<DetectionResult>();
            score = r!.Score; modelMs = r.Ms;
            attack = score >= threshold;
        }
        catch (Exception e)
        {
            status = "model_unavailable";
            attack = !failOpen;
            _log.LogWarning(e, "Model service unavailable, failOpen={FailOpen}", failOpen);
        }
        sw.Stop();

        _logs.Enqueue(new LogEntry(ctx.Request.Method, ctx.Request.Path.Value ?? "",
            LogService.Excerpt(query, body), variant, score, attack ? 1 : 0,
            status, modelMs, sw.ElapsedMilliseconds));

        _log.LogInformation("{Method} {Path} variant={Variant} score={Score:F4} blocked={Blocked} status={Status} model_ms={ModelMs} total_ms={Total}",
            ctx.Request.Method, ctx.Request.Path, variant, score, attack, status, modelMs, sw.ElapsedMilliseconds);

        if (attack)
        {
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            await ctx.Response.WriteAsync("Blocked");
            return;
        }
        await _next(ctx);
    }
}
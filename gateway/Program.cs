using Gateway;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddHttpClient("model", c =>
{
    c.BaseAddress = new Uri(builder.Configuration["Detector:Url"]!);
    c.Timeout = TimeSpan.FromMilliseconds(builder.Configuration.GetValue<int>("Detector:TimeoutMs"));
});
builder.Services.AddSingleton<LogService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<LogService>());

var app = builder.Build();

app.UseMiddleware<DetectionMiddleware>();
app.Run(async ctx => await ctx.Response.WriteAsync($"Request allowed: {ctx.Request.Method} {ctx.Request.Path}"));

app.Run();
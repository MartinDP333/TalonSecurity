using System.Net;
using Microsoft.AspNetCore.HttpOverrides;
using UI.Components;
using UI.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorComponents().AddInteractiveServerComponents();
builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<BrowserClientIp>();
builder.Services.AddDistributedMemoryCache();
builder.Services.AddSession(options =>
{
    options.Cookie.HttpOnly = true;
    options.Cookie.IsEssential = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
});
builder.Services.AddHttpClient("TalonApi", client =>
{
    client.BaseAddress = new Uri(builder.Configuration["TalonApi:BaseUrl"] ?? "http://talon-waf-service/");
});
builder.Services.AddScoped<TalonApiClient>();
builder.Services.AddScoped<UiAuthState>();

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
    var proxies = builder.Configuration["ForwardedHeaders:KnownProxies"] ?? "10.244.0.2";
    foreach (var value in proxies.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        if (IPAddress.TryParse(value, out var proxy)) options.KnownProxies.Add(proxy);
    options.ForwardLimit = 1;
});

var app = builder.Build();
app.UseForwardedHeaders();
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}
app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseAntiforgery();
app.UseSession();
app.MapRazorComponents<App>().AddInteractiveServerRenderMode();
app.Run();

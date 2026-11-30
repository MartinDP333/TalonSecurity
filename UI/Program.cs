using UI.Components;
using UI.Services;
using Microsoft.AspNetCore.HttpOverrides;
using System.Net;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();
builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<ClientIpCircuitState>();
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
    options.KnownIPNetworks.Add(System.Net.IPNetwork.Parse("127.0.0.0/8"));
    options.KnownIPNetworks.Add(System.Net.IPNetwork.Parse("::1/128"));
    options.KnownIPNetworks.Add(System.Net.IPNetwork.Parse("10.244.0.0/24"));
    var trustedProxyCidr = builder.Configuration["TrustedClientIp:TrustedProxyCidr"];
    if (System.Net.IPNetwork.TryParse(trustedProxyCidr, out var proxyNetwork))
        options.KnownIPNetworks.Add(proxyNetwork);
    options.ForwardLimit = 2;
});
builder.Services.AddDistributedMemoryCache();
builder.Services.AddSession(options =>
{
    options.Cookie.HttpOnly = true;
    options.Cookie.IsEssential = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
});
builder.Services.AddHttpClient("TalonApi", client =>
{
    client.BaseAddress = new Uri(builder.Configuration["TalonApi:BaseUrl"] ?? "http://talon-api-service/");
});
builder.Services.AddScoped<TalonApiClient>();
builder.Services.AddScoped<UiAuthState>();

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}

app.UseForwardedHeaders();
app.Use(async (context, next) =>
{
    if (context.Request.Path == "/client-ip")
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.ContentType = "text/plain";
        await context.Response.WriteAsync(context.Connection.RemoteIpAddress is { } address
            ? (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString()
            : string.Empty);
        return;
    }

    context.Items["BrowserClientIp"] = context.Connection.RemoteIpAddress is { } requestAddress
        ? (requestAddress.IsIPv4MappedToIPv6 ? requestAddress.MapToIPv4() : requestAddress).ToString()
        : null;
    await next();
});
app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseAntiforgery();
app.UseSession();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

app.Run();

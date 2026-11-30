using System.Net;
using API;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shared;
using Xunit;

namespace Isolation.Tests;

public sealed class ClientIpAddressTests
{
    private const string Key = "test-client-ip-hmac-key-at-least-32-characters";

    [Fact]
    public void Routine_traffic_policy_only_selects_authenticated_successful_safe_get_routes()
    {
        var routine = CreateContext("10.244.0.17");
        routine.User = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity("test"));
        routine.Items["SiteTenantId"] = Guid.NewGuid();
        routine.Request.Method = "GET";
        routine.Request.Path = "/api/catalog/items";
        routine.Response.StatusCode = StatusCodes.Status200OK;
        routine.SetEndpoint(new RouteEndpoint(_ => Task.CompletedTask,
            RoutePatternFactory.Parse("/api/catalog/items"), 0, EndpointMetadataCollection.Empty, "catalog-items"));
        Assert.Equal("/api/catalog/items", API.Services.RoutineTrafficPolicy.GetRouteTemplate(routine));

        routine.Request.Method = "POST";
        Assert.Null(API.Services.RoutineTrafficPolicy.GetRouteTemplate(routine));
        routine.Request.Method = "GET";
        routine.Request.Path = "/api/platform-admin/users";
        Assert.Null(API.Services.RoutineTrafficPolicy.GetRouteTemplate(routine));
        routine.Request.Path = "/api/catalog/items";
        routine.Response.StatusCode = StatusCodes.Status500InternalServerError;
        Assert.Null(API.Services.RoutineTrafficPolicy.GetRouteTemplate(routine));
    }

    [Fact]
    public void Uses_signed_client_address_from_trusted_ui_peer()
    {
        var context = CreateContext("10.244.0.17");
        AddAssertion(context, "198.51.100.21", DateTimeOffset.UtcNow, Key);

        Assert.Equal("198.51.100.21", ClientIpAddress.Get(context));
    }

    [Fact]
    public void Ignores_forged_assertion_and_raw_forwarded_header_from_untrusted_peer()
    {
        var context = CreateContext("203.0.113.8");
        context.Request.Headers["X-Forwarded-For"] = "198.51.100.21";
        AddAssertion(context, "198.51.100.21", DateTimeOffset.UtcNow, "wrong-key-for-test");

        Assert.Equal("203.0.113.8", ClientIpAddress.Get(context));
    }

    [Fact]
    public void Invalid_signed_assertion_from_trusted_peer_falls_back_to_resolved_peer()
    {
        var context = CreateContext("10.244.0.20");
        context.Connection.RemoteIpAddress = IPAddress.Parse("198.51.100.21");
        context.Items["OriginalRemoteIpAddress"] = IPAddress.Parse("10.244.0.20");
        context.Request.Headers["X-Forwarded-For"] = "203.0.113.99";
        AddAssertion(context, "198.51.100.27", DateTimeOffset.UtcNow, "invalid-key-for-test");

        Assert.Equal("198.51.100.21", ClientIpAddress.Get(context));
    }

    [Fact]
    public void Uses_waf_validated_address_when_no_ui_assertion_is_present()
    {
        var context = CreateContext("10.244.0.20");
        context.Request.Headers["X-Talon-Trusted-Client-IP"] = "198.51.100.22";

        Assert.Equal("198.51.100.22", ClientIpAddress.Get(context));
    }

    private static DefaultHttpContext CreateContext(string remoteIp)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["TrustedClientIp:SigningKey"] = Key,
            ["TrustedClientIp:TrustedProxyNetworks"] = "10.244.0.0/24"
        }).Build();
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse(remoteIp);
        context.Items["OriginalRemoteIpAddress"] = context.Connection.RemoteIpAddress;
        context.RequestServices = new ServiceCollection().AddSingleton<IConfiguration>(configuration).BuildServiceProvider();
        return context;
    }

    private static void AddAssertion(DefaultHttpContext context, string address, DateTimeOffset timestamp, string key)
    {
        context.Request.Headers[TrustedClientIpAssertion.IpHeader] = address;
        context.Request.Headers[TrustedClientIpAssertion.TimestampHeader] = timestamp.ToUnixTimeSeconds().ToString();
        context.Request.Headers[TrustedClientIpAssertion.SignatureHeader] = TrustedClientIpAssertion.Sign(address, key, timestamp);
    }
}

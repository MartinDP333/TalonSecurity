using API.Services;
using Microsoft.AspNetCore.Http;
using System.Security.Claims;
using Xunit;

namespace Isolation.Tests;

public sealed class AuditRequestContextResolverTests
{
    private readonly AuditRequestContextResolver _resolver = new();

    [Fact]
    public void Resolves_request_ip_method_path_and_claim_name()
    {
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("203.0.113.15");
        context.Request.Method = "POST";
        context.Request.Path = "/api/auth/login";
        context.User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", "signed-in-user") }, "test"));

        var resolved = _resolver.Resolve(context, null);

        Assert.Equal("203.0.113.15", resolved.SourceIp);
        Assert.Equal("POST", resolved.HttpMethod);
        Assert.Equal("/api/auth/login", resolved.RequestPath);
        Assert.Equal("signed-in-user", resolved.UserName);
        Assert.False(resolved.AdminLoginVerified);
    }

    [Fact]
    public void Verified_login_ip_and_explicit_username_override_request_fallbacks()
    {
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("203.0.113.15");
        context.Items["VerifiedLoginSourceIp"] = "198.51.100.22";
        context.Items["AdminLoginVerified"] = true;
        context.User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", "claim-user") }, "test"));

        var resolved = _resolver.Resolve(context, "explicit-user");

        Assert.Equal("198.51.100.22", resolved.SourceIp);
        Assert.Equal("explicit-user", resolved.UserName);
        Assert.True(resolved.AdminLoginVerified);
    }

    [Fact]
    public void Handles_missing_http_context_for_background_audit()
    {
        var resolved = _resolver.Resolve(null, null);

        Assert.Null(resolved.SourceIp);
        Assert.Equal("INTERNAL", resolved.HttpMethod);
        Assert.Equal(string.Empty, resolved.RequestPath);
        Assert.Null(resolved.UserName);
        Assert.False(resolved.AdminLoginVerified);
    }
}

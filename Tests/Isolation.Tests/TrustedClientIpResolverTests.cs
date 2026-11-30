using API;
using API.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.DependencyInjection;
using System.Net;
using Xunit;

namespace Isolation.Tests;

public sealed class TrustedClientIpResolverTests
{
    private const string Secret = "test-only-trusted-ip-signing-key-at-least-32-bytes";
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

    [Fact]
    public void Accepts_signed_user_ip_only_from_configured_ui_proxy_network()
    {
        var context = NewContext("10.244.0.29", "127.0.0.1");
        AddProof(context, "127.0.0.1");
        var resolver = CreateResolver("10.244.0.0/24");

        Assert.True(resolver.TryResolve(context, out var ip));
        Assert.Equal("127.0.0.1", ip);
        Assert.Equal("127.0.0.1", ClientIpAddress.Get(context));
    }

    [Fact]
    public void Falls_back_to_peer_ip_for_untrusted_source_or_invalid_proof()
    {
        var untrusted = NewContext("10.99.0.2", "198.51.100.1");
        AddProof(untrusted, "127.0.0.1");
        Assert.Equal("10.99.0.2", ClientIpAddress.Get(untrusted));

        var badProof = NewContext("10.244.0.29", "198.51.100.1");
        badProof.Request.Headers[Shared.TrustedClientIpProof.IpHeader] = "127.0.0.1";
        badProof.Request.Headers[Shared.TrustedClientIpProof.TimestampHeader] = Now.ToUnixTimeSeconds().ToString();
        badProof.Request.Headers[Shared.TrustedClientIpProof.SignatureHeader] = "invalid";
        Assert.Equal("10.244.0.29", ClientIpAddress.Get(badProof));
    }

    [Fact]
    public void Ignores_unsigned_forwarded_headers_on_direct_requests()
    {
        var context = NewContext("192.0.2.40", "127.0.0.1");
        context.Request.Headers["X-Forwarded-For"] = "127.0.0.1";

        Assert.Equal("192.0.2.40", ClientIpAddress.Get(context));
    }

    private static TrustedClientIpResolver CreateResolver(string proxyCidr)
        => new(Options.Create(new TrustedClientIpOptions { SigningKey = Secret, TrustedUiPodCidr = proxyCidr }), new FrozenTimeProvider(Now));

    private static DefaultHttpContext NewContext(string remoteIp, string clientIp)
    {
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse(remoteIp);
        context.Request.Headers["X-Forwarded-For"] = clientIp;
        context.RequestServices = new Microsoft.Extensions.DependencyInjection.ServiceCollection()
            .AddSingleton<ITrustedClientIpResolver>(CreateResolver("10.244.0.0/24"))
            .BuildServiceProvider();
        return context;
    }

    private static void AddProof(HttpContext context, string ip)
    {
        var timestamp = Now.ToUnixTimeSeconds();
        context.Request.Headers[Shared.TrustedClientIpProof.IpHeader] = ip;
        context.Request.Headers[Shared.TrustedClientIpProof.TimestampHeader] = timestamp.ToString();
        context.Request.Headers[Shared.TrustedClientIpProof.SignatureHeader] = Shared.TrustedClientIpProof.Sign(ip, timestamp, Secret);
    }

    private sealed class FrozenTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}

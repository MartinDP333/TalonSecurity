using System.Net;
using API;
using API.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Isolation.Tests;

public sealed class ClientIpTrustTests
{
    private const string TestSecret = "test-only-trusted-ip-signing-key-at-least-32-bytes";

    [Fact]
    public void Signed_ip_is_accepted_from_configured_ui_pod()
    {
        var context = CreateContext("10.244.0.29");
        AddProof(context, "127.0.0.1");

        Assert.Equal("127.0.0.1", ClientIpAddress.Get(context));
    }

    [Fact]
    public void Forged_forwarded_and_unsigned_talon_headers_are_ignored()
    {
        var context = CreateContext("10.244.0.29");
        context.Request.Headers["X-Forwarded-For"] = "127.0.0.1";
        context.Request.Headers[Shared.TrustedClientIpProof.IpHeader] = "127.0.0.1";

        Assert.Equal("10.244.0.29", ClientIpAddress.Get(context));
    }

    [Fact]
    public void Even_valid_signature_is_ignored_from_outside_ui_pod_network()
    {
        var context = CreateContext("10.245.0.29");
        AddProof(context, "127.0.0.1");

        Assert.Equal("10.245.0.29", ClientIpAddress.Get(context));
    }

    [Fact]
    public void Captured_forwarded_peer_address_is_used_after_trusted_forwarded_header_processing()
    {
        var context = CreateContext("127.0.0.1");
        context.Items["BrowserClientIp"] = "127.0.0.1";
        context.Connection.RemoteIpAddress = IPAddress.Parse("127.0.0.1");

        Assert.Equal("127.0.0.1", ClientIpAddress.Get(context));
    }

    private static DefaultHttpContext CreateContext(string remoteIp)
    {
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse(remoteIp);
        var resolver = new TrustedClientIpResolver(
            Options.Create(new TrustedClientIpOptions { SigningKey = TestSecret, TrustedUiPodCidr = "10.244.0.0/24" }),
            TimeProvider.System);
        context.RequestServices = new ServiceCollection()
            .AddSingleton<ITrustedClientIpResolver>(resolver)
            .BuildServiceProvider();
        return context;
    }

    private static void AddProof(HttpContext context, string ip)
    {
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        context.Request.Headers[Shared.TrustedClientIpProof.IpHeader] = ip;
        context.Request.Headers[Shared.TrustedClientIpProof.TimestampHeader] = timestamp.ToString();
        context.Request.Headers[Shared.TrustedClientIpProof.SignatureHeader] = Shared.TrustedClientIpProof.Sign(ip, timestamp, TestSecret);
    }
}

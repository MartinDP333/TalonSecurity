using Shared;
using Xunit;

namespace Isolation.Tests;

public sealed class TrustedClientIpAssertionTests
{
    [Fact]
    public void Valid_recent_signature_verifies_and_normalizes_ipv4_mapped_address()
    {
        var now = DateTimeOffset.UtcNow;
        const string ip = "::ffff:203.0.113.17";
        const string key = "test-only-signing-key-with-sufficient-length";
        var timestamp = now.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture);
        var signature = TrustedClientIpAssertion.Sign(ip, key, now);

        Assert.True(TrustedClientIpAssertion.TryValidate(ip, timestamp, signature, key, now, out var normalized));
        Assert.Equal("203.0.113.17", normalized);
    }

    [Fact]
    public void Invalid_signature_or_stale_timestamp_is_rejected()
    {
        var now = DateTimeOffset.UtcNow;
        const string ip = "203.0.113.17";
        const string key = "test-only-signing-key-with-sufficient-length";
        var stale = now.AddMinutes(-3);
        var staleSignature = TrustedClientIpAssertion.Sign(ip, key, stale);

        Assert.False(TrustedClientIpAssertion.TryValidate(ip, stale.ToUnixTimeSeconds().ToString(), staleSignature, key, now, out _));
        Assert.False(TrustedClientIpAssertion.TryValidate(ip, now.ToUnixTimeSeconds().ToString(), "forged", key, now, out _));
    }
}

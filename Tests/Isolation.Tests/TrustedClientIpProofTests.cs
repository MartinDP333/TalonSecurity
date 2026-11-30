using Shared;
using Xunit;

namespace Isolation.Tests;

public sealed class TrustedClientIpProofTests
{
    private const string Secret = "test-only-trusted-ip-signing-key-at-least-32-bytes";

    [Fact]
    public void Valid_recent_signature_resolves_canonical_user_ip()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        var timestamp = now.ToUnixTimeSeconds();
        var signature = TrustedClientIpProof.Sign("127.0.0.1", timestamp, Secret);

        var accepted = TrustedClientIpProof.TryValidate("127.0.0.1", timestamp.ToString(), signature, Secret, now, out var ip);

        Assert.True(accepted);
        Assert.Equal("127.0.0.1", ip);
    }

    [Fact]
    public void Unsigned_or_tampered_address_is_rejected()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        var timestamp = now.ToUnixTimeSeconds();
        var signature = TrustedClientIpProof.Sign("127.0.0.1", timestamp, Secret);

        Assert.False(TrustedClientIpProof.TryValidate("198.51.100.8", timestamp.ToString(), signature, Secret, now, out _));
        Assert.False(TrustedClientIpProof.TryValidate("127.0.0.1", timestamp.ToString(), "00", Secret, now, out _));
        Assert.False(TrustedClientIpProof.TryValidate("127.0.0.1", timestamp.ToString(), signature, null, now, out _));
    }

    [Fact]
    public void Expired_and_future_proofs_are_rejected()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        var oldTimestamp = now.AddMinutes(-3).ToUnixTimeSeconds();
        var futureTimestamp = now.AddMinutes(3).ToUnixTimeSeconds();

        Assert.False(TrustedClientIpProof.TryValidate("127.0.0.1", oldTimestamp.ToString(),
            TrustedClientIpProof.Sign("127.0.0.1", oldTimestamp, Secret), Secret, now, out _));
        Assert.False(TrustedClientIpProof.TryValidate("127.0.0.1", futureTimestamp.ToString(),
            TrustedClientIpProof.Sign("127.0.0.1", futureTimestamp, Secret), Secret, now, out _));
    }
}

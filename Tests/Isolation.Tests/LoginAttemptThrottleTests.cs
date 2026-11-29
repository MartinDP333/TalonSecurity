using API.Services;
using Xunit;

namespace Isolation.Tests;

public sealed class LoginAttemptThrottleTests
{
    [Fact]
    public void Cooldown_is_applied_to_same_account_and_ip_and_expires()
    {
        var throttle = new LoginAttemptThrottle();
        var start = DateTimeOffset.UtcNow;

        for (var attempt = 0; attempt < LoginAttemptThrottle.AccountIpLimit; attempt++)
            Assert.True(throttle.TryAcquire("student", "203.0.113.10", start.AddSeconds(attempt), out _));

        Assert.False(throttle.TryAcquire("STUDENT", "203.0.113.10", start.AddSeconds(10), out var retry));
        Assert.Equal(LoginAttemptThrottle.AccountIpCooldown, retry);
        Assert.True(throttle.TryAcquire("student", "203.0.113.10", start.Add(LoginAttemptThrottle.AccountIpCooldown).AddSeconds(11), out _));
    }

    [Fact]
    public void Different_account_or_ip_gets_a_separate_pair_bucket()
    {
        var throttle = new LoginAttemptThrottle();
        var start = DateTimeOffset.UtcNow;
        for (var attempt = 0; attempt < LoginAttemptThrottle.AccountIpLimit; attempt++)
            Assert.True(throttle.TryAcquire("student", "203.0.113.10", start.AddSeconds(attempt), out _));

        Assert.False(throttle.TryAcquire("student", "203.0.113.10", start.AddSeconds(10), out _));
        Assert.True(throttle.TryAcquire("another-student", "203.0.113.10", start.AddSeconds(10), out _));
        Assert.True(throttle.TryAcquire("student", "203.0.113.11", start.AddSeconds(10), out _));
    }

    [Fact]
    public void Ip_limit_also_cools_down_many_distinct_account_names()
    {
        var throttle = new LoginAttemptThrottle();
        var start = DateTimeOffset.UtcNow;
        for (var attempt = 0; attempt < LoginAttemptThrottle.IpLimit; attempt++)
            Assert.True(throttle.TryAcquire($"student-{attempt}", "203.0.113.12", start.AddSeconds(attempt), out _));

        Assert.False(throttle.TryAcquire("student-over-limit", "203.0.113.12", start.AddSeconds(35), out var retry));
        Assert.Equal(LoginAttemptThrottle.IpCooldown, retry);
    }
}

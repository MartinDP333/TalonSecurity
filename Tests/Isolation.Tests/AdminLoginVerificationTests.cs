using Domain.Entities;
using Xunit;

namespace Isolation.Tests;

public sealed class AdminLoginVerificationTests
{
    private static readonly Guid TenantId = Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
    private static readonly Guid SiteTenantId = Guid.Parse("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");

    [Fact]
    public void Code_is_salted_and_confirmation_is_one_time()
    {
        const string code = "004219";
        var verification = Create(code, DateTime.UtcNow.AddMinutes(10));

        Assert.NotEqual(code, verification.CodeHash);
        Assert.Equal(0, verification.AttemptCount);
        Assert.True(verification.IsUsable(DateTime.UtcNow));
        Assert.True(verification.TryConfirm(code, DateTime.UtcNow));
        Assert.False(verification.IsUsable(DateTime.UtcNow));
        Assert.False(verification.TryConfirm(code, DateTime.UtcNow));
    }

    [Fact]
    public void Wrong_code_attempts_lock_verification_after_five_tries()
    {
        var verification = Create("681402", DateTime.UtcNow.AddMinutes(10));
        for (var attempt = 1; attempt <= AdminLoginVerification.MaximumAttempts; attempt++)
        {
            Assert.False(verification.TryConfirm("999999", DateTime.UtcNow));
            Assert.Equal(attempt, verification.AttemptCount);
        }
        Assert.False(verification.IsUsable(DateTime.UtcNow));
        Assert.False(verification.TryConfirm("681402", DateTime.UtcNow));
    }

    [Fact]
    public void Expired_code_cannot_confirm_or_increment_attempts()
    {
        var verification = Create("681402", DateTime.UtcNow.AddMinutes(-1));
        Assert.False(verification.IsUsable(DateTime.UtcNow));
        Assert.False(verification.TryConfirm("681402", DateTime.UtcNow));
        Assert.Equal(0, verification.AttemptCount);
    }

    [Fact]
    public void Invalid_code_format_is_counted_as_an_attempt()
    {
        var verification = Create("681402", DateTime.UtcNow.AddMinutes(10));
        Assert.False(verification.TryConfirm("12345x", DateTime.UtcNow));
        Assert.Equal(1, verification.AttemptCount);
    }

    [Fact]
    public void Standard_user_challenge_can_be_confirmed_without_admin_specific_state()
    {
        var verification = new AdminLoginVerification(TenantId, "Alpha", "viewer-user", "viewer@example.test",
            "203.0.113.9", "alpha.example.test", SiteTenantId, "005731", DateTime.UtcNow.AddMinutes(10));
        Assert.True(verification.TryConfirm("005731", DateTime.UtcNow));
        Assert.False(verification.IsUsable(DateTime.UtcNow));
    }

    private static AdminLoginVerification Create(string code, DateTime expiresAt)
        => new(TenantId, "Alpha", "admin-user", "admin@example.test", "203.0.113.5", "alpha.example.test", SiteTenantId, code, expiresAt);
}

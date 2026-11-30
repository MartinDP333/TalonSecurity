using API.Services;
using Domain.Entities;
using Domain.Enums;
using Infrastructure.Persistence;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Isolation.Tests;

public sealed class AuditServiceTests
{
    [Theory]
    [InlineData("LoginFailure", "Authentication", 401, SeverityLevel.Medium)]
    [InlineData("AuthorizationFailure", "Authorization", 403, SeverityLevel.High)]
    [InlineData("UnhandledException", "Application", 500, SeverityLevel.High)]
    [InlineData("Read", "DatabaseChange", 200, SeverityLevel.Low)]
    [InlineData("Read", "General", 404, SeverityLevel.Medium)]
    [InlineData("Read", "General", 200, SeverityLevel.Low)]
    public void Classifier_preserves_existing_severity_rules(string eventType, string category, int status, SeverityLevel expected)
        => Assert.Equal(expected, new AuditSeverityClassifier().Classify(eventType, category, status));

    [Fact]
    public async Task Login_enricher_escalates_only_first_verified_admin_login_for_same_tenant_and_ip()
    {
        await using var fixture = await SqliteFixture.CreateAsync();
        fixture.Tenant.UseTenant(TenantIsolationApiFactory.AlphaId);
        var enricher = new LoginAuditSeverityEnricher(fixture.Db, TimeProvider.System);

        var first = await enricher.EnrichAsync("LoginSuccess", "alpha-user", TenantIsolationApiFactory.AlphaId,
            "203.0.113.5", true, SeverityLevel.Low, "signed in");
        fixture.Db.SecurityAuditEvents.Add(new SecurityAuditEvent(TenantIsolationApiFactory.AlphaId, "alpha-user", "LoginSuccess",
            "Authentication", "POST", "/login", "203.0.113.5", "ZZ", 200, "prior"));
        await fixture.Db.SaveChangesAsync();

        var returning = await enricher.EnrichAsync("LoginSuccess", "alpha-user", TenantIsolationApiFactory.AlphaId,
            "203.0.113.5", true, SeverityLevel.Low, "signed in");
        var unverified = await enricher.EnrichAsync("LoginSuccess", "new-user", TenantIsolationApiFactory.AlphaId,
            "203.0.113.6", false, SeverityLevel.Low, "signed in");

        Assert.Equal(SeverityLevel.High, first.Severity);
        Assert.Contains("first successful admin login", first.Details);
        Assert.Equal(SeverityLevel.Low, returning.Severity);
        Assert.Equal(SeverityLevel.Low, unverified.Severity);
    }

    [Fact]
    public async Task Login_failure_enricher_increments_severity_at_existing_thresholds()
    {
        await using var fixture = await SqliteFixture.CreateAsync();
        fixture.Tenant.UseTenant(TenantIsolationApiFactory.AlphaId);
        for (var i = 0; i < 2; i++)
        {
            fixture.Db.SecurityAuditEvents.Add(new SecurityAuditEvent(TenantIsolationApiFactory.AlphaId, "someone", "LoginFailure",
                "Authentication", "POST", "/login", "203.0.113.9", "ZZ", 401, "failed", SeverityLevel.Medium));
        }
        await fixture.Db.SaveChangesAsync();
        var enricher = new LoginAuditSeverityEnricher(fixture.Db, TimeProvider.System);

        var third = await enricher.EnrichAsync("LoginFailure", "someone", TenantIsolationApiFactory.AlphaId,
            "203.0.113.9", false, SeverityLevel.Medium, "failed");
        for (var i = 0; i < 2; i++)
        {
            fixture.Db.SecurityAuditEvents.Add(new SecurityAuditEvent(TenantIsolationApiFactory.AlphaId, "someone", "LoginFailure",
                "Authentication", "POST", "/login", "203.0.113.9", "ZZ", 401, "failed", SeverityLevel.Medium));
        }
        await fixture.Db.SaveChangesAsync();
        var fifth = await enricher.EnrichAsync("LoginFailure", "someone", TenantIsolationApiFactory.AlphaId,
            "203.0.113.9", false, SeverityLevel.Medium, "failed");

        Assert.Equal(SeverityLevel.High, third.Severity);
        Assert.Contains("3", third.Details);
        Assert.Equal(SeverityLevel.Critical, fifth.Severity);
    }

    [Fact]
    public async Task Notification_queue_adds_email_only_for_high_login_with_matching_audit_rule()
    {
        await using var fixture = await SqliteFixture.CreateAsync();
        fixture.Tenant.UseTenant(TenantIsolationApiFactory.AlphaId);
        fixture.Db.AlertRules.Add(new AlertRule(TenantIsolationApiFactory.AlphaId, "login alert", "Any", "alerts@example.test", eventSources: "Audit"));
        await fixture.Db.SaveChangesAsync();
        fixture.Db.ChangeTracker.Clear();
        var queue = new AuditNotificationQueue(fixture.Db);
        var audit = new SecurityAuditEvent(TenantIsolationApiFactory.AlphaId, "alpha-user", "LoginSuccess", "Authentication",
            "POST", "/login", "203.0.113.5", "DK", 200, "first login", SeverityLevel.High);

        await queue.QueueForAsync(audit);
        await fixture.Db.SaveChangesAsync();

        var notification = await fixture.Db.Notifications.IgnoreQueryFilters().SingleAsync();
        Assert.Equal("alerts@example.test", notification.Destination);
        Assert.Contains("LoginSuccess", notification.Message);
    }

    private sealed class SqliteFixture : IAsyncDisposable
    {
        private readonly SqliteConnection _connection;
        public SecurityDbContext Db { get; }
        public Infrastructure.Services.CurrentTenantService Tenant { get; }

        private SqliteFixture(SqliteConnection connection, SecurityDbContext db, Infrastructure.Services.CurrentTenantService tenant)
            => (_connection, Db, Tenant) = (connection, db, tenant);

        public static async Task<SqliteFixture> CreateAsync()
        {
            var connection = new SqliteConnection("Data Source=:memory:");
            await connection.OpenAsync();
            var options = new DbContextOptionsBuilder<SecurityDbContext>().UseSqlite(connection).Options;
            var tenant = new Infrastructure.Services.CurrentTenantService();
            var db = new SecurityDbContext(options, tenant);
            await db.Database.EnsureCreatedAsync();
            db.Tenants.AddRange(new Tenant(TenantIsolationApiFactory.AlphaId, "Alpha"), new Tenant(TenantIsolationApiFactory.BetaId, "Beta"));
            tenant.UseTenant(TenantIsolationApiFactory.AlphaId);
            using (tenant.AllowCrossTenantWrites()) await db.SaveChangesAsync();
            db.ChangeTracker.Clear();
            return new SqliteFixture(connection, db, tenant);
        }

        public async ValueTask DisposeAsync()
        {
            await Db.DisposeAsync();
            await _connection.DisposeAsync();
        }
    }
}

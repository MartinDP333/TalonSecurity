using System.Net;
using API.Services;
using Domain.Entities;
using Domain.Enums;
using Infrastructure.Persistence;
using Infrastructure.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Isolation.Tests;

[CollectionDefinition("Admin first-seen IP tests", DisableParallelization = true)]
public sealed class AdminFirstSeenIpTestCollection { }

[Collection("Admin first-seen IP tests")]
public sealed class AdminFirstSeenIpTests : IClassFixture<TenantIsolationApiFactory>
{
    private readonly TenantIsolationApiFactory _factory;
    public AdminFirstSeenIpTests(TenantIsolationApiFactory factory) => _factory = factory;

    [Fact]
    public async Task First_seen_admin_ip_is_high_and_matching_audit_rule_queues_email()
    {
        const string ip = "203.0.113.150";
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SecurityDbContext>();
        await ResetAuditRuleStateAsync(db);
        _factory.TenantContext.UseTenant(TenantIsolationApiFactory.AlphaId);
        db.AlertRules.Add(new AlertRule(TenantIsolationApiFactory.AlphaId, "First-seen admin IP", "Any",
            "admin-alerts@example.test", "High,Critical", "Audit"));
        db.SecurityAuditEvents.Add(new SecurityAuditEvent(TenantIsolationApiFactory.BetaId, "alpha-user",
            "LoginSuccess", "Authentication", "POST", "/api/auth/login", ip, "ZZ", 200, "Other tenant history"));
        db.SecurityAuditEvents.Add(new SecurityAuditEvent(TenantIsolationApiFactory.AlphaId, "different-user",
            "LoginSuccess", "Authentication", "POST", "/api/auth/login", ip, "ZZ", 200, "Other account history"));
        using (_factory.TenantContext.AllowCrossTenantWrites())
            await db.SaveChangesAsync();
        var seededRule = await db.AlertRules.AsNoTracking().SingleAsync(x => x.RuleName == "First-seen admin IP");
        Assert.Equal("Audit", seededRule.EventSources);
        Assert.Equal("High,Critical", seededRule.SeverityFilter);
        Assert.True(seededRule.MatchesAudit("LoginSuccess", "/api/auth/login", ip, SeverityLevel.High));

        await WriteAdminLoginAsync(scope.ServiceProvider, ip, isAdmin: true);

        var login = await db.SecurityAuditEvents.IgnoreQueryFilters().AsNoTracking()
            .Where(x => x.TenantId == TenantIsolationApiFactory.AlphaId && x.UserName == "alpha-user" && x.SourceIp == ip && x.EventType == "LoginSuccess")
            .OrderByDescending(x => x.OccurredAt).FirstAsync();
        Assert.Equal(SeverityLevel.High, login.Severity);
        Assert.Contains("first successful admin login", login.Details, StringComparison.OrdinalIgnoreCase);
        await using var verifyScope = _factory.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<SecurityDbContext>();
        Assert.True(await verifyDb.Notifications.IgnoreQueryFilters().AsNoTracking()
            .AnyAsync(x => x.TenantId == TenantIsolationApiFactory.AlphaId && x.Destination == "admin-alerts@example.test" && !x.IsSent));
    }

    [Fact]
    public async Task Previously_seen_admin_ip_is_low_and_does_not_queue_email()
    {
        const string ip = "203.0.113.151";
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SecurityDbContext>();
        await ResetAuditRuleStateAsync(db);
        _factory.TenantContext.UseTenant(TenantIsolationApiFactory.AlphaId);
        db.AlertRules.Add(new AlertRule(TenantIsolationApiFactory.AlphaId, "First-seen admin IP", "Any",
            "admin-alerts-known@example.test", "High,Critical", "Audit"));
        db.SecurityAuditEvents.Add(new SecurityAuditEvent(TenantIsolationApiFactory.AlphaId, "alpha-user",
            "LoginSuccess", "Authentication", "POST", "/api/auth/login", ip, "ZZ", 200, "Prior login"));
        await db.SaveChangesAsync();

        await WriteAdminLoginAsync(scope.ServiceProvider, ip, isAdmin: true);

        var latest = await db.SecurityAuditEvents.IgnoreQueryFilters().AsNoTracking()
            .Where(x => x.TenantId == TenantIsolationApiFactory.AlphaId && x.UserName == "alpha-user" && x.SourceIp == ip && x.EventType == "LoginSuccess")
            .OrderByDescending(x => x.OccurredAt).FirstAsync();
        Assert.Equal(SeverityLevel.Low, latest.Severity);
        Assert.DoesNotContain("first successful admin login", latest.Details, StringComparison.OrdinalIgnoreCase);
        Assert.False(await db.Notifications.IgnoreQueryFilters().AsNoTracking()
            .AnyAsync(x => x.TenantId == TenantIsolationApiFactory.AlphaId && x.Destination == "admin-alerts-known@example.test"));
    }

    [Fact]
    public async Task Forget_admin_ips_removes_known_ips_and_invalidates_pending_codes_but_keeps_audit_history()
    {
        const string ip = "198.51.100.254";
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SecurityDbContext>();
        var pending = new AdminLoginVerification(TenantIsolationApiFactory.AlphaId, "Alpha", "alpha-user",
            "alpha-admin@example.test", ip, "webshop.talon.test", TenantIsolationApiFactory.AlphaId,
            "123456", DateTime.UtcNow.AddMinutes(10));
        db.AdminKnownIps.AddRange(
            new AdminKnownIp(TenantIsolationApiFactory.AlphaId, "alpha-user", ip),
            new AdminKnownIp(TenantIsolationApiFactory.BetaId, "alpha-user", ip));
        var betaPending = new AdminLoginVerification(TenantIsolationApiFactory.BetaId, "Beta", "alpha-user",
            "alpha-admin@example.test", ip, "bank.talon.test", TenantIsolationApiFactory.BetaId,
            "654321", DateTime.UtcNow.AddMinutes(10));
        db.AdminLoginVerifications.Add(betaPending);
        db.AdminLoginVerifications.Add(pending);
        db.SecurityAuditEvents.Add(new SecurityAuditEvent(TenantIsolationApiFactory.AlphaId, "alpha-user",
            "LoginSuccess", "Authentication", "POST", "/api/auth/login", ip, "ZZ", 200, "Historical login"));
        using (_factory.TenantContext.UseTenant(TenantIsolationApiFactory.AlphaId))
        using (_factory.TenantContext.AllowCrossTenantWrites())
            await db.SaveChangesAsync();

        var service = scope.ServiceProvider.GetRequiredService<Application.Interfaces.IPlatformAdminService>();
        var removed = await service.ForgetAdminIpsAsync("alpha-user");

        Assert.Equal(2, removed);
        Assert.False(await db.AdminKnownIps.IgnoreQueryFilters().AnyAsync(x => x.UserName == "alpha-user" && x.IpAddress == ip));
        Assert.True((await db.AdminLoginVerifications.IgnoreQueryFilters().SingleAsync(x => x.Id == pending.Id)).ConfirmedAt.HasValue);
        Assert.True((await db.AdminLoginVerifications.IgnoreQueryFilters().SingleAsync(x => x.Id == betaPending.Id)).ConfirmedAt.HasValue);
        Assert.True(await db.SecurityAuditEvents.IgnoreQueryFilters().AnyAsync(x => x.TenantId == TenantIsolationApiFactory.AlphaId
            && x.UserName == "alpha-user" && x.SourceIp == ip && x.Details == "Historical login"));
    }

    private async Task ResetAuditRuleStateAsync(SecurityDbContext db)
    {
        using (_factory.TenantContext.UseTenant(TenantIsolationApiFactory.AlphaId))
        using (_factory.TenantContext.AllowCrossTenantWrites())
        {
            db.Notifications.RemoveRange(await db.Notifications.IgnoreQueryFilters().ToListAsync());
            db.AlertRules.RemoveRange(await db.AlertRules.IgnoreQueryFilters().ToListAsync());
            db.SecurityAuditEvents.RemoveRange(await db.SecurityAuditEvents.IgnoreQueryFilters().ToListAsync());
            await db.SaveChangesAsync();
            db.ChangeTracker.Clear();
        }
    }

    private static async Task WriteAdminLoginAsync(IServiceProvider services, string ip, bool isAdmin)
    {
        var tenant = services.GetRequiredService<Application.Interfaces.ICurrentTenantService>();
        var httpAccessor = services.GetRequiredService<IHttpContextAccessor>();
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse(ip);
        context.Request.Method = "POST";
        context.Request.Path = "/api/auth/login";
        context.Items["AdminLogin"] = isAdmin;
        context.Items["AdminLoginVerified"] = isAdmin;
        httpAccessor.HttpContext = context;
        try
        {
            var logger = new CapturingLogger();
            var audit = new SecurityAuditLogger(
                services.GetRequiredService<SecurityDbContext>(), tenant, httpAccessor, logger,
                services.GetRequiredService<GeoIpCountryLookup>(),
                new AuditSeverityClassifier(),
                services.GetRequiredService<ILoginAuditSeverityEnricher>(),
                services.GetRequiredService<IAuditNotificationQueue>(),
                new AuditRequestContextResolver());
            await audit.WriteAsync("LoginSuccess", "Authentication", "Admin signed in", 200,
                "alpha-user", TenantIsolationApiFactory.AlphaId);
            Assert.Empty(logger.Errors);
        }
        finally
        {
            httpAccessor.HttpContext = null;
        }
    }

    private sealed class CapturingLogger : ILogger<SecurityAuditLogger>
    {
        public List<Exception> Errors { get; } = new();
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (exception is not null) Errors.Add(exception);
        }
    }
}

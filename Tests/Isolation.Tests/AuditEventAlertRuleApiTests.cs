using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Domain.Entities;
using Domain.Enums;
using Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Isolation.Tests;

public sealed class AuditEventAlertRuleApiTests : IClassFixture<TenantIsolationApiFactory>
{
    private readonly TenantIsolationApiFactory _factory;

    public AuditEventAlertRuleApiTests(TenantIsolationApiFactory factory) => _factory = factory;

    [Fact]
    public async Task Matching_audit_event_rule_queues_email_for_selected_severity_and_preserves_tenant_severity()
    {
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SecurityDbContext>();
            _factory.TenantContext.UseTenant(TenantIsolationApiFactory.AlphaId);
            using (_factory.TenantContext.AllowCrossTenantWrites())
            {
                db.AlertRules.Add(new AlertRule(
                    TenantIsolationApiFactory.AlphaId,
                    "High authorization audit email",
                    "AttackTypeExact:AuthorizationFailure",
                    "alpha-audit-alerts@example.test",
                    "High,Critical",
                    "Audit"));
                db.AlertRules.Add(new AlertRule(
                    TenantIsolationApiFactory.BetaId,
                    "Beta only rule",
                    "Any",
                    "beta-alerts@example.test",
                    "Any",
                    "Both"));
                await db.SaveChangesAsync();
            }
        }

        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Host = "webshop.talon.test";
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            TenantIsolationApiFactory.CreateToken("alpha-user", TenantIsolationApiFactory.AlphaId,
                TenantIsolationApiFactory.AlphaId, "webshop.talon.test", role: "Admin"));

        var highResponse = await client.PostAsJsonAsync("/api/ingest/audit-events", new
        {
            eventType = "AuthorizationFailure",
            category = "Authorization",
            httpMethod = "POST",
            requestPath = "/admin/settings",
            userName = "site-admin",
            sourceIp = "203.0.113.101",
            statusCode = 403,
            details = "Unauthorized admin action",
            severity = "High"
        });
        var lowResponse = await client.PostAsJsonAsync("/api/ingest/audit-events", new
        {
            eventType = "AuthorizationFailure",
            category = "Authorization",
            httpMethod = "POST",
            requestPath = "/admin/profile",
            userName = "site-admin",
            sourceIp = "203.0.113.102",
            statusCode = 403,
            details = "Low severity event should not email",
            severity = "Low"
        });

        Assert.Equal(HttpStatusCode.Accepted, highResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, lowResponse.StatusCode);
        await using var resultScope = _factory.Services.CreateAsyncScope();
        var resultDb = resultScope.ServiceProvider.GetRequiredService<SecurityDbContext>();
        var savedHigh = await resultDb.SecurityAuditEvents.IgnoreQueryFilters()
            .SingleAsync(x => x.TenantId == TenantIsolationApiFactory.AlphaId && x.SourceIp == "203.0.113.101");
        Assert.Equal(SeverityLevel.High, savedHigh.Severity);
        Assert.False(await resultDb.Notifications.IgnoreQueryFilters()
            .AnyAsync(x => x.TenantId == TenantIsolationApiFactory.AlphaId && x.Message.Contains("203.0.113.102")));
        var queued = await resultDb.Notifications.IgnoreQueryFilters()
            .SingleAsync(x => x.TenantId == TenantIsolationApiFactory.AlphaId && x.Destination == "alpha-audit-alerts@example.test");
        Assert.Null(queued.ThreatLogId);
        Assert.False(queued.IsSent);
        Assert.False(await resultDb.Notifications.IgnoreQueryFilters()
            .AnyAsync(x => x.TenantId == TenantIsolationApiFactory.BetaId && x.Destination == "beta-alerts@example.test"));
        var auditOnlyRule = await resultDb.AlertRules.IgnoreQueryFilters().AsNoTracking()
            .SingleAsync(x => x.TenantId == TenantIsolationApiFactory.AlphaId && x.EventSources == "Audit");
        Assert.True(auditOnlyRule.MatchesAudit("AuthorizationFailure", "/admin/settings", "203.0.113.101", SeverityLevel.High));
        Assert.False(auditOnlyRule.Matches("AuthorizationFailure", "/admin/settings", "203.0.113.101", SeverityLevel.High));
        var bothRule = new AlertRule(TenantIsolationApiFactory.AlphaId, "Both sources", "Any", eventSources: "Both");
        Assert.True(bothRule.MatchesAudit("AuthorizationFailure", "/admin/settings", "203.0.113.101", SeverityLevel.High));
        Assert.True(bothRule.Matches("SQL Injection", "/", "203.0.113.101", SeverityLevel.High));
    }
}

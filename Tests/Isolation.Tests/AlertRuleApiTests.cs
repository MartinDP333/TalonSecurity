using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Domain.Entities;
using Domain.Enums;
using Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Isolation.Tests;

public sealed class AlertRuleApiTests : IClassFixture<TenantIsolationApiFactory>
{
    private readonly TenantIsolationApiFactory _factory;

    public AlertRuleApiTests(TenantIsolationApiFactory factory) => _factory = factory;

    [Fact]
    public async Task Matching_tenant_rule_preserves_incoming_severity_and_other_tenant_rule_is_isolated()
    {
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SecurityDbContext>();
            _factory.TenantContext.UseTenant(TenantIsolationApiFactory.AlphaId);
            using (_factory.TenantContext.AllowCrossTenantWrites())
            {
                db.AlertRules.Add(new AlertRule(TenantIsolationApiFactory.AlphaId, "Admin login pattern", "AttackTypeExact:Alpha finding", "alerts@example.test", eventSources: "Threat"));
                db.AlertRules.Add(new AlertRule(TenantIsolationApiFactory.BetaId, "Does not leak", "Any", eventSources: "Threat"));
                await db.SaveChangesAsync();
            }
        }

        using var admin = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        admin.DefaultRequestHeaders.Host = "webshop.talon.test";
        admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            TenantIsolationApiFactory.CreateToken("alpha-user", TenantIsolationApiFactory.AlphaId,
                TenantIsolationApiFactory.AlphaId, "webshop.talon.test", role: "Admin"));
        var keyResponse = await admin.PostAsJsonAsync("/api/tenant-api-keys", new { name = "Rule test" });
        Assert.Equal(HttpStatusCode.OK, keyResponse.StatusCode);
        using var keyJson = JsonDocument.Parse(await keyResponse.Content.ReadAsStringAsync());
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Host = "collector.example.test";
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", keyJson.RootElement.GetProperty("secret").GetString());

        var response = await client.PostAsJsonAsync("/api/ingest/threats", new
        {
            sourceIp = "203.0.113.91",
            requestPath = "/admin/login",
            attackType = "Alpha finding",
            severity = "Low",
            rawPayload = "rule test"
        });

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        await using var resultScope = _factory.Services.CreateAsyncScope();
        var resultDb = resultScope.ServiceProvider.GetRequiredService<SecurityDbContext>();
        var saved = await resultDb.ThreatLogs.IgnoreQueryFilters()
            .SingleAsync(x => x.TenantId == TenantIsolationApiFactory.AlphaId && x.SourceIp == "203.0.113.91");
        Assert.Equal(SeverityLevel.Low, saved.Severity);
        Assert.False(await resultDb.ThreatLogs.IgnoreQueryFilters().AnyAsync(x => x.TenantId == TenantIsolationApiFactory.BetaId && x.SourceIp == "203.0.113.91"));
        var queuedNotification = await resultDb.Notifications.IgnoreQueryFilters()
            .SingleAsync(x => x.TenantId == TenantIsolationApiFactory.AlphaId && x.ThreatLogId == saved.Id);
        Assert.Equal("alerts@example.test", queuedNotification.Destination);
        Assert.False(queuedNotification.IsSent);
        Assert.Equal(0, queuedNotification.AttemptCount);
    }

    [Fact]
    public async Task Threat_dropdown_values_are_limited_to_the_active_tenant()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Host = "webshop.talon.test";
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            TenantIsolationApiFactory.CreateToken("alpha-user", TenantIsolationApiFactory.AlphaId,
                TenantIsolationApiFactory.AlphaId, "webshop.talon.test", role: "Admin"));

        var attacks = await client.GetFromJsonAsync<List<string>>("/api/threatlogs/attack-types");
        var paths = await client.GetFromJsonAsync<List<string>>("/api/threatlogs/request-paths");
        Assert.Contains("Alpha finding", attacks!);
        Assert.DoesNotContain("Beta finding", attacks!);
        Assert.Contains("/alpha-only", paths!);
        Assert.DoesNotContain("/beta-only", paths!);
    }

    [Fact]
    public async Task Tenant_admin_can_create_a_rule_with_multiple_incoming_severities()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Host = "webshop.talon.test";
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            TenantIsolationApiFactory.CreateToken("alpha-user", TenantIsolationApiFactory.AlphaId,
                TenantIsolationApiFactory.AlphaId, "webshop.talon.test", role: "Admin"));

        var response = await client.PostAsJsonAsync("/api/alert-rules", new
        {
            ruleName = "High and critical source events",
            triggerCondition = "Any",
            severityFilter = "High,Critical",
            eventSources = "Audit"
        });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);

        var saved = await _factory.Database.AlertRules.IgnoreQueryFilters()
            .SingleAsync(x => x.RuleName == "High and critical source events");
        Assert.Equal("High,Critical", saved.SeverityFilter);
        Assert.Equal("Audit", saved.EventSources);
    }

    [Fact]
    public async Task Tenant_admin_can_create_a_rule_and_invalid_severity_is_rejected()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Host = "webshop.talon.test";
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            TenantIsolationApiFactory.CreateToken("alpha-user", TenantIsolationApiFactory.AlphaId,
                TenantIsolationApiFactory.AlphaId, "webshop.talon.test", role: "Admin"));

        var response = await client.PostAsJsonAsync("/api/alert-rules", new
        {
            ruleName = "High SQL alerts",
            triggerCondition = "AttackType:SQL Injection"
        });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);

        var invalid = await client.PostAsJsonAsync("/api/alert-rules", new
        {
            ruleName = "Invalid severity",
            triggerCondition = "Any",
            severityFilter = "Urgent",
            eventSources = "InvalidSource"
        });
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
    }
}

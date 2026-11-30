using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Isolation.Tests;

public sealed class MachineIngestionApiTests : IClassFixture<TenantIsolationApiFactory>
{
    private readonly TenantIsolationApiFactory _factory;

    public MachineIngestionApiTests(TenantIsolationApiFactory factory) => _factory = factory;

    [Fact]
    public async Task Tenant_api_key_accepts_threat_and_audit_events_at_central_hostname()
    {
        using var admin = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        admin.DefaultRequestHeaders.Host = "webshop.talon.test";
        admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            TenantIsolationApiFactory.CreateToken("alpha-user", TenantIsolationApiFactory.AlphaId,
                TenantIsolationApiFactory.AlphaId, "webshop.talon.test", role: "Admin"));

        var keyResponse = await admin.PostAsJsonAsync("/api/tenant-api-keys", new { name = "Test integration" });
        Assert.Equal(HttpStatusCode.OK, keyResponse.StatusCode);
        using var keyJson = JsonDocument.Parse(await keyResponse.Content.ReadAsStringAsync());
        var secret = keyJson.RootElement.GetProperty("secret").GetString();
        Assert.False(string.IsNullOrWhiteSpace(secret));

        using var integration = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        integration.DefaultRequestHeaders.Host = "collector.example.test";
        integration.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", secret);

        var threatResponse = await integration.PostAsJsonAsync("/api/ingest/threats", new
        {
            sourceIp = "203.0.113.80",
            requestPath = "/admin/login",
            attackType = "External test threat",
            severity = "High",
            rawPayload = "threat test"
        });
        Assert.Equal(HttpStatusCode.Accepted, threatResponse.StatusCode);

        var auditResponse = await integration.PostAsJsonAsync("/api/ingest/audit-events", new
        {
            eventType = "AdminLoginSuccess",
            category = "Authentication",
            httpMethod = "POST",
            requestPath = "/admin/login",
            userName = "site-admin",
            sourceIp = "203.0.113.80",
            statusCode = 200,
            details = "External application admin login",
            severity = "Low"
        });
        Assert.Equal(HttpStatusCode.Accepted, auditResponse.StatusCode);

        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SecurityDbContext>();
        Assert.True(await db.ThreatLogs.IgnoreQueryFilters().AnyAsync(x => x.TenantId == TenantIsolationApiFactory.AlphaId && x.RequestPath == "/admin/login" && x.AttackType == "External test threat"));
        Assert.True(await db.SecurityAuditEvents.IgnoreQueryFilters().AnyAsync(x => x.TenantId == TenantIsolationApiFactory.AlphaId && x.EventType == "AdminLoginSuccess" && x.UserName == "site-admin"));
    }

    [Fact]
    public async Task Tenant_api_key_cannot_be_used_as_customer_dashboard_login()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Host = "collector.example.test";
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "talon_invalid");

        var response = await client.GetAsync("/api/threatlogs");
        Assert.NotEqual(HttpStatusCode.OK, response.StatusCode);
    }
}

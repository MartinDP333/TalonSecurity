using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Isolation.Tests;

public sealed class ThreatIngestionApiTests : IClassFixture<TenantIsolationApiFactory>
{
    private readonly TenantIsolationApiFactory _factory;

    public ThreatIngestionApiTests(TenantIsolationApiFactory factory) => _factory = factory;

    [Fact]
    public async Task Ingestion_uses_authenticated_tenant_and_aggregates_duplicate_events()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var token = TenantIsolationApiFactory.CreateToken("alpha-user", TenantIsolationApiFactory.AlphaId,
            TenantIsolationApiFactory.AlphaId, "webshop.talon.test", role: "Admin");
        client.DefaultRequestHeaders.Host = "webshop.talon.test";
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var payload = new
        {
            sourceIp = "203.0.113.77",
            requestPath = "/curl-ingest",
            attackType = "Test probe",
            severity = "Medium",
            rawPayload = "integration-test"
        };

        var firstResponse = await client.PostAsJsonAsync("/api/ingest/threats", payload);
        var secondResponse = await client.PostAsJsonAsync("/api/ingest/threats", payload);
        Assert.Equal(HttpStatusCode.Accepted, firstResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, secondResponse.StatusCode);

        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SecurityDbContext>();
        var saved = await db.ThreatLogs.IgnoreQueryFilters()
            .SingleAsync(x => x.SourceIp == payload.sourceIp && x.RequestPath == payload.requestPath);
        Assert.Equal(TenantIsolationApiFactory.AlphaId, saved.TenantId);
        Assert.Equal(2, saved.HitCount);
        Assert.Equal("Test probe", saved.AttackType);
    }

    [Fact]
    public async Task Ingestion_rejects_unknown_severity()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var token = TenantIsolationApiFactory.CreateToken("alpha-user", TenantIsolationApiFactory.AlphaId,
            TenantIsolationApiFactory.AlphaId, "webshop.talon.test", role: "Admin");
        client.DefaultRequestHeaders.Host = "webshop.talon.test";
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await client.PostAsJsonAsync("/api/ingest/threats", new
        {
            sourceIp = "203.0.113.78",
            requestPath = "/invalid",
            attackType = "Test probe",
            severity = "Urgent"
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }
}

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Application.Interfaces;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace Isolation.Tests;

public sealed class LoginFlowApiTests : IClassFixture<TenantIsolationApiFactory>
{
    private readonly TenantIsolationApiFactory _factory;

    public LoginFlowApiTests(TenantIsolationApiFactory factory) => _factory = factory;

    [Fact]
    public async Task Valid_user_can_complete_email_verification_and_access_tenant_data()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Host = "bank.talon.test";
        client.DefaultRequestHeaders.Add("X-Test-Remote-IP", "10.244.0.29");
        var proofTimestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var proofSecret = "test-only-trusted-ip-signing-key-at-least-32-bytes";
        client.DefaultRequestHeaders.Add(Shared.TrustedClientIpProof.IpHeader, "127.0.0.1");
        client.DefaultRequestHeaders.Add(Shared.TrustedClientIpProof.TimestampHeader, proofTimestamp.ToString());
        client.DefaultRequestHeaders.Add(Shared.TrustedClientIpProof.SignatureHeader,
            Shared.TrustedClientIpProof.Sign("127.0.0.1", proofTimestamp, proofSecret));

        var ipResponse = await client.GetAsync("/client-ip");
        Assert.Equal("127.0.0.1", (await ipResponse.Content.ReadAsStringAsync()).Trim());

        var loginResponse = await client.PostAsJsonAsync("/api/auth/login", new
        {
            userName = "beta-user",
            password = "BetaViewerPassword!2026",
            tenantName = "Beta"
        });

        Assert.True(loginResponse.StatusCode == HttpStatusCode.Accepted,
            $"Expected login to return 202, got {(int)loginResponse.StatusCode}: {await loginResponse.Content.ReadAsStringAsync()}");
        using var loginJson = JsonDocument.Parse(await loginResponse.Content.ReadAsStringAsync());
        var verificationId = loginJson.RootElement.GetProperty("verificationId").GetString();
        Assert.False(string.IsNullOrWhiteSpace(verificationId));
        Assert.Equal("Beta", loginJson.RootElement.GetProperty("tenantName").GetString());
        Assert.Equal("127.0.0.1", loginJson.RootElement.GetProperty("sourceIp").GetString());

        var fakeEmail = _factory.Services.GetRequiredService<TenantIsolationApiFactory.FakeEmailSender>();
        var sentEmail = Assert.Single(fakeEmail.Sent, mail => mail.Destination == "beta-user@example.test");
        var codeMatch = Regex.Match(sentEmail.Body, @"six-digit verification code is: (?<code>\d{6})");
        Assert.True(codeMatch.Success, "The fake verification email should contain a six-digit code.");

        var confirmResponse = await client.PostAsJsonAsync("/api/auth/admin-login-verification/confirm", new
        {
            verificationId,
            code = codeMatch.Groups["code"].Value
        });
        Assert.Equal(HttpStatusCode.OK, confirmResponse.StatusCode);
        using var confirmJson = JsonDocument.Parse(await confirmResponse.Content.ReadAsStringAsync());
        Assert.Equal("confirmed", confirmJson.RootElement.GetProperty("status").GetString());
        Assert.True(_factory.Database.AdminLoginVerifications.IgnoreQueryFilters()
            .Any(x => x.Id == Guid.Parse(verificationId!) && x.SourceIp == "127.0.0.1"));
        Assert.Equal(TenantIsolationApiFactory.BetaId, confirmJson.RootElement.GetProperty("tenantId").GetGuid());

        var accessToken = confirmJson.RootElement.GetProperty("accessToken").GetString();
        Assert.False(string.IsNullOrWhiteSpace(accessToken));
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        var tenantResponse = await client.GetAsync("/api/tenants/current");

        Assert.Equal(HttpStatusCode.OK, tenantResponse.StatusCode);
        using var tenantJson = JsonDocument.Parse(await tenantResponse.Content.ReadAsStringAsync());
        Assert.Equal(TenantIsolationApiFactory.BetaId, tenantJson.RootElement.GetProperty("id").GetGuid());
        Assert.DoesNotContain(_factory.Services.GetRequiredService<TenantIsolationApiFactory.FakeEmailSender>().Sent,
            mail => mail.Destination.EndsWith("@example.com", StringComparison.OrdinalIgnoreCase));
    }
}

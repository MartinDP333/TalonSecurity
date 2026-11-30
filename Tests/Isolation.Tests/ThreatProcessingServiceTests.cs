using Application.Interfaces;
using API.Services;
using Domain.Entities;
using Domain.Enums;
using Infrastructure.Services;
using Moq;
using Xunit;

namespace Isolation.Tests;

public sealed class ThreatProcessingServiceTests
{
    private static readonly Guid TenantId = Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");

    [Fact]
    public async Task New_threat_is_enriched_and_queues_only_matching_notification()
    {
        var store = new Mock<IThreatLogStore>();
        var rules = new[] { new AlertRule(TenantId, "critical-only", "Any", "alerts@example.test", "Critical") };
        store.Setup(x => x.GetEnabledRulesAsync(TenantId, It.IsAny<CancellationToken>())).ReturnsAsync(rules);
        store.Setup(x => x.FindDuplicateAsync(TenantId, "203.0.113.5", "/login", It.IsAny<CancellationToken>())).ReturnsAsync((ThreatLog?)null);
        var country = new Mock<ICountryCodeLookup>();
        country.Setup(x => x.LookupCountryCode("203.0.113.5")).Returns("DK");
        var tenant = new Infrastructure.Services.CurrentTenantService();
        var service = new ThreatLogService(store.Object, new ThreatRuleEvaluator(), country.Object, tenant);

        await service.LogThreatAsync(TenantId, "203.0.113.5", "/login", "Credential attack", SeverityLevel.Critical, "payload");

        store.Verify(x => x.AddThreatLog(It.Is<ThreatLog>(threat => threat.TenantId == TenantId && threat.CountryCode == "DK" && threat.HitCount == 1)), Times.Once);
        store.Verify(x => x.AddNotification(It.Is<Notification>(notification => notification.TenantId == TenantId && notification.Destination == "alerts@example.test")), Times.Once);
        store.Verify(x => x.SaveChangesAsync(It.IsAny<CancellationToken>()), Times.Once);
        Assert.Null(tenant.TenantId);
    }

    [Fact]
    public async Task Duplicate_threat_increments_hit_without_creating_second_log_or_notification()
    {
        var existing = new ThreatLog(TenantId, "203.0.113.5", "/login", "Credential attack", SeverityLevel.High, "old", "DK");
        var store = new Mock<IThreatLogStore>();
        store.Setup(x => x.GetEnabledRulesAsync(TenantId, It.IsAny<CancellationToken>())).ReturnsAsync(new[]
        {
            new AlertRule(TenantId, "all", "Any", "alerts@example.test")
        });
        store.Setup(x => x.FindDuplicateAsync(TenantId, existing.SourceIp, existing.RequestPath, It.IsAny<CancellationToken>())).ReturnsAsync(existing);
        var service = new ThreatLogService(store.Object, new ThreatRuleEvaluator(), Mock.Of<ICountryCodeLookup>(), new Infrastructure.Services.CurrentTenantService());

        await service.LogThreatAsync(TenantId, existing.SourceIp, existing.RequestPath, existing.AttackType, SeverityLevel.High, "new");

        Assert.Equal(2, existing.HitCount);
        store.Verify(x => x.AddThreatLog(It.IsAny<ThreatLog>()), Times.Never);
        store.Verify(x => x.AddNotification(It.IsAny<Notification>()), Times.Never);
        store.Verify(x => x.SaveChangesAsync(It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public void Rule_evaluator_returns_first_matching_configured_recipient()
    {
        var rules = new[]
        {
            new AlertRule(TenantId, "unmatched", "AttackTypeExact:XSS", "xss@example.test"),
            new AlertRule(TenantId, "matching", "PathExact:/login", "login@example.test"),
            new AlertRule(TenantId, "second match", "Any", "second@example.test")
        };

        var recipient = new ThreatRuleEvaluator().FindNotificationRecipient(rules, "Credential attack", "/login", "203.0.113.5", SeverityLevel.High);

        Assert.Equal("login@example.test", recipient);
    }
}

using Domain.Entities;
using Domain.Enums;
using Xunit;

namespace Isolation.Tests;

public sealed class AlertRuleMatchingTests
{
    private static readonly Guid TenantId = Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");

    [Theory]
    [InlineData("Any", "SQL Injection", "/admin/login", "203.0.113.9", true)]
    [InlineData("AttackType:sql injection", "SQL Injection attempt", "/", "203.0.113.9", true)]
    [InlineData("AttackType:XSS", "SQL Injection", "/", "203.0.113.9", false)]
    [InlineData("AttackTypeExact:SQL Injection", "SQL Injection", "/", "203.0.113.9", true)]
    [InlineData("AttackTypeExact:SQL Injection", "SQL Injection attempt", "/", "203.0.113.9", false)]
    [InlineData("Path:/admin", "Login", "/admin/login", "203.0.113.9", true)]
    [InlineData("Path:/admin", "Login", "/public/login", "203.0.113.9", false)]
    [InlineData("PathExact:/admin/login", "Login", "/admin/login", "203.0.113.9", true)]
    [InlineData("PathExact:/admin/login", "Login", "/admin/login/extra", "203.0.113.9", false)]
    [InlineData("SourceIp:203.0.113.9", "Login", "/", "203.0.113.9", true)]
    [InlineData("SourceIp:203.0.113.9", "Login", "/", "203.0.113.10", false)]
    [InlineData("SQL", "SQL Injection", "/", "203.0.113.9", true)]
    [InlineData("SQL", "Login", "/admin/SQL", "203.0.113.9", true)]
    [InlineData("SQL", "Login", "/public", "203.0.113.9", false)]
    public void Matches_supported_conditions(string condition, string attackType, string path, string sourceIp, bool expected)
    {
        var rule = new AlertRule(TenantId, "test rule", condition);
        Assert.Equal(expected, rule.Matches(attackType, path, sourceIp));
    }

    [Fact]
    public void Threat_only_rule_does_not_match_audit_event()
    {
        var rule = new AlertRule(TenantId, "threat only", "Any", eventSources: "Threat");
        Assert.True(rule.Matches("SQL Injection", "/admin", "203.0.113.9", SeverityLevel.High));
        Assert.False(rule.MatchesAudit("AdminLoginSuccess", "/admin", "203.0.113.9", SeverityLevel.High));
    }

    [Fact]
    public void Audit_only_rule_does_not_match_threat_and_both_matches_either()
    {
        var auditOnly = new AlertRule(TenantId, "audit only", "Any", eventSources: "Audit");
        Assert.False(auditOnly.Matches("SQL Injection", "/admin", "203.0.113.9", SeverityLevel.High));
        Assert.True(auditOnly.MatchesAudit("AdminLoginSuccess", "/admin", "203.0.113.9", SeverityLevel.High));

        var both = new AlertRule(TenantId, "both", "Any", eventSources: "Both");
        Assert.True(both.Matches("SQL Injection", "/admin", "203.0.113.9", SeverityLevel.High));
        Assert.True(both.MatchesAudit("AdminLoginSuccess", "/admin", "203.0.113.9", SeverityLevel.High));
    }

    [Fact]
    public void Any_severity_filter_matches_every_severity()
    {
        var rule = new AlertRule(TenantId, "all severities", "Any");
        Assert.All(Enum.GetValues<SeverityLevel>(), severity => Assert.True(rule.Matches("XSS", "/", "203.0.113.9", severity)));
    }

    [Fact]
    public void Selected_severity_filter_matches_only_selected_values()
    {
        var rule = new AlertRule(TenantId, "high or critical", "Any", severityFilter: "High,Critical");

        Assert.False(rule.Matches("XSS", "/", "203.0.113.9", SeverityLevel.Low));
        Assert.False(rule.Matches("XSS", "/", "203.0.113.9", SeverityLevel.Medium));
        Assert.True(rule.Matches("XSS", "/", "203.0.113.9", SeverityLevel.High));
        Assert.True(rule.Matches("XSS", "/", "203.0.113.9", SeverityLevel.Critical));
    }

    [Fact]
    public void Matching_rule_does_not_change_threat_severity()
    {
        var rule = new AlertRule(TenantId, "high-only email", "Any",
            severityFilter: "High,Critical");
        var originalThreatSeverity = SeverityLevel.Low;

        var matchesForNotification = rule.Matches("XSS", "/", "203.0.113.9", originalThreatSeverity);

        Assert.False(matchesForNotification);
        Assert.Equal(SeverityLevel.Low, originalThreatSeverity);
        Assert.True(rule.Matches("XSS", "/", "203.0.113.9", SeverityLevel.High));
    }

    [Fact]
    public void Severity_filter_is_normalized_and_duplicate_values_are_removed()
    {
        var rule = new AlertRule(TenantId, "normalized", "Any", severityFilter: "critical, HIGH,critical");

        Assert.Equal("High,Critical", rule.SeverityFilter);
    }

    [Fact]
    public void Disabled_rule_never_matches()
    {
        var rule = new AlertRule(TenantId, "disabled rule", "Any");
        rule.ToggleRule();

        Assert.False(rule.IsEnabled);
        Assert.False(rule.Matches("anything", "/anywhere", "203.0.113.9"));
    }

    [Fact]
    public void Toggle_rule_reenables_matching()
    {
        var rule = new AlertRule(TenantId, "toggle rule", "Path:/admin");
        rule.ToggleRule();
        rule.ToggleRule();

        Assert.True(rule.IsEnabled);
        Assert.True(rule.Matches("Login", "/admin/login", "203.0.113.9"));
    }
}

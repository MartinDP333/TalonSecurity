using Domain.Enums;
using System;

namespace Domain.Entities;

public class AlertRule : BaseEntity, ITenantOwnedEntity
{
    public Guid TenantId { get; private set; }
    public Guid? TenantOwnerId => TenantId;
    public Tenant Tenant { get; private set; } = null!;
    public string RuleName { get; private set; }
    public string TriggerCondition { get; private set; }
    public string EventSources { get; private set; } = "Threat";
    public string SeverityFilter { get; private set; } = "Any";
    public string? NotificationEmail { get; private set; }
    public bool IsEnabled { get; private set; }

    private AlertRule() { }

    public AlertRule(Guid tenantId, string ruleName, string triggerCondition, string? notificationEmail = null, string severityFilter = "Any", string eventSources = "Threat")
    {
        TenantId = tenantId != Guid.Empty ? tenantId : throw new ArgumentException("Ugyldig TenantId", nameof(tenantId));
        RuleName = !string.IsNullOrWhiteSpace(ruleName) ? ruleName : throw new ArgumentException("Rule name is required.", nameof(ruleName));
        TriggerCondition = !string.IsNullOrWhiteSpace(triggerCondition) ? triggerCondition : throw new ArgumentException("Trigger condition is required.", nameof(triggerCondition));
        NotificationEmail = string.IsNullOrWhiteSpace(notificationEmail) ? null : notificationEmail.Trim();
        SeverityFilter = NormalizeSeverityFilter(severityFilter);
        EventSources = NormalizeEventSources(eventSources);
        IsEnabled = true;
    }

    public void ToggleRule() => IsEnabled = !IsEnabled;

    public void Update(string ruleName, string triggerCondition, string? notificationEmail, string severityFilter, string eventSources)
    {
        RuleName = !string.IsNullOrWhiteSpace(ruleName) ? ruleName : throw new ArgumentException("Rule name is required.", nameof(ruleName));
        TriggerCondition = !string.IsNullOrWhiteSpace(triggerCondition) ? triggerCondition : throw new ArgumentException("Trigger condition is required.", nameof(triggerCondition));
        NotificationEmail = string.IsNullOrWhiteSpace(notificationEmail) ? null : notificationEmail.Trim();
        SeverityFilter = NormalizeSeverityFilter(severityFilter);
        EventSources = NormalizeEventSources(eventSources);
    }

    public bool Matches(string attackType, string requestPath, string sourceIp, SeverityLevel severity = SeverityLevel.Low)
        => MatchesCore(attackType, requestPath, sourceIp, severity, "Threat");

    public bool MatchesAudit(string eventType, string requestPath, string sourceIp, SeverityLevel severity)
        => MatchesCore(eventType, requestPath, sourceIp, severity, "Audit");

    private bool MatchesCore(string attackType, string requestPath, string sourceIp, SeverityLevel severity, string eventSource)
    {
        if (!IsEnabled || !MatchesEventSource(eventSource) || !MatchesSeverity(severity)) return false;
        var condition = TriggerCondition.Trim();
        if (condition.Equals("Any", StringComparison.OrdinalIgnoreCase)) return true;
        if (condition.StartsWith("AttackTypeExact:", StringComparison.OrdinalIgnoreCase))
            return string.Equals(attackType, condition["AttackTypeExact:".Length..].Trim(), StringComparison.OrdinalIgnoreCase);
        if (condition.StartsWith("AttackType:", StringComparison.OrdinalIgnoreCase))
            return attackType.Contains(condition["AttackType:".Length..].Trim(), StringComparison.OrdinalIgnoreCase);
        if (condition.StartsWith("PathExact:", StringComparison.OrdinalIgnoreCase))
            return string.Equals(requestPath, condition["PathExact:".Length..].Trim(), StringComparison.OrdinalIgnoreCase);
        if (condition.StartsWith("Path:", StringComparison.OrdinalIgnoreCase))
            return requestPath.Contains(condition["Path:".Length..].Trim(), StringComparison.OrdinalIgnoreCase);
        if (condition.StartsWith("SourceIp:", StringComparison.OrdinalIgnoreCase))
            return string.Equals(sourceIp, condition["SourceIp:".Length..].Trim(), StringComparison.OrdinalIgnoreCase);
        return attackType.Contains(condition, StringComparison.OrdinalIgnoreCase)
            || requestPath.Contains(condition, StringComparison.OrdinalIgnoreCase);
    }

    private bool MatchesEventSource(string eventSource)
        => string.Equals(EventSources, "Both", StringComparison.OrdinalIgnoreCase)
            || string.Equals(EventSources, eventSource, StringComparison.OrdinalIgnoreCase);

    private static string NormalizeEventSources(string? sources)
    {
        var normalized = string.IsNullOrWhiteSpace(sources) ? "Threat" : sources.Trim();
        if (normalized.Equals("Threat", StringComparison.OrdinalIgnoreCase)) return "Threat";
        if (normalized.Equals("Audit", StringComparison.OrdinalIgnoreCase)) return "Audit";
        if (normalized.Equals("Both", StringComparison.OrdinalIgnoreCase)) return "Both";
        throw new ArgumentException("eventSources must be Threat, Audit, or Both.", nameof(sources));
    }

    private bool MatchesSeverity(SeverityLevel severity)
    {
        if (string.Equals(SeverityFilter, "Any", StringComparison.OrdinalIgnoreCase)) return true;
        return SeverityFilter.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Any(value => Enum.TryParse<SeverityLevel>(value, true, out var selected) && selected == severity);
    }

    private static string NormalizeSeverityFilter(string? filter)
    {
        if (string.IsNullOrWhiteSpace(filter) || filter.Equals("Any", StringComparison.OrdinalIgnoreCase)) return "Any";
        var selected = filter.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(value => Enum.TryParse<SeverityLevel>(value, true, out var severity) && Enum.IsDefined(severity)
                ? severity
                : throw new ArgumentException($"Invalid severity filter '{value}'.", nameof(filter)))
            .Distinct()
            .OrderBy(value => value)
            .Select(value => value.ToString())
            .ToArray();
        return selected.Length == 0 ? "Any" : string.Join(',', selected);
    }
}

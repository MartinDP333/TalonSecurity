using Application.Interfaces;
using Domain.Entities;
using Domain.Enums;

namespace Infrastructure.Services;

public sealed class ThreatRuleEvaluator : IThreatRuleEvaluator
{
    public string? FindNotificationRecipient(IEnumerable<AlertRule> rules, string attackType, string requestPath, string sourceIp, SeverityLevel severity)
        => rules.Where(rule => rule.Matches(attackType, requestPath, sourceIp, severity))
            .Select(rule => rule.NotificationEmail)
            .FirstOrDefault(email => !string.IsNullOrWhiteSpace(email));
}

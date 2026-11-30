using Domain.Entities;

namespace Application.Interfaces;

public interface IThreatLogStore
{
    Task<IReadOnlyList<AlertRule>> GetEnabledRulesAsync(Guid tenantId, CancellationToken cancellationToken = default);
    Task<ThreatLog?> FindDuplicateAsync(Guid tenantId, string sourceIp, string requestPath, CancellationToken cancellationToken = default);
    void AddThreatLog(ThreatLog threatLog);
    void AddNotification(Notification notification);
    Task SaveChangesAsync(CancellationToken cancellationToken = default);
}

public interface IThreatRuleEvaluator
{
    string? FindNotificationRecipient(IEnumerable<AlertRule> rules, string attackType, string requestPath, string sourceIp, Domain.Enums.SeverityLevel severity);
}

public interface ICountryCodeLookup
{
    string LookupCountryCode(string? sourceIp);
}

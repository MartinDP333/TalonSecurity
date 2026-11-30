namespace Application.Interfaces;

public sealed record ThreatAlertNotification(
    Guid Id,
    Guid TenantId,
    string TenantName,
    string RecordType,
    string EventType,
    int Severity,
    string? SourceIp,
    string RequestPath,
    string Details,
    DateTime OccurredAt,
    bool IsRead);

public enum MarkAlertReadResult { Updated, AlreadyRead, UnauthorizedUser, NotFound }

public interface IThreatLogDashboardService
{
    Task<IReadOnlyList<string>> GetAttackTypesAsync(Guid tenantId, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<string>> GetRequestPathsAsync(Guid tenantId, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<ThreatAlertNotification>> GetNotificationsAsync(string userName, CancellationToken cancellationToken = default);
    Task<MarkAlertReadResult> MarkNotificationReadAsync(string userName, string recordType, Guid recordId, CancellationToken cancellationToken = default);
}

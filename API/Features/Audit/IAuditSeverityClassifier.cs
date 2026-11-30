using Domain.Entities;
using Domain.Enums;

namespace API.Services;

public interface IAuditSeverityClassifier
{
    SeverityLevel Classify(string eventType, string category, int? statusCode);
}

public interface ILoginAuditSeverityEnricher
{
    Task<AuditSeverityAssessment> EnrichAsync(string eventType, string? userName, Guid tenantId, string? sourceIp, bool adminLoginVerified, SeverityLevel baseSeverity, string? details, CancellationToken cancellationToken = default);
}

public sealed record AuditSeverityAssessment(SeverityLevel Severity, string? Details);

public interface IAuditNotificationQueue
{
    Task QueueForAsync(SecurityAuditEvent auditEvent, CancellationToken cancellationToken = default);
}

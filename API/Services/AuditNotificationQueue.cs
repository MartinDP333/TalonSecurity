using Domain.Entities;
using Domain.Enums;
using Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace API.Services;

public sealed class AuditNotificationQueue : IAuditNotificationQueue
{
    private readonly SecurityDbContext _db;

    public AuditNotificationQueue(SecurityDbContext db) => _db = db;

    public async Task QueueForAsync(SecurityAuditEvent auditEvent, CancellationToken cancellationToken = default)
    {
        if (auditEvent.EventType != "LoginSuccess" || auditEvent.Severity < SeverityLevel.High) return;

        var rules = await _db.AlertRules.Where(rule => rule.TenantId == auditEvent.TenantId && rule.IsEnabled)
            .ToListAsync(cancellationToken);
        var recipient = rules.Where(rule => rule.MatchesAudit(auditEvent.EventType, auditEvent.RequestPath,
                auditEvent.SourceIp ?? string.Empty, auditEvent.Severity))
            .Select(rule => rule.NotificationEmail)
            .FirstOrDefault(email => !string.IsNullOrWhiteSpace(email));

        if (recipient is null) return;
        _db.Notifications.Add(new Notification(auditEvent.TenantId!.Value, recipient,
            $"High-severity security audit event: {auditEvent.EventType} for admin {auditEvent.UserName ?? "unknown"} from {auditEvent.SourceIp}."));
    }
}

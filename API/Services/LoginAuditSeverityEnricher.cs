using Domain.Entities;
using Domain.Enums;
using Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace API.Services;

public sealed class LoginAuditSeverityEnricher : ILoginAuditSeverityEnricher
{
    private static readonly TimeSpan FailureWindow = TimeSpan.FromMinutes(15);
    private readonly SecurityDbContext _db;
    private readonly TimeProvider _timeProvider;

    public LoginAuditSeverityEnricher(SecurityDbContext db, TimeProvider timeProvider)
        => (_db, _timeProvider) = (db, timeProvider);

    public async Task<AuditSeverityAssessment> EnrichAsync(string eventType, string? userName, Guid tenantId, string? sourceIp,
        bool adminLoginVerified, SeverityLevel baseSeverity, string? details, CancellationToken cancellationToken = default)
    {
        if (eventType == "LoginSuccess" && adminLoginVerified && !string.IsNullOrWhiteSpace(userName) && !string.IsNullOrWhiteSpace(sourceIp))
        {
            var hasPreviousLogin = await _db.SecurityAuditEvents.IgnoreQueryFilters().AsNoTracking()
                .AnyAsync(x => x.TenantId == tenantId && x.UserName == userName && x.SourceIp == sourceIp && x.EventType == "LoginSuccess", cancellationToken);
            if (!hasPreviousLogin)
            {
                return new AuditSeverityAssessment(SeverityLevel.High,
                    $"{details}; first successful admin login for this account from this IP in this tenant.");
            }
        }

        if (eventType == "LoginFailure" && !string.IsNullOrWhiteSpace(sourceIp))
        {
            var cutoff = _timeProvider.GetUtcNow().UtcDateTime.Subtract(FailureWindow);
            var previousFailures = await _db.SecurityAuditEvents.IgnoreQueryFilters().CountAsync(
                x => x.EventType == "LoginFailure" && x.SourceIp == sourceIp && x.OccurredAt >= cutoff,
                cancellationToken);
            var totalFailures = previousFailures + 1;
            var severity = totalFailures >= 5 ? SeverityLevel.Critical
                : totalFailures >= 3 ? SeverityLevel.High
                : SeverityLevel.Medium;
            return new AuditSeverityAssessment(severity,
                $"{details}; failed attempts from source IP in last 15m: {totalFailures}");
        }

        return new AuditSeverityAssessment(baseSeverity, details);
    }
}

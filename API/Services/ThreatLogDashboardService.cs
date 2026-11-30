using Application.Interfaces;
using Domain.Enums;
using Domain.Entities;
using Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace API.Services;

public sealed class ThreatLogDashboardService : IThreatLogDashboardService
{
    private readonly SecurityDbContext _db;
    private readonly ITenantCatalogService _tenantCatalog;
    private readonly IThreatTelemetryService _telemetry;

    public ThreatLogDashboardService(SecurityDbContext db, ITenantCatalogService tenantCatalog, IThreatTelemetryService telemetry)
        => (_db, _tenantCatalog, _telemetry) = (db, tenantCatalog, telemetry);

    public async Task<IReadOnlyList<string>> GetAttackTypesAsync(Guid tenantId, CancellationToken cancellationToken = default)
        => await _db.ThreatLogs.AsNoTracking().Where(x => x.TenantId == tenantId && x.AttackType != "")
            .Select(x => x.AttackType).Distinct().OrderBy(x => x).ToListAsync(cancellationToken);

    public async Task<IReadOnlyList<string>> GetRequestPathsAsync(Guid tenantId, CancellationToken cancellationToken = default)
        => await _db.ThreatLogs.AsNoTracking().Where(x => x.TenantId == tenantId && x.RequestPath != "")
            .Select(x => x.RequestPath).Distinct().OrderBy(x => x).ToListAsync(cancellationToken);

    public async Task<IReadOnlyList<ThreatAlertNotification>> GetNotificationsAsync(string userName, CancellationToken cancellationToken = default)
    {
        var user = await _db.UserAccounts.IgnoreQueryFilters().AsNoTracking()
            .SingleOrDefaultAsync(x => x.UserName == userName, cancellationToken);
        if (user is null) throw new KeyNotFoundException("The authenticated user was not found.");

        var connectedTenants = await _tenantCatalog.GetUserTenantsAsync(userName, cancellationToken);
        if (connectedTenants.Count == 0) return Array.Empty<ThreatAlertNotification>();

        var readStates = await _db.UserAlertReadStates.AsNoTracking().Where(x => x.UserAccountId == user.Id)
            .Select(x => new { x.RecordType, x.RecordId }).ToListAsync(cancellationToken);
        var readKeys = readStates.Select(x => $"{x.RecordType}:{x.RecordId}").ToHashSet(StringComparer.Ordinal);
        var alerts = new List<ThreatAlertNotification>();

        foreach (var tenant in connectedTenants)
        {
            var threats = await _telemetry.GetThreatLogsAsync(tenant.TenantId, cancellationToken);
            alerts.AddRange(threats.Where(x => x.Severity >= (int)SeverityLevel.High).Select(x => new ThreatAlertNotification(
                x.Id, tenant.TenantId, tenant.TenantName, "ThreatLog", x.AttackType, x.Severity, x.SourceIp, x.RequestPath,
                $"{x.AttackType} was seen {x.HitCount} times from {x.SourceIp}.", x.LastSeenAt,
                readKeys.Contains($"ThreatLog:{x.Id}"))));

            var auditEvents = await _telemetry.GetAuditEntriesAsync(tenant.TenantId, null, cancellationToken);
            alerts.AddRange(auditEvents.Where(x => x.Severity >= (int)SeverityLevel.High).Select(x => new ThreatAlertNotification(
                x.Id, tenant.TenantId, tenant.TenantName, "SecurityAuditEvent", x.EventType, x.Severity, x.SourceIp, x.RequestPath,
                x.Details ?? x.EventType, x.OccurredAt, readKeys.Contains($"SecurityAuditEvent:{x.Id}"))));
        }

        return alerts.OrderByDescending(x => x.OccurredAt).ToArray();
    }

    public async Task<MarkAlertReadResult> MarkNotificationReadAsync(string userName, string recordType, Guid recordId, CancellationToken cancellationToken = default)
    {
        if (recordType is not ("ThreatLog" or "SecurityAuditEvent")) return MarkAlertReadResult.NotFound;

        var user = await _db.UserAccounts.IgnoreQueryFilters()
            .SingleOrDefaultAsync(x => x.UserName == userName, cancellationToken);
        if (user is null) return MarkAlertReadResult.UnauthorizedUser;

        var connectedTenantIds = (await _tenantCatalog.GetUserTenantsAsync(userName, cancellationToken))
            .Select(x => x.TenantId).ToHashSet();
        Guid? recordTenantId;
        if (recordType == "ThreatLog")
        {
            recordTenantId = await _db.ThreatLogs.IgnoreQueryFilters().AsNoTracking()
                .Where(x => x.Id == recordId && x.Severity >= SeverityLevel.High)
                .Select(x => (Guid?)x.TenantId).SingleOrDefaultAsync(cancellationToken);
        }
        else
        {
            recordTenantId = await _db.SecurityAuditEvents.IgnoreQueryFilters().AsNoTracking()
                .Where(x => x.Id == recordId && x.Severity >= SeverityLevel.High)
                .Select(x => x.TenantId).SingleOrDefaultAsync(cancellationToken);
        }

        if (!recordTenantId.HasValue || !connectedTenantIds.Contains(recordTenantId.Value)) return MarkAlertReadResult.NotFound;
        var key = new object[] { user.Id, recordType, recordId };
        if (await _db.UserAlertReadStates.FindAsync(key, cancellationToken) is not null) return MarkAlertReadResult.AlreadyRead;

        _db.UserAlertReadStates.Add(new UserAlertReadState(user.Id, recordType, recordId));
        await _db.SaveChangesAsync(cancellationToken);
        return MarkAlertReadResult.Updated;
    }
}

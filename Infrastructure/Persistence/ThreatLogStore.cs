using Application.Interfaces;
using Domain.Entities;
using Microsoft.EntityFrameworkCore;

namespace Infrastructure.Persistence;

public sealed class ThreatLogStore : IThreatLogStore
{
    private readonly SecurityDbContext _db;

    public ThreatLogStore(SecurityDbContext db) => _db = db;

    public async Task<IReadOnlyList<AlertRule>> GetEnabledRulesAsync(Guid tenantId, CancellationToken cancellationToken = default)
        => await _db.AlertRules.Where(rule => rule.TenantId == tenantId && rule.IsEnabled).ToListAsync(cancellationToken);

    public Task<ThreatLog?> FindDuplicateAsync(Guid tenantId, string sourceIp, string requestPath, CancellationToken cancellationToken = default)
        => _db.ThreatLogs.IgnoreQueryFilters().FirstOrDefaultAsync(
            threat => threat.TenantId == tenantId && threat.SourceIp == sourceIp && threat.RequestPath == requestPath,
            cancellationToken);

    public void AddThreatLog(ThreatLog threatLog) => _db.ThreatLogs.Add(threatLog);

    public void AddNotification(Notification notification) => _db.Notifications.Add(notification);

    public Task SaveChangesAsync(CancellationToken cancellationToken = default) => _db.SaveChangesAsync(cancellationToken);
}

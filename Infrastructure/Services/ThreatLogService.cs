using Application.Interfaces;
using Domain.Entities;
using Domain.Enums;
using Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Infrastructure.Services;

public class ThreatLogService : IThreatLogService
{
    private readonly SecurityDbContext _context;
    private readonly GeoIpCountryLookup _geoIp;
    private readonly Application.Interfaces.ICurrentTenantService _currentTenant;

    public ThreatLogService(SecurityDbContext context, GeoIpCountryLookup geoIp, Application.Interfaces.ICurrentTenantService currentTenant)
    {
        _context = context;
        _geoIp = geoIp;
        _currentTenant = currentTenant;
    }

    public async Task LogThreatAsync(
        Guid tenantId,
        string sourceIp,
        string requestPath,
        string attackType,
        SeverityLevel severity,
        string rawPayload)
    {
        using var tenantScope = _currentTenant.UseTenant(tenantId);
        var matchingRules = await _context.AlertRules
            .Where(rule => rule.TenantId == tenantId && rule.IsEnabled)
            .ToListAsync();

        var matchedRules = matchingRules
            .Where(rule => rule.Matches(attackType, requestPath, sourceIp, severity))
            .ToList();
        var countryCode = _geoIp.LookupCountryCode(sourceIp);
        var existingLog = await _context.ThreatLogs
            .IgnoreQueryFilters()
            .FirstOrDefaultAsync(t => t.SourceIp == sourceIp
                                   && t.RequestPath == requestPath
                                   && t.TenantId == tenantId);

        var threatLog = existingLog;
        if (threatLog is not null)
        {
            threatLog.RegisterNewHit();
        }
        else
        {
            threatLog = new ThreatLog(
                tenantId: tenantId,
                sourceIp: sourceIp,
                requestPath: requestPath,
                attackType: attackType,
                severity: severity,
                rawPayload: rawPayload,
                countryCode: countryCode);

            _context.ThreatLogs.Add(threatLog);
        }

        if (existingLog is null)
        {
            var recipient = matchedRules
                .Select(rule => rule.NotificationEmail)
                .FirstOrDefault(email => !string.IsNullOrWhiteSpace(email));
            if (recipient is not null)
            {
                var message = $"Threat detected: {attackType} ({severity}) from {sourceIp} at {requestPath}.";
                _context.Notifications.Add(new Notification(tenantId, recipient, message, threatLog.Id));
            }
        }

        await _context.SaveChangesAsync();
    }
}

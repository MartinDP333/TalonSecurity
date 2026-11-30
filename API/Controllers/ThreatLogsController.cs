using System.Security.Claims;
using Application.Interfaces;
using Domain.Enums;
using Infrastructure.Persistence;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace API.Controllers;

[ApiController]
[Authorize]
[Route("api/threatlogs")]
public sealed class ThreatLogsController : ControllerBase
{
    private readonly ICurrentTenantService _tenant;
    private readonly ITenantCatalogService _tenantCatalog;
    private readonly IThreatTelemetryService _telemetry;
    private readonly SecurityDbContext _db;
    private readonly API.Services.RoutineTrafficAggregator _routineTraffic;

    public ThreatLogsController(ICurrentTenantService tenant, ITenantCatalogService tenantCatalog, IThreatTelemetryService telemetry, SecurityDbContext db, API.Services.RoutineTrafficAggregator routineTraffic)
        => (_tenant, _tenantCatalog, _telemetry, _db, _routineTraffic) = (tenant, tenantCatalog, telemetry, db, routineTraffic);

    [HttpGet]
    public async Task<IActionResult> Get(CancellationToken cancellationToken)
    {
        if (!_tenant.TenantId.HasValue || _tenant.TenantId.Value == Guid.Empty)
            return Forbid();

        var logs = await _telemetry.GetThreatLogsAsync(_tenant.TenantId.Value, cancellationToken);
        return Ok(logs);
    }

    [HttpGet("traffic-summary")]
    public async Task<IActionResult> TrafficSummary(CancellationToken cancellationToken)
    {
        if (_tenant.TenantId is not Guid tenantId || tenantId == Guid.Empty) return Forbid();
        if (!User.IsInRole("Admin") && !User.IsInRole("PlatformAdmin")) return Forbid();
        var aggregates = await _routineTraffic.GetRecentAsync(tenantId, DateTimeOffset.UtcNow, cancellationToken);
        return Ok(aggregates);
    }

    [HttpGet("audit")]
    public async Task<IActionResult> Audit([FromQuery] DateTime? since = null, CancellationToken cancellationToken = default)
    {
        if (!_tenant.TenantId.HasValue) return Forbid();

        var entries = await _telemetry.GetAuditEntriesAsync(_tenant.TenantId.Value, since, cancellationToken);
        return Ok(entries);
    }

    [HttpGet("attack-types")]
    public async Task<IActionResult> AttackTypes(CancellationToken cancellationToken)
    {
        if (_tenant.TenantId is not Guid tenantId || tenantId == Guid.Empty) return Forbid();
        var values = await _db.ThreatLogs.AsNoTracking()
            .Where(x => x.TenantId == tenantId && x.AttackType != "")
            .Select(x => x.AttackType)
            .Distinct()
            .OrderBy(x => x)
            .ToListAsync(cancellationToken);
        return Ok(values);
    }

    [HttpGet("request-paths")]
    public async Task<IActionResult> RequestPaths(CancellationToken cancellationToken)
    {
        if (_tenant.TenantId is not Guid tenantId || tenantId == Guid.Empty) return Forbid();
        var values = await _db.ThreatLogs.AsNoTracking()
            .Where(x => x.TenantId == tenantId && x.RequestPath != "")
            .Select(x => x.RequestPath)
            .Distinct()
            .OrderBy(x => x)
            .ToListAsync(cancellationToken);
        return Ok(values);
    }

    [HttpGet("timeline")]
    public async Task<IActionResult> Timeline([FromQuery] string type = "all", [FromQuery] DateTime? since = null, CancellationToken cancellationToken = default)
    {
        if (!_tenant.TenantId.HasValue) return Forbid();

        var result = (await _telemetry.GetTimelineAsync(_tenant.TenantId.Value, type, since, cancellationToken)).ToList();
        if (type is "all" or "audit")
        {
            var aggregates = await _routineTraffic.GetRecentAsync(_tenant.TenantId.Value, DateTimeOffset.UtcNow, cancellationToken);
            result.AddRange(API.Services.TrafficAggregateTimelineMapper.Map(_tenant.TenantId.Value, aggregates, since));
        }
        return Ok(result.OrderByDescending(x => x.OccurredAt).ToList());
    }

    [HttpGet("notifications")]
    public async Task<IActionResult> Notifications(CancellationToken cancellationToken = default)
    {
        var userName = GetUserName();
        if (string.IsNullOrWhiteSpace(userName)) return Unauthorized();

        var user = await _db.UserAccounts.IgnoreQueryFilters().AsNoTracking()
            .SingleOrDefaultAsync(x => x.UserName == userName, cancellationToken);
        if (user is null) return Unauthorized();

        var connectedTenants = await _tenantCatalog.GetUserTenantsAsync(userName, cancellationToken);
        if (connectedTenants.Count == 0)
            return Ok(Array.Empty<TenantAlertNotification>());

        var readStates = await _db.UserAlertReadStates.AsNoTracking()
            .Where(x => x.UserAccountId == user.Id)
            .Select(x => new { x.RecordType, x.RecordId })
            .ToListAsync(cancellationToken);
        var readKeys = readStates.Select(x => $"{x.RecordType}:{x.RecordId}").ToHashSet(StringComparer.Ordinal);
        var alerts = new List<TenantAlertNotification>();

        foreach (var tenant in connectedTenants)
        {
            var threats = await _telemetry.GetThreatLogsAsync(tenant.TenantId, cancellationToken);
            alerts.AddRange(threats
                .Where(x => x.Severity >= (int)SeverityLevel.High)
                .Select(x => new TenantAlertNotification(
                    x.Id, tenant.TenantId, tenant.TenantName, "ThreatLog", x.AttackType,
                    x.Severity, x.SourceIp, x.RequestPath,
                    $"{x.AttackType} was seen {x.HitCount} times from {x.SourceIp}.",
                    x.LastSeenAt, readKeys.Contains($"ThreatLog:{x.Id}"))));

            var auditEvents = await _telemetry.GetAuditEntriesAsync(tenant.TenantId, null, cancellationToken);
            alerts.AddRange(auditEvents
                .Where(x => x.Severity >= (int)SeverityLevel.High)
                .Select(x => new TenantAlertNotification(
                    x.Id, tenant.TenantId, tenant.TenantName, "SecurityAuditEvent", x.EventType,
                    x.Severity, x.SourceIp, x.RequestPath,
                    x.Details ?? x.EventType, x.OccurredAt,
                    readKeys.Contains($"SecurityAuditEvent:{x.Id}"))));
        }

        return Ok(alerts.OrderByDescending(x => x.OccurredAt).ToList());
    }

    [HttpPost("notifications/{recordType}/{recordId:guid}/read")]
    public async Task<IActionResult> MarkNotificationRead(string recordType, Guid recordId, CancellationToken cancellationToken = default)
    {
        var userName = GetUserName();
        if (string.IsNullOrWhiteSpace(userName)) return Unauthorized();
        if (recordType is not ("ThreatLog" or "SecurityAuditEvent")) return NotFound();

        var user = await _db.UserAccounts.IgnoreQueryFilters()
            .SingleOrDefaultAsync(x => x.UserName == userName, cancellationToken);
        if (user is null) return Unauthorized();

        var connectedTenantIds = (await _tenantCatalog.GetUserTenantsAsync(userName, cancellationToken))
            .Select(x => x.TenantId).ToHashSet();

        Guid? recordTenantId;
        if (recordType == "ThreatLog")
        {
            recordTenantId = await _db.ThreatLogs.IgnoreQueryFilters().AsNoTracking()
                .Where(x => x.Id == recordId && x.Severity >= SeverityLevel.High)
                .Select(x => (Guid?)x.TenantId)
                .SingleOrDefaultAsync(cancellationToken);
        }
        else
        {
            recordTenantId = await _db.SecurityAuditEvents.IgnoreQueryFilters().AsNoTracking()
                .Where(x => x.Id == recordId && x.Severity >= SeverityLevel.High)
                .Select(x => x.TenantId)
                .SingleOrDefaultAsync(cancellationToken);
        }

        if (!recordTenantId.HasValue || !connectedTenantIds.Contains(recordTenantId.Value))
            return NotFound();

        var key = new object[] { user.Id, recordType, recordId };
        var state = await _db.UserAlertReadStates.FindAsync(key, cancellationToken);
        if (state is null)
        {
            _db.UserAlertReadStates.Add(new Domain.Entities.UserAlertReadState(user.Id, recordType, recordId));
            await _db.SaveChangesAsync(cancellationToken);
        }

        return NoContent();
    }

    private string? GetUserName()
        => User.FindFirstValue(ClaimTypes.NameIdentifier) ?? User.FindFirstValue("sub");

    public sealed record TenantAlertNotification(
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
}

using System.Security.Claims;
using Application.Interfaces;
using API.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace API.Controllers;

[ApiController]
[Authorize]
[Route("api/threatlogs")]
public sealed class ThreatLogsController : ControllerBase
{
    private readonly ICurrentTenantService _tenant;
    private readonly IThreatTelemetryService _telemetry;
    private readonly IThreatLogDashboardService _dashboard;
    private readonly ITrafficAggregationService _traffic;

    public ThreatLogsController(
        ICurrentTenantService tenant,
        IThreatTelemetryService telemetry,
        IThreatLogDashboardService dashboard,
        ITrafficAggregationService traffic)
        => (_tenant, _telemetry, _dashboard, _traffic) = (tenant, telemetry, dashboard, traffic);

    [HttpGet]
    public async Task<IActionResult> Get(CancellationToken cancellationToken)
    {
        if (!TryGetTenantId(out var tenantId)) return Forbid();
        return Ok(await _telemetry.GetThreatLogsAsync(tenantId, cancellationToken));
    }

    [HttpGet("traffic-summary")]
    public async Task<IActionResult> TrafficSummary(CancellationToken cancellationToken)
    {
        if (!TryGetTenantId(out var tenantId) || (!User.IsInRole("Admin") && !User.IsInRole("PlatformAdmin"))) return Forbid();
        return Ok(await _traffic.GetRecentAsync(tenantId, DateTimeOffset.UtcNow, cancellationToken));
    }

    [HttpGet("audit")]
    public async Task<IActionResult> Audit([FromQuery] DateTime? since = null, CancellationToken cancellationToken = default)
    {
        if (!TryGetTenantId(out var tenantId)) return Forbid();
        return Ok(await _telemetry.GetAuditEntriesAsync(tenantId, since, cancellationToken));
    }

    [HttpGet("attack-types")]
    public async Task<IActionResult> AttackTypes(CancellationToken cancellationToken)
    {
        if (!TryGetTenantId(out var tenantId)) return Forbid();
        return Ok(await _dashboard.GetAttackTypesAsync(tenantId, cancellationToken));
    }

    [HttpGet("request-paths")]
    public async Task<IActionResult> RequestPaths(CancellationToken cancellationToken)
    {
        if (!TryGetTenantId(out var tenantId)) return Forbid();
        return Ok(await _dashboard.GetRequestPathsAsync(tenantId, cancellationToken));
    }

    [HttpGet("timeline")]
    public async Task<IActionResult> Timeline([FromQuery] string type = "all", [FromQuery] DateTime? since = null, CancellationToken cancellationToken = default)
    {
        if (!TryGetTenantId(out var tenantId)) return Forbid();
        var result = (await _telemetry.GetTimelineAsync(tenantId, type, since, cancellationToken)).ToList();
        if (type is "all" or "audit")
        {
            var aggregates = await _traffic.GetRecentAsync(tenantId, DateTimeOffset.UtcNow, cancellationToken);
            result.AddRange(TrafficAggregateTimelineMapper.Map(tenantId, aggregates, since));
        }
        return Ok(result.OrderByDescending(x => x.OccurredAt).ToList());
    }

    [HttpGet("notifications")]
    public async Task<IActionResult> Notifications(CancellationToken cancellationToken = default)
    {
        var userName = GetUserName();
        if (string.IsNullOrWhiteSpace(userName)) return Unauthorized();
        try
        {
            return Ok(await _dashboard.GetNotificationsAsync(userName, cancellationToken));
        }
        catch (KeyNotFoundException)
        {
            return Unauthorized();
        }
    }

    [HttpPost("notifications/{recordType}/{recordId:guid}/read")]
    public async Task<IActionResult> MarkNotificationRead(string recordType, Guid recordId, CancellationToken cancellationToken = default)
    {
        var userName = GetUserName();
        if (string.IsNullOrWhiteSpace(userName)) return Unauthorized();
        var result = await _dashboard.MarkNotificationReadAsync(userName, recordType, recordId, cancellationToken);
        return result switch
        {
            MarkAlertReadResult.Updated or MarkAlertReadResult.AlreadyRead => NoContent(),
            MarkAlertReadResult.UnauthorizedUser => Unauthorized(),
            _ => NotFound()
        };
    }

    private bool TryGetTenantId(out Guid tenantId)
    {
        tenantId = _tenant.TenantId.GetValueOrDefault();
        return tenantId != Guid.Empty;
    }

    private string? GetUserName()
        => User.FindFirstValue(ClaimTypes.NameIdentifier) ?? User.FindFirstValue("sub");
}

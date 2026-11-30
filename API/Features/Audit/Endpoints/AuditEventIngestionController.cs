using System.Net;
using Application.Interfaces;
using Domain.Entities;
using Domain.Enums;
using Infrastructure.Persistence;
using Infrastructure.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace API.Controllers;

[ApiController]
[Authorize]
[Route("api/ingest/audit-events")]
public sealed class AuditEventIngestionController : ControllerBase
{
    private readonly ICurrentTenantService _tenant;
    private readonly SecurityDbContext _db;
    private readonly GeoIpCountryLookup _geoIp;

    public AuditEventIngestionController(ICurrentTenantService tenant, SecurityDbContext db, GeoIpCountryLookup geoIp)
        => (_tenant, _db, _geoIp) = (tenant, db, geoIp);

    [HttpPost]
    public async Task<IActionResult> Ingest([FromBody] AuditEventIngestionRequest request, CancellationToken cancellationToken)
    {
        if (!_tenant.TenantId.HasValue || _tenant.TenantId.Value == Guid.Empty)
            return Forbid();
        if (!Enum.TryParse<SeverityLevel>(request.Severity ?? "Low", true, out var severity) || !Enum.IsDefined(severity))
            return BadRequest(new { error = "severity must be Low, Medium, High, or Critical." });
        if (request.SourceIp is not null && !IPAddress.TryParse(request.SourceIp, out _))
            return BadRequest(new { error = "sourceIp must be a valid IP address." });

        var sourceIp = request.SourceIp;
        var country = _geoIp.LookupCountryCode(sourceIp);
        var tenantId = _tenant.TenantId.Value;
        var matchingRulesQuery = _db.AlertRules
            .Where(rule => rule.TenantId == tenantId && rule.IsEnabled);
        var matchingRules = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions
            .ToListAsync(matchingRulesQuery, cancellationToken);
        var matchedRules = matchingRules
            .Where(rule => rule.MatchesAudit(request.EventType, request.RequestPath, sourceIp ?? string.Empty, severity))
            .ToList();

        var audit = new SecurityAuditEvent(
            tenantId,
            request.UserName,
            request.EventType,
            request.Category,
            request.HttpMethod,
            request.RequestPath,
            sourceIp,
            country,
            request.StatusCode,
            request.Details,
            severity);
        _db.SecurityAuditEvents.Add(audit);

        var recipient = matchedRules
            .Select(rule => rule.NotificationEmail)
            .FirstOrDefault(email => !string.IsNullOrWhiteSpace(email));
        if (recipient is not null)
        {
            var message = $"Security audit event: {request.EventType} ({severity}) for user {request.UserName ?? "unknown"} at {request.RequestPath}.";
            _db.Notifications.Add(new Notification(tenantId, recipient, message));
        }

        await _db.SaveChangesAsync(cancellationToken);

        return Accepted(new { status = "accepted", auditEventId = audit.Id, tenantId = _tenant.TenantId.Value, audit.OccurredAt });
    }

    public sealed class AuditEventIngestionRequest
    {
        [System.ComponentModel.DataAnnotations.Required, System.ComponentModel.DataAnnotations.StringLength(100)]
        public string EventType { get; init; } = string.Empty;
        [System.ComponentModel.DataAnnotations.Required, System.ComponentModel.DataAnnotations.StringLength(100)]
        public string Category { get; init; } = string.Empty;
        [System.ComponentModel.DataAnnotations.Required, System.ComponentModel.DataAnnotations.StringLength(20)]
        public string HttpMethod { get; init; } = string.Empty;
        [System.ComponentModel.DataAnnotations.Required, System.ComponentModel.DataAnnotations.StringLength(500)]
        public string RequestPath { get; init; } = string.Empty;
        [System.ComponentModel.DataAnnotations.StringLength(200)]
        public string? UserName { get; init; }
        [System.ComponentModel.DataAnnotations.StringLength(45)]
        public string? SourceIp { get; init; }
        [System.ComponentModel.DataAnnotations.Range(100, 599)]
        public int? StatusCode { get; init; }
        [System.ComponentModel.DataAnnotations.StringLength(2000)]
        public string? Details { get; init; }
        public string? Severity { get; init; } = "Low";
    }
}

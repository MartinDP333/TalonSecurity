using System.Net;
using Application.Interfaces;
using Domain.Enums;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace API.Controllers;

[ApiController]
[Authorize]
[Route("api/ingest")]
public sealed class ThreatIngestionController : ControllerBase
{
    private readonly ICurrentTenantService _tenant;
    private readonly IThreatLogService _threatLog;

    public ThreatIngestionController(ICurrentTenantService tenant, IThreatLogService threatLog)
        => (_tenant, _threatLog) = (tenant, threatLog);

    [HttpPost("threats")]
    public async Task<IActionResult> Ingest([FromBody] ThreatIngestionRequest request, CancellationToken cancellationToken)
    {
        if (!_tenant.TenantId.HasValue || _tenant.TenantId.Value == Guid.Empty)
            return Forbid();

        if (!IPAddress.TryParse(request.SourceIp, out _))
            return BadRequest(new { error = "sourceIp must be a valid IP address." });

        if (!Enum.TryParse<SeverityLevel>(request.Severity, ignoreCase: true, out var severity)
            || !Enum.IsDefined(severity))
            return BadRequest(new { error = "severity must be Low, Medium, High, or Critical." });

        await _threatLog.LogThreatAsync(
            _tenant.TenantId.Value,
            request.SourceIp,
            request.RequestPath,
            request.AttackType,
            severity,
            request.RawPayload ?? string.Empty);

        return Accepted(new
        {
            status = "accepted",
            tenantId = _tenant.TenantId.Value,
            sourceIp = request.SourceIp,
            requestPath = request.RequestPath,
            attackType = request.AttackType,
            severity = severity.ToString()
        });
    }

    public sealed class ThreatIngestionRequest
    {
        [System.ComponentModel.DataAnnotations.Required]
        [System.ComponentModel.DataAnnotations.StringLength(45)]
        public string SourceIp { get; init; } = string.Empty;

        [System.ComponentModel.DataAnnotations.StringLength(500)]
        public string RequestPath { get; init; } = string.Empty;

        [System.ComponentModel.DataAnnotations.Required]
        [System.ComponentModel.DataAnnotations.StringLength(100)]
        public string AttackType { get; init; } = string.Empty;

        [System.ComponentModel.DataAnnotations.Required]
        public string Severity { get; init; } = string.Empty;

        [System.ComponentModel.DataAnnotations.StringLength(16000)]
        public string? RawPayload { get; init; }
    }
}

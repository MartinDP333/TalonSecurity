using Application.Interfaces;
using Domain.Entities;
using Domain.Enums;
using Infrastructure.Persistence;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace API.Controllers;

[ApiController]
[Authorize]
[Route("api/alert-rules")]
public sealed class AlertRulesController : ControllerBase
{
    private readonly SecurityDbContext _db;
    private readonly ICurrentTenantService _tenant;

    public AlertRulesController(SecurityDbContext db, ICurrentTenantService tenant)
        => (_db, _tenant) = (db, tenant);

    [HttpGet]
    public async Task<IActionResult> List(CancellationToken cancellationToken)
    {
        if (_tenant.TenantId is not Guid tenantId) return Forbid();
        var rules = await _db.AlertRules.AsNoTracking().Where(x => x.TenantId == tenantId)
            .OrderBy(x => x.RuleName).ToListAsync(cancellationToken);
        return Ok(rules.Select(x => new { x.Id, x.RuleName, x.TriggerCondition, x.EventSources, x.SeverityFilter, x.NotificationEmail, x.IsEnabled }));
    }

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CreateAlertRuleRequest request, CancellationToken cancellationToken)
    {
        if (!IsTenantAdmin() || _tenant.TenantId is not Guid tenantId) return Forbid();
        if (string.IsNullOrWhiteSpace(request.RuleName) || request.RuleName.Length > 100)
            return BadRequest(new { error = "ruleName is required and must be 100 characters or fewer." });
        if (string.IsNullOrWhiteSpace(request.TriggerCondition) || request.TriggerCondition.Length > 500)
            return BadRequest(new { error = "triggerCondition is required and must be 500 characters or fewer." });
        if (!string.IsNullOrWhiteSpace(request.NotificationEmail)
            && (!System.Net.Mail.MailAddress.TryCreate(request.NotificationEmail, out _) || request.NotificationEmail.Length > 320))
            return BadRequest(new { error = "notificationEmail must be a valid email address of 320 characters or fewer." });

        string severityFilter;
        string eventSources;
        try
        {
            severityFilter = NormalizeSeverityFilter(request.SeverityFilter);
            eventSources = NormalizeEventSources(request.EventSources);
        }
        catch (ArgumentException exception) { return BadRequest(new { error = exception.Message }); }
        if (request.TriggerCondition.StartsWith("AttackTypeExact:", StringComparison.OrdinalIgnoreCase))
        {
            var selectedAttackType = request.TriggerCondition["AttackTypeExact:".Length..].Trim();
            if (!await _db.ThreatLogs.AsNoTracking().AnyAsync(x => x.TenantId == tenantId && x.AttackType == selectedAttackType, cancellationToken))
                return BadRequest(new { error = "Select an attack type from this tenant's available values." });
        }
        if (request.TriggerCondition.StartsWith("PathExact:", StringComparison.OrdinalIgnoreCase))
        {
            var selectedPath = request.TriggerCondition["PathExact:".Length..].Trim();
            if (!await _db.ThreatLogs.AsNoTracking().AnyAsync(x => x.TenantId == tenantId && x.RequestPath == selectedPath, cancellationToken))
                return BadRequest(new { error = "Select a request path from this tenant's available values." });
        }

        var rule = new AlertRule(tenantId, request.RuleName, request.TriggerCondition, request.NotificationEmail, severityFilter, eventSources);
        _db.AlertRules.Add(rule);
        await _db.SaveChangesAsync(cancellationToken);
        return Created("api/alert-rules", new { rule.Id, rule.RuleName, rule.TriggerCondition, rule.EventSources, rule.SeverityFilter, rule.NotificationEmail, rule.IsEnabled });
    }

    [HttpPost("{id:guid}/toggle")]
    public async Task<IActionResult> Toggle(Guid id, CancellationToken cancellationToken)
    {
        if (!IsTenantAdmin() || _tenant.TenantId is not Guid tenantId) return Forbid();
        var rule = await _db.AlertRules.SingleOrDefaultAsync(x => x.Id == id && x.TenantId == tenantId, cancellationToken);
        if (rule is null) return NotFound();
        rule.ToggleRule();
        await _db.SaveChangesAsync(cancellationToken);
        return Ok(new { rule.Id, rule.IsEnabled });
    }

    private static string NormalizeSeverityFilter(string? filter)
    {
        if (string.IsNullOrWhiteSpace(filter) || filter.Equals("Any", StringComparison.OrdinalIgnoreCase)) return "Any";
        var selected = filter.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (selected.Length == 0 || selected.Any(value => !Enum.TryParse<SeverityLevel>(value, true, out var severity) || !Enum.IsDefined(severity)))
            throw new ArgumentException("severityFilter must be Any or a comma-separated list of Low, Medium, High, Critical.");
        return string.Join(',', selected.Select(value => Enum.Parse<SeverityLevel>(value, true).ToString()).Distinct().OrderBy(value => Enum.Parse<SeverityLevel>(value)));
    }

    private static string NormalizeEventSources(string? sources)
    {
        var value = string.IsNullOrWhiteSpace(sources) ? "Threat" : sources.Trim();
        if (value.Equals("Threat", StringComparison.OrdinalIgnoreCase)) return "Threat";
        if (value.Equals("Audit", StringComparison.OrdinalIgnoreCase)) return "Audit";
        if (value.Equals("Both", StringComparison.OrdinalIgnoreCase)) return "Both";
        throw new ArgumentException("eventSources must be Threat, Audit, or Both.");
    }

    private bool IsTenantAdmin() => User.IsInRole("Admin") || User.IsInRole("PlatformAdmin");

    public sealed record CreateAlertRuleRequest(string RuleName, string TriggerCondition, string? NotificationEmail = null, string? SeverityFilter = "Any", string? EventSources = "Threat");
}

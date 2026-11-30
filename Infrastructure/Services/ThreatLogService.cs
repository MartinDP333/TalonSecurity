using Application.Interfaces;
using Domain.Entities;
using Domain.Enums;

namespace Infrastructure.Services;

public sealed class ThreatLogService : IThreatLogService
{
    private readonly IThreatLogStore _store;
    private readonly IThreatRuleEvaluator _ruleEvaluator;
    private readonly ICountryCodeLookup _countryCodeLookup;
    private readonly ICurrentTenantService _currentTenant;

    public ThreatLogService(
        IThreatLogStore store,
        IThreatRuleEvaluator ruleEvaluator,
        ICountryCodeLookup countryCodeLookup,
        ICurrentTenantService currentTenant)
        => (_store, _ruleEvaluator, _countryCodeLookup, _currentTenant)
            = (store, ruleEvaluator, countryCodeLookup, currentTenant);

    public async Task LogThreatAsync(
        Guid tenantId,
        string sourceIp,
        string requestPath,
        string attackType,
        SeverityLevel severity,
        string rawPayload,
        CancellationToken cancellationToken = default)
    {
        using var tenantScope = _currentTenant.UseTenant(tenantId);
        var rules = await _store.GetEnabledRulesAsync(tenantId, cancellationToken);
        var recipient = _ruleEvaluator.FindNotificationRecipient(rules, attackType, requestPath, sourceIp, severity);
        var countryCode = _countryCodeLookup.LookupCountryCode(sourceIp);
        var existingLog = await _store.FindDuplicateAsync(tenantId, sourceIp, requestPath, cancellationToken);

        if (existingLog is not null)
        {
            existingLog.RegisterNewHit();
        }
        else
        {
            var threatLog = new ThreatLog(tenantId, sourceIp, requestPath, attackType, severity, rawPayload, countryCode);
            _store.AddThreatLog(threatLog);
            if (!string.IsNullOrWhiteSpace(recipient))
            {
                var message = $"Threat detected: {attackType} ({severity}) from {sourceIp} at {requestPath}.";
                _store.AddNotification(new Notification(tenantId, recipient, message, threatLog.Id));
            }
        }

        await _store.SaveChangesAsync(cancellationToken);
    }
}

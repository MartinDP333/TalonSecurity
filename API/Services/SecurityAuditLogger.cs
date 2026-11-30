using Application.Interfaces;
using Domain.Entities;
using Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace API.Services;

public sealed class SecurityAuditLogger
{
    private static readonly Guid SystemTenantId = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private readonly SecurityDbContext _db;
    private readonly ICurrentTenantService _tenant;
    private readonly IHttpContextAccessor _http;
    private readonly ILogger<SecurityAuditLogger> _logger;
    private readonly ICountryCodeLookup _countryLookup;
    private readonly IAuditSeverityClassifier _severityClassifier;
    private readonly ILoginAuditSeverityEnricher _severityEnricher;
    private readonly IAuditNotificationQueue _notificationQueue;
    private readonly IAuditRequestContextResolver _requestContextResolver;

    public SecurityAuditLogger(
        SecurityDbContext db,
        ICurrentTenantService tenant,
        IHttpContextAccessor http,
        ILogger<SecurityAuditLogger> logger,
        ICountryCodeLookup countryLookup,
        IAuditSeverityClassifier severityClassifier,
        ILoginAuditSeverityEnricher severityEnricher,
        IAuditNotificationQueue notificationQueue,
        IAuditRequestContextResolver requestContextResolver)
        => (_db, _tenant, _http, _logger, _countryLookup, _severityClassifier, _severityEnricher, _notificationQueue, _requestContextResolver)
            = (db, tenant, http, logger, countryLookup, severityClassifier, severityEnricher, notificationQueue, requestContextResolver);

    public async Task WriteAsync(string eventType, string category, string? details = null, int? statusCode = null,
        string? userName = null, Guid? tenantId = null, CancellationToken ct = default)
    {
        var context = _http.HttpContext;
        var request = _requestContextResolver.Resolve(context, userName);
        var countryCode = _countryLookup.LookupCountryCode(request.SourceIp);
        var resolvedTenantId = tenantId ?? _tenant.TenantId ?? SystemTenantId;
        var resolvedUserName = request.UserName;
        var adminLoginVerified = request.AdminLoginVerified;
        var baseSeverity = _severityClassifier.Classify(eventType, category, statusCode);
        var assessment = await _severityEnricher.EnrichAsync(eventType, resolvedUserName, resolvedTenantId, request.SourceIp,
            adminLoginVerified, baseSeverity, details, ct);

        using var tenantScope = _tenant.UseTenant(resolvedTenantId);
        var audit = new SecurityAuditEvent(
            resolvedTenantId,
            resolvedUserName,
            eventType,
            category,
            request.HttpMethod,
            request.RequestPath,
            request.SourceIp,
            countryCode,
            statusCode,
            assessment.Details,
            assessment.Severity);

        try
        {
            _db.SecurityAuditEvents.Add(audit);
            await _notificationQueue.QueueForAsync(audit, ct);
            await _db.SaveChangesAsync(ct);
        }
        catch (Exception exception)
        {
            _logger.LogError(exception, "Unable to save security audit event {EventType}", eventType);
            _db.Entry(audit).State = EntityState.Detached;
        }
    }
}

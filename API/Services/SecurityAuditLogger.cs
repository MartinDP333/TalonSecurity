using Application.Interfaces;
using Domain.Entities;
using Domain.Enums;
using Infrastructure.Persistence;
using Infrastructure.Services;
using Microsoft.EntityFrameworkCore;

namespace API.Services;

public sealed class SecurityAuditLogger
{
    private readonly SecurityDbContext _db;
    private readonly ICurrentTenantService _tenant;
    private readonly IHttpContextAccessor _http;
    private readonly ILogger<SecurityAuditLogger> _logger;
    private readonly GeoIpCountryLookup _geoIp;
    private static readonly Guid SystemTenantId = Guid.Parse("11111111-1111-1111-1111-111111111111");

    public SecurityAuditLogger(SecurityDbContext db, ICurrentTenantService tenant, IHttpContextAccessor http, ILogger<SecurityAuditLogger> logger, GeoIpCountryLookup geoIp)
        => (_db, _tenant, _http, _logger, _geoIp) = (db, tenant, http, logger, geoIp);

    public async Task WriteAsync(string eventType, string category, string? details = null, int? statusCode = null, string? userName = null, Guid? tenantId = null, CancellationToken ct = default)
    {
        var context = _http.HttpContext;
        var sourceIp = context?.Items.TryGetValue("VerifiedLoginSourceIp", out var verifiedSourceIp) == true
            && verifiedSourceIp is string verifiedIp && !string.IsNullOrWhiteSpace(verifiedIp)
                ? verifiedIp
                : API.ClientIpAddress.Get(context ?? new DefaultHttpContext());
        var countryCode = _geoIp.LookupCountryCode(sourceIp);
        var severity = Classify(eventType, category, statusCode);

        var resolvedTenantId = tenantId ?? _tenant.TenantId ?? SystemTenantId;

        if (eventType == "LoginSuccess" && context?.Items.TryGetValue("AdminLoginVerified", out var adminLogin) == true
            && adminLogin is true && !string.IsNullOrWhiteSpace(userName) && !string.IsNullOrWhiteSpace(sourceIp))
        {
            var isNewTenantUserIp = !await _db.SecurityAuditEvents.IgnoreQueryFilters().AsNoTracking()
                .AnyAsync(x => x.TenantId == resolvedTenantId
                    && x.UserName == userName
                    && x.SourceIp == sourceIp
                    && x.EventType == "LoginSuccess", ct);
            if (isNewTenantUserIp)
            {
                severity = SeverityLevel.High;
                details = $"{details}; first successful admin login for this account from this IP in this tenant.";
            }
        }

        if (eventType == "LoginFailure" && !string.IsNullOrWhiteSpace(sourceIp))
        {
            var cutoff = DateTime.UtcNow.AddMinutes(-15);
            var previousFailures = await _db.SecurityAuditEvents.IgnoreQueryFilters().CountAsync(
                x => x.EventType == "LoginFailure" && x.SourceIp == sourceIp && x.OccurredAt >= cutoff,
                ct);
            var totalFailures = previousFailures + 1;
            severity = totalFailures >= 5 ? SeverityLevel.Critical
                : totalFailures >= 3 ? SeverityLevel.High
                : SeverityLevel.Medium;
            details = $"{details}; failed attempts from source IP in last 15m: {totalFailures}";
        }

        using var tenantScope = _tenant.UseTenant(resolvedTenantId);
        var audit = new SecurityAuditEvent(
            resolvedTenantId,
            userName ?? context?.User.FindFirst("sub")?.Value ?? context?.User.Identity?.Name,
            eventType,
            category,
            context?.Request.Method ?? "INTERNAL",
            context?.Request.Path.Value ?? "",
            sourceIp,
            countryCode,
            statusCode,
            details,
            severity);

        try
        {
            _db.SecurityAuditEvents.Add(audit);

            if (eventType == "LoginSuccess" && severity >= SeverityLevel.High)
            {
                var matchingRules = await _db.AlertRules
                    .Where(rule => rule.TenantId == resolvedTenantId && rule.IsEnabled)
                    .ToListAsync(ct);
                var matchingRecipient = matchingRules
                    .Where(rule => rule.MatchesAudit(eventType, audit.RequestPath, sourceIp ?? string.Empty, severity))
                    .Select(rule => rule.NotificationEmail)
                    .FirstOrDefault(email => !string.IsNullOrWhiteSpace(email));
                if (matchingRecipient is not null)
                {
                    _db.Notifications.Add(new Notification(resolvedTenantId, matchingRecipient,
                        $"High-severity security audit event: {eventType} for admin {audit.UserName ?? "unknown"} from {sourceIp}."));
                }
            }

            await _db.SaveChangesAsync(ct);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unable to save security audit event {EventType}", eventType);
            _db.Entry(audit).State = EntityState.Detached;
        }
    }

    private static SeverityLevel Classify(string eventType, string category, int? statusCode)
    {
        if (eventType == "LoginFailure") return SeverityLevel.Medium;
        if (eventType == "AuthorizationFailure") return SeverityLevel.High;
        if (eventType == "UnhandledException" || statusCode is >= 500) return SeverityLevel.High;
        if (category == "DatabaseChange" || category == "SensitiveAccess") return SeverityLevel.Low;
        if (statusCode is >= 400) return SeverityLevel.Medium;
        return SeverityLevel.Low;
    }
}
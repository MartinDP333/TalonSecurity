namespace API.Services;

public sealed class AuditRequestContextResolver : IAuditRequestContextResolver
{
    public AuditRequestContext Resolve(HttpContext? context, string? explicitUserName)
    {
        var sourceIp = context?.Items.TryGetValue("VerifiedLoginSourceIp", out var verifiedSourceIp) == true
            && verifiedSourceIp is string verifiedIp && !string.IsNullOrWhiteSpace(verifiedIp)
                ? verifiedIp
                : context is null ? null : ClientIpAddress.Get(context);
        var userName = explicitUserName ?? context?.User.FindFirst("sub")?.Value ?? context?.User.Identity?.Name;
        var adminLoginVerified = context?.Items.TryGetValue("AdminLoginVerified", out var verified) == true && verified is true;
        return new AuditRequestContext(sourceIp, context?.Request.Method ?? "INTERNAL", context?.Request.Path.Value ?? string.Empty,
            userName, adminLoginVerified);
    }
}

namespace API.Services;

public sealed record AuditRequestContext(
    string? SourceIp,
    string HttpMethod,
    string RequestPath,
    string? UserName,
    bool AdminLoginVerified);

public interface IAuditRequestContextResolver
{
    AuditRequestContext Resolve(HttpContext? context, string? explicitUserName);
}

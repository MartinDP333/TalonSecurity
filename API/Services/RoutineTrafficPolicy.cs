using Microsoft.AspNetCore.Routing;

namespace API.Services;

public static class RoutineTrafficPolicy
{
    private static readonly string[] ExcludedPrefixes =
    {
        "/api/auth", "/api/memberships", "/api/platform-admin", "/api/protected-sites",
        "/api/tenant-api-keys", "/api/banking", "/api/cart", "/api/threatlogs"
    };

    public static string? GetRouteTemplate(HttpContext context)
    {
        if (!HttpMethods.IsGet(context.Request.Method)
            || context.Response.StatusCode is < 200 or >= 300
            || context.User.Identity?.IsAuthenticated != true
            || context.Items["SiteTenantId"] is not Guid tenantId
            || tenantId == Guid.Empty)
            return null;

        var path = context.Request.Path.Value ?? string.Empty;
        if (!path.StartsWith("/api/", StringComparison.OrdinalIgnoreCase)
            || ExcludedPrefixes.Any(prefix => path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
            return null;

        return (context.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText;
    }
}

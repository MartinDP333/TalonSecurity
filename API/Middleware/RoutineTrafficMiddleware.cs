using API.Services;
using Application.Interfaces;

namespace API.Middleware;

public sealed class RoutineTrafficMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<RoutineTrafficMiddleware> _logger;

    public RoutineTrafficMiddleware(RequestDelegate next, ILogger<RoutineTrafficMiddleware> logger)
        => (_next, _logger) = (next, logger);

    public async Task InvokeAsync(HttpContext context, ITrafficAggregationService aggregator, ICurrentTenantService tenant)
    {
        await _next(context);
        var route = RoutineTrafficPolicy.GetRouteTemplate(context);
        if (route is null || context.Response.StatusCode is < 200 or >= 300
            || tenant.TenantId is not Guid tenantId || tenantId == Guid.Empty) return;

        try
        {
            await aggregator.RecordAsync(tenantId, route, context.Response.StatusCode, DateTimeOffset.UtcNow, context.RequestAborted);
            context.Items["RoutineTrafficAggregated"] = true;
        }
        catch (Exception ex)
        {
            // Aggregation is best-effort; it must not fail an otherwise successful read.
            _logger.LogWarning(ex, "Routine read aggregation failed for tenant {TenantId} and route {RouteTemplate}.", tenantId, route);
        }
    }
}

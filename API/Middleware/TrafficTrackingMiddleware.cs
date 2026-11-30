using API;
using Application.Interfaces;
using API.Services;
using MassTransit;
using Shared.Contracts;

namespace API.Middleware;

public sealed class TrafficTrackingMiddleware
{
    private readonly RequestDelegate _next;
    public TrafficTrackingMiddleware(RequestDelegate next) => _next = next;

    public async Task InvokeAsync(HttpContext context, IPublishEndpoint publishEndpoint, ICurrentTenantService tenant)
    {
        var routineReadCandidate = RoutineTrafficPolicy.GetRouteTemplate(context) is not null;
        if (!routineReadCandidate)
            await PublishTrafficEventAsync(context, publishEndpoint, tenant);

        await _next(context);

        if (routineReadCandidate && context.Response.StatusCode is >= 200 and < 300) return;
        if (routineReadCandidate)
            await PublishTrafficEventAsync(context, publishEndpoint, tenant);
    }

    private static async Task PublishTrafficEventAsync(HttpContext context, IPublishEndpoint publishEndpoint, ICurrentTenantService tenant)
    {
        var ipAddress = ClientIpAddress.Get(context);
        if (string.IsNullOrWhiteSpace(ipAddress)) return;
        await publishEndpoint.Publish(new TrafficEvent
        {
            IpAddress = ipAddress,
            TenantId = tenant.TenantId,
            SiteTenantId = context.Items.TryGetValue("SiteTenantId", out var siteTenantId)
                && siteTenantId is Guid resolvedSiteTenantId ? resolvedSiteTenantId : tenant.TenantId,
            Hostname = context.Request.Host.Host,
            Endpoint = context.Request.Path,
            UserAgent = context.Request.Headers.UserAgent.ToString() ?? "Unknown",
            Timestamp = DateTime.UtcNow
        }, context.RequestAborted);
    }
}

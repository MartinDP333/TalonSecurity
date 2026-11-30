using API.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;
using Xunit;

namespace Isolation.Tests;

public sealed class RoutineTrafficPolicyTests
{
    [Fact]
    public void Aggregates_only_successful_authenticated_non_sensitive_get_routes()
    {
        var context = new DefaultHttpContext();
        context.User = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity("test"));
        context.Items["SiteTenantId"] = Guid.NewGuid();
        context.Request.Method = "GET";
        context.Request.Path = "/api/catalog/items";
        context.Response.StatusCode = StatusCodes.Status200OK;
        context.SetEndpoint(new RouteEndpoint(_ => Task.CompletedTask,
            RoutePatternFactory.Parse("/api/catalog/items"), 0, EndpointMetadataCollection.Empty, "catalog-items"));

        Assert.Equal("/api/catalog/items", RoutineTrafficPolicy.GetRouteTemplate(context));

        context.Request.Method = "POST";
        Assert.Null(RoutineTrafficPolicy.GetRouteTemplate(context));
        context.Request.Method = "GET";
        context.Request.Path = "/api/platform-admin/users";
        Assert.Null(RoutineTrafficPolicy.GetRouteTemplate(context));
        context.Request.Path = "/api/catalog/items";
        context.Response.StatusCode = StatusCodes.Status500InternalServerError;
        Assert.Null(RoutineTrafficPolicy.GetRouteTemplate(context));
        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Items.Remove("SiteTenantId");
        Assert.Null(RoutineTrafficPolicy.GetRouteTemplate(context));
    }
}

namespace API.Middleware;

public sealed class OriginalRemoteIpMiddleware
{
    private readonly RequestDelegate _next;
    public OriginalRemoteIpMiddleware(RequestDelegate next) => _next = next;

    public Task InvokeAsync(HttpContext context)
    {
        context.Items["OriginalRemoteIpAddress"] = context.Connection.RemoteIpAddress;
        return _next(context);
    }
}

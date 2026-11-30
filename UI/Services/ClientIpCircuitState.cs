using Microsoft.AspNetCore.Http;
using Microsoft.JSInterop;
using System.Net;

namespace UI.Services;

public sealed class ClientIpCircuitState
{
    private string? _ipAddress;

    public string? IpAddress => Volatile.Read(ref _ipAddress);

    public void Capture(HttpContext? context)
    {
        if (context is null) return;
        var candidate = context.Items.TryGetValue("BrowserClientIp", out var resolvedIp) && resolvedIp is string ip
            ? ip
            : context.Connection.RemoteIpAddress?.ToString();
        Set(candidate);
    }

    public async Task CaptureFromBrowserAsync(IJSRuntime jsRuntime, CancellationToken cancellationToken = default)
    {
        try
        {
            var browserIp = await jsRuntime.InvokeAsync<string?>("talonClientIp.get", cancellationToken);
            Set(browserIp);
        }
        catch (InvalidOperationException)
        {
            // JS interop can be unavailable during prerender; a later render can retry.
        }
        catch (JSDisconnectedException)
        {
            // The circuit can reconnect; retain the last valid address.
        }
    }

    public void Set(string? ipAddress)
    {
        if (!IPAddress.TryParse(ipAddress, out var address)) return;
        Volatile.Write(ref _ipAddress, address.IsIPv4MappedToIPv6 ? address.MapToIPv4().ToString() : address.ToString());
    }
}

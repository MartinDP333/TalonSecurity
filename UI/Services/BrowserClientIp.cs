using System.Net;

namespace UI.Services;

public sealed class BrowserClientIp
{
    public string? Address { get; private set; }

    public void Set(string? address)
    {
        if (!IPAddress.TryParse(address, out var parsed))
        {
            Address = null;
            return;
        }
        Address = parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4().ToString() : parsed.ToString();
    }
}

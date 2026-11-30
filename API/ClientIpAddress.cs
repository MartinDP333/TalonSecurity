using System.Net;
using System.Net.Sockets;
using API.Services;

namespace API;

public static class ClientIpAddress
{
    public static string? Get(HttpContext context)
    {
        if (context.Items.TryGetValue("VerifiedClientIp", out var verified) && verified is string verifiedIp)
            return verifiedIp;
        var resolver = context.RequestServices?.GetService<ITrustedClientIpResolver>();
        if (resolver is not null && resolver.TryResolve(context, out var trustedClientIp))
        {
            context.Items["VerifiedClientIp"] = trustedClientIp;
            return trustedClientIp;
        }
        return Format(context.Connection.RemoteIpAddress);
    }

    public static string? Format(IPAddress? address)
    {
        if (address is null) return null;
        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4().ToString() : address.ToString();
    }

    public static bool IsInternal(HttpContext context)
    {
        var address = context.Connection.RemoteIpAddress;
        if (address is null) return true;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address)) return true;
        if (address.AddressFamily != AddressFamily.InterNetwork) return false;

        var bytes = address.GetAddressBytes();
        return bytes[0] == 10
            || (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31)
            || (bytes[0] == 192 && bytes[1] == 168)
            || (bytes[0] == 169 && bytes[1] == 254)
            || (bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127);
    }
}

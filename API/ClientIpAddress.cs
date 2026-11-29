using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Configuration;
using Shared;

namespace API;

public static class ClientIpAddress
{
    public static string? Get(HttpContext context)
    {
        var configuration = context.RequestServices.GetService(typeof(IConfiguration)) as IConfiguration;
        var key = configuration?["TrustedClientIp:SigningKey"]
            ?? configuration?["Jwt:Key"]
            ?? Environment.GetEnvironmentVariable("TRUSTED_CLIENT_IP_SIGNING_KEY")
            ?? Environment.GetEnvironmentVariable("JWT_KEY");
        var headers = context.Request.Headers;
        var directPeer = context.Items.TryGetValue("OriginalRemoteIpAddress", out var originalPeer)
            ? originalPeer as IPAddress
            : context.Connection.RemoteIpAddress;
        var trustedProxyNetworks = configuration?["TrustedClientIp:TrustedProxyNetworks"] ?? "10.244.0.0/24";
        var trustedProxy = trustedProxyNetworks.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Any(cidr => IsInNetwork(directPeer, cidr));
        if (trustedProxy)
        {
            if (TrustedClientIpAssertion.TryValidate(
                    headers[TrustedClientIpAssertion.IpHeader].FirstOrDefault(),
                    headers[TrustedClientIpAssertion.TimestampHeader].FirstOrDefault(),
                    headers[TrustedClientIpAssertion.SignatureHeader].FirstOrDefault(),
                    key, DateTimeOffset.UtcNow, out var assertedIp))
                return assertedIp;

            if (IPAddress.TryParse(headers["X-Talon-Trusted-Client-IP"].FirstOrDefault(), out var wafResolvedIp))
                return wafResolvedIp.IsIPv4MappedToIPv6 ? wafResolvedIp.MapToIPv4().ToString() : wafResolvedIp.ToString();

            var forwardedAddress = context.Connection.RemoteIpAddress;
            if (forwardedAddress is not null)
                return forwardedAddress.IsIPv4MappedToIPv6 ? forwardedAddress.MapToIPv4().ToString() : forwardedAddress.ToString();
        }

        var address = directPeer;
        if (address is null) return null;
        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4().ToString() : address.ToString();
    }

    private static bool IsInNetwork(IPAddress? address, string cidr)
    {
        if (address is null) return false;
        var parts = cidr.Split('/', 2);
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var network)
            || !int.TryParse(parts[1], out var prefix)) return false;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (network.IsIPv4MappedToIPv6) network = network.MapToIPv4();
        var addressBytes = address.GetAddressBytes();
        var networkBytes = network.GetAddressBytes();
        if (addressBytes.Length != networkBytes.Length || prefix < 0 || prefix > addressBytes.Length * 8) return false;
        var fullBytes = prefix / 8;
        var remainingBits = prefix % 8;
        for (var i = 0; i < fullBytes; i++)
            if (addressBytes[i] != networkBytes[i]) return false;
        if (remainingBits == 0) return true;
        var mask = (byte)(0xff << (8 - remainingBits));
        return (addressBytes[fullBytes] & mask) == (networkBytes[fullBytes] & mask);
    }

    public static bool IsInternal(HttpContext context)
    {
        var addressText = Get(context);
        if (!IPAddress.TryParse(addressText, out var address)) return true;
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

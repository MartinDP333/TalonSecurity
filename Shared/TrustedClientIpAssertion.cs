using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Shared;

public static class TrustedClientIpAssertion
{
    public const string IpHeader = "X-Talon-Client-IP";
    public const string TimestampHeader = "X-Talon-Client-IP-Timestamp";
    public const string SignatureHeader = "X-Talon-Client-IP-Signature";
    public static readonly TimeSpan MaximumAge = TimeSpan.FromMinutes(1);

    public static string Sign(string ipAddress, string key, DateTimeOffset timestamp)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ipAddress);
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        if (!IPAddress.TryParse(ipAddress, out var parsed))
            throw new ArgumentException("Client address must be an IP address.", nameof(ipAddress));
        var normalizedIp = parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4().ToString() : parsed.ToString();
        return Convert.ToBase64String(Hmac(key, Payload(normalizedIp, timestamp.ToUnixTimeSeconds())));
    }

    public static bool TryValidate(string? ipAddress, string? timestampValue, string? signature, string? key,
        DateTimeOffset now, out string normalizedIp)
    {
        normalizedIp = string.Empty;
        if (string.IsNullOrWhiteSpace(key) || string.IsNullOrWhiteSpace(ipAddress)
            || !long.TryParse(timestampValue, NumberStyles.None, CultureInfo.InvariantCulture, out var unixTime)
            || !IPAddress.TryParse(ipAddress, out var parsed)
            || string.IsNullOrWhiteSpace(signature))
            return false;

        DateTimeOffset timestamp;
        try { timestamp = DateTimeOffset.FromUnixTimeSeconds(unixTime); }
        catch (ArgumentOutOfRangeException) { return false; }
        if ((now - timestamp).Duration() > MaximumAge) return false;

        byte[] supplied;
        try { supplied = Convert.FromBase64String(signature); }
        catch (FormatException) { return false; }

        normalizedIp = parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4().ToString() : parsed.ToString();
        var expected = Hmac(key, Payload(normalizedIp, unixTime));
        if (!CryptographicOperations.FixedTimeEquals(expected, supplied))
        {
            normalizedIp = string.Empty;
            return false;
        }
        return true;
    }

    private static byte[] Hmac(string key, string payload)
        => HMACSHA256.HashData(Encoding.UTF8.GetBytes(key), Encoding.UTF8.GetBytes(payload));

    private static string Payload(string ipAddress, long unixTime)
        => $"{unixTime}\n{ipAddress}";
}

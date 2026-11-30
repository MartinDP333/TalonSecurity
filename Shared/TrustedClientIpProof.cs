using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Shared;

public static class TrustedClientIpProof
{
    public const string IpHeader = "X-Talon-Client-IP";
    public const string TimestampHeader = "X-Talon-Client-IP-Timestamp";
    public const string SignatureHeader = "X-Talon-Client-IP-Signature";
    public static readonly TimeSpan MaximumAge = TimeSpan.FromMinutes(2);

    public static string Sign(string ipAddress, long timestampUnixSeconds, string secret)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(secret);
        if (Encoding.UTF8.GetByteCount(secret) < 32)
            throw new ArgumentException("The client-IP signing key must be at least 32 bytes.", nameof(secret));
        var canonicalIp = NormalizeIp(ipAddress) ?? throw new ArgumentException("A valid IP address is required.", nameof(ipAddress));
        var payload = $"{canonicalIp}\n{timestampUnixSeconds.ToString(CultureInfo.InvariantCulture)}";
        var hash = HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(payload));
        return Convert.ToHexString(hash);
    }

    public static bool TryValidate(string? ipAddress, string? timestamp, string? signature, string? secret, DateTimeOffset now, out string normalizedIp)
    {
        normalizedIp = string.Empty;
        if (string.IsNullOrWhiteSpace(secret)
            || Encoding.UTF8.GetByteCount(secret) < 32
            || string.IsNullOrWhiteSpace(ipAddress)
            || string.IsNullOrWhiteSpace(timestamp)
            || string.IsNullOrWhiteSpace(signature)
            || !long.TryParse(timestamp, NumberStyles.None, CultureInfo.InvariantCulture, out var timestampValue)
            || !IPAddress.TryParse(ipAddress, out _))
            return false;

        var currentTimestamp = now.ToUnixTimeSeconds();
        var maximumAgeSeconds = (long)MaximumAge.TotalSeconds;
        if (timestampValue < currentTimestamp - maximumAgeSeconds || timestampValue > currentTimestamp + maximumAgeSeconds)
            return false;

        normalizedIp = NormalizeIp(ipAddress)!;
        var expected = Sign(normalizedIp, timestampValue, secret);
        try
        {
            return CryptographicOperations.FixedTimeEquals(
                Convert.FromHexString(expected), Convert.FromHexString(signature));
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static string? NormalizeIp(string? ipAddress)
    {
        if (!IPAddress.TryParse(ipAddress, out var address)) return null;
        return (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();
    }
}

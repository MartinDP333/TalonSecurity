using System.Net;
using System.Net.Sockets;

namespace API.Services;

public sealed class LoginAttemptThrottle
{
    public const int AccountIpLimit = 8;
    public static readonly TimeSpan AccountIpWindow = TimeSpan.FromMinutes(2);
    public static readonly TimeSpan AccountIpCooldown = TimeSpan.FromMinutes(2);
    public const int IpLimit = 30;
    public static readonly TimeSpan IpWindow = TimeSpan.FromMinutes(1);
    public static readonly TimeSpan IpCooldown = TimeSpan.FromMinutes(1);
    private const int MaximumBuckets = 20_000;

    private readonly object _gate = new();
    private readonly Dictionary<string, Bucket> _buckets = new(StringComparer.Ordinal);

    public bool TryAcquire(string? accountName, string? ipAddress, DateTimeOffset now, out TimeSpan retryAfter)
    {
        retryAfter = TimeSpan.Zero;
        var normalizedIp = NormalizeIp(ipAddress);
        var normalizedAccount = (accountName ?? string.Empty).Trim().ToUpperInvariant();
        var ipKey = $"ip:{normalizedIp}";
        var pairKey = $"account-ip:{normalizedIp}:{normalizedAccount}";

        lock (_gate)
        {
            Prune(now);
            if (!TryAcquireBucket(ipKey, IpLimit, IpWindow, IpCooldown, now, out retryAfter))
                return false;
            if (!TryAcquireBucket(pairKey, AccountIpLimit, AccountIpWindow, AccountIpCooldown, now, out retryAfter))
                return false;
            return true;
        }
    }

    private bool TryAcquireBucket(string key, int limit, TimeSpan window, TimeSpan cooldown, DateTimeOffset now, out TimeSpan retryAfter)
    {
        retryAfter = TimeSpan.Zero;
        if (!_buckets.TryGetValue(key, out var bucket))
        {
            bucket = new Bucket();
            _buckets[key] = bucket;
        }

        bucket.LastTouched = now;
        if (bucket.BlockedUntil > now)
        {
            retryAfter = bucket.BlockedUntil - now;
            return false;
        }

        bucket.BlockedUntil = DateTimeOffset.MinValue;
        while (bucket.Attempts.TryPeek(out var oldest) && now - oldest >= window)
            bucket.Attempts.Dequeue();

        if (bucket.Attempts.Count >= limit)
        {
            bucket.BlockedUntil = now.Add(cooldown);
            retryAfter = cooldown;
            return false;
        }

        bucket.Attempts.Enqueue(now);
        return true;
    }

    private void Prune(DateTimeOffset now)
    {
        if (_buckets.Count > MaximumBuckets)
        {
            foreach (var key in _buckets.Where(entry => entry.Value.BlockedUntil <= now
                         && (!entry.Value.Attempts.TryPeek(out var oldest) || now - oldest >= IpWindow))
                     .Select(entry => entry.Key).ToArray())
                _buckets.Remove(key);
            if (_buckets.Count > MaximumBuckets)
            {
                foreach (var key in _buckets.OrderBy(entry => entry.Value.LastTouched)
                             .Take(_buckets.Count - MaximumBuckets).Select(entry => entry.Key).ToArray())
                    _buckets.Remove(key);
            }
        }
    }

    private static string NormalizeIp(string? value)
    {
        if (!IPAddress.TryParse(value, out var ip)) return "unknown";
        return ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4().ToString() : ip.ToString();
    }

    private sealed class Bucket
    {
        public Queue<DateTimeOffset> Attempts { get; } = new();
        public DateTimeOffset BlockedUntil { get; set; } = DateTimeOffset.MinValue;
        public DateTimeOffset LastTouched { get; set; } = DateTimeOffset.MinValue;
    }
}

using System.Globalization;
using System.Text;
using StackExchange.Redis;

namespace API.Services;

public sealed record RoutineTrafficAggregate(DateTimeOffset MinuteUtc, string RouteTemplate, string StatusClass, long Count);

public sealed class RoutineTrafficAggregator
{
    private const int RetainedMinutes = 60;
    private static readonly TimeSpan BucketExpiry = TimeSpan.FromDays(2);
    private readonly IConnectionMultiplexer _redis;

    public RoutineTrafficAggregator(IConnectionMultiplexer redis) => _redis = redis;

    public async Task RecordAsync(Guid tenantId, string routeTemplate, int statusCode, DateTimeOffset timestamp, CancellationToken ct = default)
    {
        if (tenantId == Guid.Empty || string.IsNullOrWhiteSpace(routeTemplate)) return;
        ct.ThrowIfCancellationRequested();
        var minute = TruncateToMinute(timestamp);
        var minuteToken = minute.ToString("yyyyMMddHHmm", CultureInfo.InvariantCulture);
        var statusClass = $"{statusCode / 100}xx";
        var field = $"{statusClass}|{Convert.ToBase64String(Encoding.UTF8.GetBytes(routeTemplate))}";
        var bucketKey = $"traffic:aggregate:tenant:{tenantId:N}:minute:{minuteToken}";
        var indexKey = $"traffic:aggregate:index:tenant:{tenantId:N}";
        var db = _redis.GetDatabase();
        var count = await db.HashIncrementAsync(bucketKey, field, 1).ConfigureAwait(false);
        if (count == 1) await db.KeyExpireAsync(bucketKey, BucketExpiry).ConfigureAwait(false);
        await db.SortedSetAddAsync(indexKey, minuteToken, minute.ToUnixTimeSeconds()).ConfigureAwait(false);
        await db.KeyExpireAsync(indexKey, BucketExpiry).ConfigureAwait(false);
        var cutoff = timestamp.ToUniversalTime().AddMinutes(-RetainedMinutes).ToUnixTimeSeconds();
        await db.SortedSetRemoveRangeByScoreAsync(indexKey, double.NegativeInfinity, cutoff).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<RoutineTrafficAggregate>> GetRecentAsync(Guid tenantId, DateTimeOffset now, CancellationToken ct = default)
    {
        if (tenantId == Guid.Empty) return Array.Empty<RoutineTrafficAggregate>();
        ct.ThrowIfCancellationRequested();
        var db = _redis.GetDatabase();
        var indexKey = $"traffic:aggregate:index:tenant:{tenantId:N}";
        var minScore = now.ToUniversalTime().AddMinutes(-RetainedMinutes).ToUnixTimeSeconds();
        var buckets = await db.SortedSetRangeByScoreAsync(indexKey, minScore, double.PositiveInfinity).ConfigureAwait(false);
        var results = new List<RoutineTrafficAggregate>();
        foreach (var bucket in buckets)
        {
            if (!DateTimeOffset.TryParseExact(bucket.ToString(), "yyyyMMddHHmm", CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var minute)) continue;
            var key = $"traffic:aggregate:tenant:{tenantId:N}:minute:{bucket}";
            foreach (var entry in await db.HashGetAllAsync(key).ConfigureAwait(false))
            {
                var field = entry.Name.ToString();
                var separator = field.IndexOf('|');
                if (separator <= 0 || !long.TryParse(entry.Value.ToString(), out var count)) continue;
                string route;
                try { route = Encoding.UTF8.GetString(Convert.FromBase64String(field[(separator + 1)..])); }
                catch (FormatException) { continue; }
                results.Add(new RoutineTrafficAggregate(minute, route, field[..separator], count));
            }
        }
        return results.OrderByDescending(x => x.MinuteUtc).ThenBy(x => x.RouteTemplate, StringComparer.Ordinal).Take(500).ToArray();
    }

    public static DateTimeOffset TruncateToMinute(DateTimeOffset value)
    {
        var utc = value.ToUniversalTime();
        return new DateTimeOffset(utc.Year, utc.Month, utc.Day, utc.Hour, utc.Minute, 0, TimeSpan.Zero);
    }
}

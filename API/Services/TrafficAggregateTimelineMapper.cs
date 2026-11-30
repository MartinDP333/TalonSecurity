using System.Security.Cryptography;
using System.Text;
using Application.Interfaces;
using Domain.Enums;

namespace API.Services;

public static class TrafficAggregateTimelineMapper
{
    public static IReadOnlyList<TimelineEntry> Map(Guid tenantId, IEnumerable<RoutineTrafficAggregate> aggregates, DateTime? since = null)
    {
        var filtered = aggregates.Where(item => !since.HasValue || item.MinuteUtc.UtcDateTime >= since.Value.ToUniversalTime());
        return filtered.Select(item => new TimelineEntry(
                CreateStableId(tenantId, item),
                "TrafficAggregate",
                item.MinuteUtc.UtcDateTime,
                "AggregatedRequestTraffic",
                null,
                "ZZ",
                "GET",
                null,
                item.RouteTemplate,
                (int)SeverityLevel.Low,
                (int)Math.Min(item.Count, int.MaxValue),
                $"Aggregated routine requests: count={item.Count}; status={item.StatusClass}; minute_utc={item.MinuteUtc:O}."))
            .OrderByDescending(item => item.OccurredAt)
            .ToArray();
    }

    private static Guid CreateStableId(Guid tenantId, RoutineTrafficAggregate item)
    {
        var seed = $"{tenantId:N}|{item.MinuteUtc:O}|{item.RouteTemplate}|{item.StatusClass}";
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(seed));
        return new Guid(bytes.AsSpan(0, 16));
    }
}

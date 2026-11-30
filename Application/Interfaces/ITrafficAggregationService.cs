namespace Application.Interfaces;

public sealed record TrafficAggregateItem(DateTimeOffset MinuteUtc, string RouteTemplate, string StatusClass, long Count);

public interface ITrafficAggregationService
{
    Task RecordAsync(Guid tenantId, string routeTemplate, int statusCode, DateTimeOffset timestamp, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<TrafficAggregateItem>> GetRecentAsync(Guid tenantId, DateTimeOffset now, CancellationToken cancellationToken = default);
}

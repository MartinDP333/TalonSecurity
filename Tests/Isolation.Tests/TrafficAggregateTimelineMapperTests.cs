using API.Services;
using Application.Interfaces;
using Xunit;

namespace Isolation.Tests;

public sealed class TrafficAggregateTimelineMapperTests
{
    [Fact]
    public void Maps_aggregate_as_distinct_timeline_row_with_count_status_and_route()
    {
        var tenantId = Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        var minute = new DateTimeOffset(2026, 11, 30, 10, 35, 0, TimeSpan.Zero);
        var source = new[] { new TrafficAggregateItem(minute, "/api/tenants", "2xx", 12) };

        var row = Assert.Single(TrafficAggregateTimelineMapper.Map(tenantId, source));

        Assert.Equal("TrafficAggregate", row.RecordType);
        Assert.Equal("AggregatedRequestTraffic", row.EventType);
        Assert.Equal("/api/tenants", row.RequestPath);
        Assert.Equal(12, row.HitCount);
        Assert.Contains("status=2xx", row.Details);
        Assert.Equal("GET", row.HttpMethod);
        Assert.Equal(0, row.Severity);
    }

    [Fact]
    public void Since_filter_and_tenant_scope_are_applied_and_ids_are_deterministic()
    {
        var tenantA = Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        var tenantB = Guid.Parse("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");
        var older = new DateTimeOffset(2026, 11, 30, 10, 0, 0, TimeSpan.Zero);
        var newer = older.AddMinutes(5);
        var source = new[]
        {
            new TrafficAggregateItem(older, "/api/tenants", "2xx", 2),
            new TrafficAggregateItem(newer, "/api/tenants", "2xx", 4)
        };

        var filtered = Assert.Single(TrafficAggregateTimelineMapper.Map(tenantA, source, older.AddMinutes(1).UtcDateTime));
        var sameTenantAgain = Assert.Single(TrafficAggregateTimelineMapper.Map(tenantA, new[] { source[1] }));
        var otherTenant = Assert.Single(TrafficAggregateTimelineMapper.Map(tenantB, new[] { source[1] }));

        Assert.Equal(newer.UtcDateTime, filtered.OccurredAt);
        Assert.Equal(sameTenantAgain.Id, filtered.Id);
        Assert.NotEqual(filtered.Id, otherTenant.Id);
    }
}

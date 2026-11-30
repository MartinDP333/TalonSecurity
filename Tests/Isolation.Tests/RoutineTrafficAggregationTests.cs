using API.Services;
using Moq;
using StackExchange.Redis;
using Xunit;

namespace Isolation.Tests;

public sealed class RoutineTrafficAggregationTests
{
    [Fact]
    public async Task Records_minute_bucket_by_tenant_route_and_status_class()
    {
        var db = new Mock<IDatabase>();
        db.Setup(x => x.HashIncrementAsync(It.IsAny<RedisKey>(), It.IsAny<RedisValue>(), It.IsAny<long>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(1);
        db.Setup(x => x.KeyExpireAsync(It.IsAny<RedisKey>(), It.IsAny<TimeSpan?>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(true);
        db.Setup(x => x.SortedSetAddAsync(It.IsAny<RedisKey>(), It.IsAny<RedisValue>(), It.IsAny<double>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(true);
        db.Setup(x => x.SortedSetRemoveRangeByScoreAsync(It.IsAny<RedisKey>(), It.IsAny<double>(), It.IsAny<double>(), It.IsAny<Exclude>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(0);
        var redis = new Mock<IConnectionMultiplexer>();
        redis.Setup(x => x.GetDatabase(It.IsAny<int>(), It.IsAny<object?>())).Returns(db.Object);
        var service = new RoutineTrafficAggregator(redis.Object);
        var tenant = Guid.NewGuid();
        var time = new DateTimeOffset(2026, 11, 29, 12, 34, 56, TimeSpan.Zero);

        await service.RecordAsync(tenant, "/api/items/{id}", 200, time);

        db.Verify(x => x.HashIncrementAsync(
            It.Is<RedisKey>(key => key.ToString().Contains($"tenant:{tenant:N}:minute:202611291234")),
            It.Is<RedisValue>(field => field.ToString().StartsWith("2xx|")), 1, CommandFlags.None), Times.Once);
        db.Verify(x => x.SortedSetAddAsync(
            It.Is<RedisKey>(key => key.ToString() == $"traffic:aggregate:index:tenant:{tenant:N}"),
            It.Is<RedisValue>(value => value.ToString() == "202611291234"), It.IsAny<double>(), SortedSetWhen.Always, CommandFlags.None), Times.Once);
    }

    [Fact]
    public void Minute_truncation_is_utc_and_removes_seconds()
    {
        var value = new DateTimeOffset(2026, 11, 29, 12, 34, 56, TimeSpan.FromHours(2));
        var actual = RoutineTrafficAggregator.TruncateToMinute(value);
        Assert.Equal(TimeSpan.Zero, actual.Offset);
        Assert.Equal(0, actual.Second);
        Assert.Equal(0, actual.Millisecond);
    }
}

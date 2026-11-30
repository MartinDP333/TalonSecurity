using API.Services;
using Application.Interfaces;
using Domain.Entities;
using Domain.Enums;
using Infrastructure.Persistence;
using Infrastructure.Services;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Moq;
using Xunit;

namespace Isolation.Tests;

public sealed class ThreatLogDashboardServiceTests
{
    [Fact]
    public async Task Notifications_include_high_severity_records_from_each_membership_and_mark_read_state()
    {
        await using var fixture = await Fixture.CreateAsync();
        var tenantCatalog = new Mock<ITenantCatalogService>();
        tenantCatalog.Setup(x => x.GetUserTenantsAsync("dashboard-user", It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UserTenantListItem[]
            {
                new(TenantIsolationApiFactory.AlphaId, "Alpha", "Admin"),
                new(TenantIsolationApiFactory.BetaId, "Beta", "Viewer")
            });
        var telemetry = new Mock<IThreatTelemetryService>();
        var persistedThreat = new ThreatLog(TenantIsolationApiFactory.AlphaId, "203.0.113.1", "/attack", "SQL Injection", SeverityLevel.High, "payload", "DK");
        fixture.Tenant.UseTenant(TenantIsolationApiFactory.AlphaId);
        fixture.Db.ThreatLogs.Add(persistedThreat);
        await fixture.Db.SaveChangesAsync();
        fixture.Db.ChangeTracker.Clear();
        var highThreatId = persistedThreat.Id;
        telemetry.Setup(x => x.GetThreatLogsAsync(TenantIsolationApiFactory.AlphaId, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ThreatLogEntry[]
            {
                new(highThreatId, "203.0.113.1", "/attack", "SQL Injection", (int)SeverityLevel.High, 3, DateTime.UtcNow.AddMinutes(-2), DateTime.UtcNow, "DK"),
                new(Guid.NewGuid(), "203.0.113.2", "/noise", "Probe", (int)SeverityLevel.Low, 1, DateTime.UtcNow, DateTime.UtcNow, "ZZ")
            });
        telemetry.Setup(x => x.GetThreatLogsAsync(TenantIsolationApiFactory.BetaId, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ThreatLogEntry[]
            {
                new(Guid.NewGuid(), "203.0.113.3", "/critical", "XSS", (int)SeverityLevel.Critical, 1, DateTime.UtcNow, DateTime.UtcNow, "US")
            });
        telemetry.Setup(x => x.GetAuditEntriesAsync(It.IsAny<Guid>(), It.IsAny<DateTime?>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(Array.Empty<AuditEntry>());
        var service = new ThreatLogDashboardService(fixture.Db, tenantCatalog.Object, telemetry.Object);

        var notifications = await service.GetNotificationsAsync("dashboard-user");

        Assert.Equal(2, notifications.Count);
        Assert.Contains(notifications, item => item.Id == highThreatId && item.TenantName == "Alpha" && item.Details.Contains("seen 3 times"));
        Assert.All(notifications, item => Assert.False(item.IsRead));
        Assert.Equal(MarkAlertReadResult.Updated,
            await service.MarkNotificationReadAsync("dashboard-user", "ThreatLog", highThreatId));
        Assert.Equal(MarkAlertReadResult.AlreadyRead,
            await service.MarkNotificationReadAsync("dashboard-user", "ThreatLog", highThreatId));
        Assert.Equal(MarkAlertReadResult.NotFound,
            await service.MarkNotificationReadAsync("dashboard-user", "Unknown", highThreatId));
    }

    [Fact]
    public async Task Read_state_cannot_be_created_for_alert_in_tenant_without_membership()
    {
        await using var fixture = await Fixture.CreateAsync();
        var threat = new ThreatLog(TenantIsolationApiFactory.BetaId, "203.0.113.9", "/beta", "XSS", SeverityLevel.High, "", "ZZ");
        fixture.Tenant.UseTenant(TenantIsolationApiFactory.BetaId);
        fixture.Db.ThreatLogs.Add(threat);
        await fixture.Db.SaveChangesAsync();
        fixture.Db.ChangeTracker.Clear();
        var catalog = new Mock<ITenantCatalogService>();
        catalog.Setup(x => x.GetUserTenantsAsync("dashboard-user", It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UserTenantListItem[] { new(TenantIsolationApiFactory.AlphaId, "Alpha", "Admin") });
        var telemetry = Mock.Of<IThreatTelemetryService>();
        var service = new ThreatLogDashboardService(fixture.Db, catalog.Object, telemetry);

        var result = await service.MarkNotificationReadAsync("dashboard-user", "ThreatLog", threat.Id);

        Assert.Equal(MarkAlertReadResult.NotFound, result);
        Assert.Empty(await fixture.Db.UserAlertReadStates.ToListAsync());
    }

    private sealed class Fixture : IAsyncDisposable
    {
        private readonly SqliteConnection _connection;
        public SecurityDbContext Db { get; }
        public Infrastructure.Services.CurrentTenantService Tenant { get; }

        private Fixture(SqliteConnection connection, SecurityDbContext db, Infrastructure.Services.CurrentTenantService tenant)
            => (_connection, Db, Tenant) = (connection, db, tenant);

        public static async Task<Fixture> CreateAsync()
        {
            var connection = new SqliteConnection("Data Source=:memory:");
            await connection.OpenAsync();
            var tenant = new Infrastructure.Services.CurrentTenantService();
            var options = new DbContextOptionsBuilder<SecurityDbContext>().UseSqlite(connection).Options;
            var db = new SecurityDbContext(options, tenant);
            await db.Database.EnsureCreatedAsync();
            var alpha = new Tenant(TenantIsolationApiFactory.AlphaId, "Alpha");
            var beta = new Tenant(TenantIsolationApiFactory.BetaId, "Beta");
            db.Tenants.AddRange(alpha, beta);
            var user = new UserAccount("dashboard-user", "hash");
            db.UserAccounts.Add(user);
            db.TenantMemberships.Add(new TenantMembership(alpha.Id, user.Id, "Admin"));
            tenant.UseTenant(alpha.Id);
            using (tenant.AllowCrossTenantWrites()) await db.SaveChangesAsync();
            db.ChangeTracker.Clear();
            return new Fixture(connection, db, tenant);
        }

        public async ValueTask DisposeAsync()
        {
            await Db.DisposeAsync();
            await _connection.DisposeAsync();
        }
    }
}

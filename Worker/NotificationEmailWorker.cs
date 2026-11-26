using Application.Interfaces;
using Domain.Entities;
using Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Worker;

public sealed class NotificationEmailWorker : BackgroundService
{
    private const int BatchSize = 20;
    private const int MaxAttempts = 5;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IConfiguration _configuration;
    private readonly ILogger<NotificationEmailWorker> _logger;

    public NotificationEmailWorker(IServiceScopeFactory scopeFactory, IConfiguration configuration, ILogger<NotificationEmailWorker> logger)
        => (_scopeFactory, _configuration, _logger) = (scopeFactory, configuration, logger);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var pollSeconds = Math.Clamp(_configuration.GetValue("Email:PollSeconds", 5), 1, 300);
        _logger.LogInformation("Notification email worker started; polling every {PollSeconds} seconds.", pollSeconds);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await ProcessBatchAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception)
            {
                _logger.LogError(exception, "Notification email polling failed.");
            }

            await Task.Delay(TimeSpan.FromSeconds(pollSeconds), stoppingToken);
        }
    }

    private async Task ProcessBatchAsync(CancellationToken cancellationToken)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SecurityDbContext>();
        var emailSender = scope.ServiceProvider.GetRequiredService<IEmailSender>();
        var currentTenant = scope.ServiceProvider.GetRequiredService<ICurrentTenantService>();
        var notifications = await db.Notifications.IgnoreQueryFilters()
            .Where(n => !n.IsSent && n.AttemptCount < MaxAttempts && (!n.NextAttemptAt.HasValue || n.NextAttemptAt <= DateTime.UtcNow))
            .OrderBy(n => n.NextAttemptAt)
            .Take(BatchSize)
            .ToListAsync(cancellationToken);

        foreach (var notification in notifications)
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var tenantScope = currentTenant.UseTenant(notification.TenantId);
            try
            {
                await emailSender.SendAsync(notification.Destination, "TalonSecurity threat alert", notification.Message, cancellationToken);
                notification.MarkAsSent();
                await db.SaveChangesAsync(cancellationToken);
                _logger.LogInformation("Sent notification {NotificationId} for tenant {TenantId}.", notification.Id, notification.TenantId);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                var attempts = notification.AttemptCount + 1;
                var delayMinutes = Math.Min(60, (int)Math.Pow(2, Math.Min(attempts, 6)));
                notification.RecordFailedAttempt(exception.Message, DateTime.UtcNow.AddMinutes(delayMinutes));
                await db.SaveChangesAsync(cancellationToken);
                _logger.LogWarning(exception, "Email attempt {Attempt}/{MaxAttempts} failed for notification {NotificationId}; retry at {RetryAt}.", attempts, MaxAttempts, notification.Id, notification.NextAttemptAt);
            }
        }
    }
}

using Application.Interfaces;
using Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace NotificationWorker;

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
            try { await ProcessBatchAsync(stoppingToken); }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (Exception exception) { _logger.LogError(exception, "Notification email polling failed."); }

            await Task.Delay(TimeSpan.FromSeconds(pollSeconds), stoppingToken);
        }
    }

    private async Task ProcessBatchAsync(CancellationToken cancellationToken)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SecurityDbContext>();
        var sender = scope.ServiceProvider.GetRequiredService<IEmailSender>();
        var tenantContext = scope.ServiceProvider.GetRequiredService<ICurrentTenantService>();
        var pending = await db.Notifications.IgnoreQueryFilters()
            .Where(x => !x.IsSent && x.AttemptCount < MaxAttempts && (!x.NextAttemptAt.HasValue || x.NextAttemptAt <= DateTime.UtcNow))
            .OrderBy(x => x.NextAttemptAt).Take(BatchSize).ToListAsync(cancellationToken);

        foreach (var item in pending)
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var tenantScope = tenantContext.UseTenant(item.TenantId);
            try
            {
                await sender.SendAsync(item.Destination, "TalonSecurity threat alert", item.Message, cancellationToken);
                item.MarkAsSent();
                await db.SaveChangesAsync(cancellationToken);
                _logger.LogInformation("Sent notification {NotificationId} for tenant {TenantId}.", item.Id, item.TenantId);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception exception)
            {
                var attempts = item.AttemptCount + 1;
                var delayMinutes = Math.Min(60, (int)Math.Pow(2, Math.Min(attempts, 6)));
                item.RecordFailedAttempt(exception.Message, DateTime.UtcNow.AddMinutes(delayMinutes));
                await db.SaveChangesAsync(cancellationToken);
                _logger.LogWarning(exception, "Email attempt {Attempt}/{MaxAttempts} failed for notification {NotificationId}; retry at {RetryAt}.", attempts, MaxAttempts, item.Id, item.NextAttemptAt);
            }
        }
    }
}

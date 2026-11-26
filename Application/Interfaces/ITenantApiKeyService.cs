using Domain.Entities;

namespace Application.Interfaces;

public interface ITenantApiKeyService
{
    Task<(TenantApiKey ApiKey, string Secret)> CreateAsync(Guid tenantId, string name, CancellationToken cancellationToken = default);
    Task<Guid?> ResolveTenantIdAsync(string secret, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<TenantApiKey>> ListAsync(Guid tenantId, CancellationToken cancellationToken = default);
    Task<bool> RevokeAsync(Guid tenantId, Guid apiKeyId, CancellationToken cancellationToken = default);
}

using System.Security.Cryptography;
using System.Text;
using Application.Interfaces;
using Domain.Entities;
using Microsoft.EntityFrameworkCore;

namespace Infrastructure.Persistence;

public sealed class TenantApiKeyService : ITenantApiKeyService
{
    private readonly SecurityDbContext _db;

    public TenantApiKeyService(SecurityDbContext db) => _db = db;

    public async Task<(TenantApiKey ApiKey, string Secret)> CreateAsync(Guid tenantId, string name, CancellationToken cancellationToken = default)
    {
        var secret = "talon_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var apiKey = new TenantApiKey(tenantId, name, Hash(secret));
        _db.TenantApiKeys.Add(apiKey);
        await _db.SaveChangesAsync(cancellationToken);
        return (apiKey, secret);
    }

    public async Task<Guid?> ResolveTenantIdAsync(string secret, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(secret)) return null;
        var hash = Hash(secret);
        var key = await _db.TenantApiKeys.IgnoreQueryFilters().AsNoTracking()
            .Where(x => x.KeyHash == hash && x.RevokedAt == null)
            .Select(x => (Guid?)x.TenantId)
            .SingleOrDefaultAsync(cancellationToken);
        return key;
    }

    public async Task<IReadOnlyList<TenantApiKey>> ListAsync(Guid tenantId, CancellationToken cancellationToken = default)
        => await _db.TenantApiKeys.AsNoTracking().Where(x => x.TenantId == tenantId)
            .OrderByDescending(x => x.CreatedAt).ToListAsync(cancellationToken);

    public async Task<bool> RevokeAsync(Guid tenantId, Guid apiKeyId, CancellationToken cancellationToken = default)
    {
        var key = await _db.TenantApiKeys.SingleOrDefaultAsync(x => x.Id == apiKeyId && x.TenantId == tenantId, cancellationToken);
        if (key is null) return false;
        key.Revoke();
        await _db.SaveChangesAsync(cancellationToken);
        return true;
    }

    private static string Hash(string secret)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));
}

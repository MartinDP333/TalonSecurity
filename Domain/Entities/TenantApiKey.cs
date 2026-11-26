namespace Domain.Entities;

public sealed class TenantApiKey : BaseEntity, ITenantOwnedEntity
{
    public Guid TenantId { get; private set; }
    public Guid? TenantOwnerId => TenantId;
    public string Name { get; private set; } = string.Empty;
    public string KeyHash { get; private set; } = string.Empty;
    public DateTime CreatedAt { get; private set; }
    public DateTime? RevokedAt { get; private set; }

    private TenantApiKey() { }

    public TenantApiKey(Guid tenantId, string name, string keyHash)
    {
        TenantId = tenantId != Guid.Empty ? tenantId : throw new ArgumentException("Tenant ID is required.", nameof(tenantId));
        Name = !string.IsNullOrWhiteSpace(name) ? name.Trim() : throw new ArgumentException("Key name is required.", nameof(name));
        KeyHash = !string.IsNullOrWhiteSpace(keyHash) ? keyHash : throw new ArgumentException("Key hash is required.", nameof(keyHash));
        CreatedAt = DateTime.UtcNow;
    }

    public void Revoke() => RevokedAt ??= DateTime.UtcNow;
}

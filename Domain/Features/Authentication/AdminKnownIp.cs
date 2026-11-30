namespace Domain.Entities;

public sealed class AdminKnownIp : BaseEntity, ITenantOwnedEntity
{
    public Guid TenantId { get; private set; }
    public Guid? TenantOwnerId => TenantId;
    public string UserName { get; private set; } = string.Empty;
    public string IpAddress { get; private set; } = string.Empty;
    public DateTime FirstVerifiedAt { get; private set; }

    private AdminKnownIp() { }

    public AdminKnownIp(Guid tenantId, string userName, string ipAddress)
    {
        TenantId = tenantId != Guid.Empty ? tenantId : throw new ArgumentException("Tenant ID is required.", nameof(tenantId));
        UserName = !string.IsNullOrWhiteSpace(userName) ? userName : throw new ArgumentException("Username is required.", nameof(userName));
        IpAddress = !string.IsNullOrWhiteSpace(ipAddress) ? ipAddress : throw new ArgumentException("IP address is required.", nameof(ipAddress));
        FirstVerifiedAt = DateTime.UtcNow;
    }
}

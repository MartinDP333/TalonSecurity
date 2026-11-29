using System.Security.Cryptography;
using System.Text;

namespace Domain.Entities;

public sealed class AdminLoginVerification : BaseEntity, ITenantOwnedEntity
{
    public const int MaximumAttempts = 5;
    private const int Pbkdf2Iterations = 150_000;

    public Guid TenantId { get; private set; }
    public Guid? TenantOwnerId => TenantId;
    public string UserName { get; private set; } = string.Empty;
    public string Email { get; private set; } = string.Empty;
    public string TenantName { get; private set; } = string.Empty;
    public string SourceIp { get; private set; } = string.Empty;
    public string ProtectedHostname { get; private set; } = string.Empty;
    public Guid SiteTenantId { get; private set; }
    public string CodeSalt { get; private set; } = string.Empty;
    public string CodeHash { get; private set; } = string.Empty;
    public int AttemptCount { get; private set; }
    public DateTime CreatedAt { get; private set; }
    public DateTime ExpiresAt { get; private set; }
    public DateTime? ConfirmedAt { get; private set; }

    private AdminLoginVerification() { }

    public AdminLoginVerification(Guid tenantId, string tenantName, string userName, string email, string sourceIp, string protectedHostname, Guid siteTenantId, string code, DateTime expiresAt)
    {
        TenantId = tenantId != Guid.Empty ? tenantId : throw new ArgumentException("Tenant ID is required.", nameof(tenantId));
        TenantName = !string.IsNullOrWhiteSpace(tenantName) ? tenantName : throw new ArgumentException("Tenant name is required.", nameof(tenantName));
        UserName = !string.IsNullOrWhiteSpace(userName) ? userName : throw new ArgumentException("Username is required.", nameof(userName));
        Email = !string.IsNullOrWhiteSpace(email) ? email.Trim() : throw new ArgumentException("Email is required.", nameof(email));
        SourceIp = !string.IsNullOrWhiteSpace(sourceIp) ? sourceIp : throw new ArgumentException("Source IP is required.", nameof(sourceIp));
        ProtectedHostname = !string.IsNullOrWhiteSpace(protectedHostname) ? protectedHostname : throw new ArgumentException("Protected hostname is required.", nameof(protectedHostname));
        SiteTenantId = siteTenantId != Guid.Empty ? siteTenantId : throw new ArgumentException("Site tenant ID is required.", nameof(siteTenantId));
        if (code is null || code.Length != 6 || code.Any(c => c is < '0' or > '9'))
            throw new ArgumentException("Verification code must contain exactly six digits.", nameof(code));

        var salt = RandomNumberGenerator.GetBytes(16);
        CodeSalt = Convert.ToBase64String(salt);
        CodeHash = HashCode(code, salt);
        CreatedAt = DateTime.UtcNow;
        ExpiresAt = expiresAt;
    }

    public bool IsUsable(DateTime now) => !ConfirmedAt.HasValue && AttemptCount < MaximumAttempts && now < ExpiresAt;

    public bool TryConfirm(string code, DateTime now)
    {
        if (!IsUsable(now)) return false;
        if (code is not null && code.Length == 6 && code.All(c => c is >= '0' and <= '9')
            && CryptographicOperations.FixedTimeEquals(Convert.FromHexString(CodeHash), Convert.FromHexString(HashCode(code, Convert.FromBase64String(CodeSalt)))))
        {
            ConfirmedAt = now;
            return true;
        }

        AttemptCount++;
        if (AttemptCount >= MaximumAttempts) ConfirmedAt = now;
        return false;
    }

    public void Invalidate(DateTime now) => ConfirmedAt ??= now;

    private static string HashCode(string code, byte[] salt)
        => Convert.ToHexString(Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(code), salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, 32));
}

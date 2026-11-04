namespace Domain.Entities;

public sealed class UserAlertReadState
{
    public Guid UserAccountId { get; private set; }
    public string RecordType { get; private set; } = string.Empty;
    public Guid RecordId { get; private set; }
    public DateTime ReadAt { get; private set; }

    private UserAlertReadState() { }

    public UserAlertReadState(Guid userAccountId, string recordType, Guid recordId)
    {
        if (userAccountId == Guid.Empty) throw new ArgumentException("User account ID is required.", nameof(userAccountId));
        if (recordId == Guid.Empty) throw new ArgumentException("Record ID is required.", nameof(recordId));
        UserAccountId = userAccountId;
        RecordType = recordType is "ThreatLog" or "SecurityAuditEvent"
            ? recordType
            : throw new ArgumentOutOfRangeException(nameof(recordType));
        RecordId = recordId;
        ReadAt = DateTime.UtcNow;
    }
}

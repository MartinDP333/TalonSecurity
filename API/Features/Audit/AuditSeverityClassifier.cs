using Domain.Enums;

namespace API.Services;

public sealed class AuditSeverityClassifier : IAuditSeverityClassifier
{
    public SeverityLevel Classify(string eventType, string category, int? statusCode)
    {
        if (eventType == "LoginFailure") return SeverityLevel.Medium;
        if (eventType == "AuthorizationFailure") return SeverityLevel.High;
        if (eventType == "UnhandledException" || statusCode is >= 500) return SeverityLevel.High;
        if (category == "DatabaseChange" || category == "SensitiveAccess") return SeverityLevel.Low;
        if (statusCode is >= 400) return SeverityLevel.Medium;
        return SeverityLevel.Low;
    }
}

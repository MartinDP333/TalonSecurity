using System.Data;
using Application.Interfaces;
using Domain.Entities;
using Infrastructure.Persistence;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace API.Controllers;

[ApiController]
[Route("api/auth/admin-login-verification")]
public sealed class AdminLoginVerificationController : ControllerBase
{
    private readonly SecurityDbContext _db;
    private readonly IAuthenticationService _authentication;
    private readonly API.Services.SecurityAuditLogger _audit;

    public AdminLoginVerificationController(SecurityDbContext db, IAuthenticationService authentication, API.Services.SecurityAuditLogger audit)
        => (_db, _authentication, _audit) = (db, authentication, audit);

    [HttpPost("confirm")]
    [AllowAnonymous]
    public async Task<IActionResult> Confirm([FromBody] ConfirmAdminLoginRequest request, CancellationToken ct)
    {
        if (!Guid.TryParse(request.VerificationId, out var verificationId)
            || string.IsNullOrWhiteSpace(request.Code) || request.Code.Length != 6
            || request.Code.Any(c => c is < '0' or > '9'))
            return BadRequest(new { error = "Enter the six-digit code and try again." });

        await using var transaction = await _db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);
        var verification = await _db.AdminLoginVerifications.IgnoreQueryFilters()
            .SingleOrDefaultAsync(x => x.Id == verificationId, ct);
        var now = DateTime.UtcNow;
        if (verification is null || !verification.IsUsable(now))
            return BadRequest(new { error = "This code is invalid, expired, or no longer usable. Start sign-in again." });

        using var tenantScope = HttpContext.RequestServices.GetRequiredService<ICurrentTenantService>().UseTenant(verification.TenantId);
        var user = await _authentication.GetUserByNameAsync(verification.UserName, ct);
        var membership = user is null ? null : await _authentication.GetActiveMembershipAsync(user.Id, verification.TenantName, ct);
        if (user is null || membership is null || membership.TenantId != verification.TenantId
            || !string.Equals(user.Email, verification.Email, StringComparison.OrdinalIgnoreCase))
        {
            verification.Invalidate(now);
            await _db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
            return BadRequest(new { error = "The account or tenant membership is no longer active. Start sign-in again." });
        }

        if (!verification.TryConfirm(request.Code, now))
        {
            var stillUsable = verification.IsUsable(now);
            await _db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
            return BadRequest(new { error = stillUsable
                ? "That code is incorrect. Check the email and try again."
                : "That code is incorrect and this verification is now locked. Start sign-in again." });
        }

        await _db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        var isAdmin = membership.Role is "Admin" or "PlatformAdmin";
        HttpContext.Items["AdminLogin"] = isAdmin;
        HttpContext.Items["AdminLoginVerified"] = isAdmin;
        HttpContext.Items["VerifiedLoginSourceIp"] = verification.SourceIp;
        await _audit.WriteAsync("LoginSuccess", "Authentication", "Account sign-in verified by email.", StatusCodes.Status200OK,
            verification.UserName, verification.TenantId, ct);
        var token = await _authentication.CreateTokenAsync(user, membership, verification.ProtectedHostname, verification.SiteTenantId);
        return Ok(new { status = "confirmed", accessToken = token.AccessToken, tenantId = token.TenantId, tenantName = token.TenantName, role = token.Role, isPlatformAdmin = token.IsPlatformAdmin, hostname = token.Hostname, siteTenantId = token.SiteTenantId });
    }

    public sealed record ConfirmAdminLoginRequest(string VerificationId, string Code);
}

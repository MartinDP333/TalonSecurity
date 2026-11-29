using System.Security.Claims;
using System.Security.Cryptography;
using API.Services;
using Application.Interfaces;
using Domain.Entities;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Mvc;

namespace API.Controllers;

[ApiController]
[Route("api/auth")]
public sealed class AuthController : ControllerBase
{
    private readonly IAuthenticationService _authentication;
    private readonly IPlatformAdminService _platformAdmin;
    private readonly IProtectedSiteService _protectedSites;
    private readonly SecurityAuditLogger _audit;
    private readonly Infrastructure.Persistence.SecurityDbContext _db;
    private readonly IEmailSender _emailSender;
    private readonly LoginAttemptThrottle _loginThrottle;

    public AuthController(IAuthenticationService authentication, IPlatformAdminService platformAdmin, IProtectedSiteService protectedSites, SecurityAuditLogger audit, Infrastructure.Persistence.SecurityDbContext db, IEmailSender emailSender, LoginAttemptThrottle loginThrottle)
        => (_authentication, _platformAdmin, _protectedSites, _audit, _db, _emailSender, _loginThrottle) = (authentication, platformAdmin, protectedSites, audit, db, emailSender, loginThrottle);

    [HttpPost("users")]
    [Authorize(Roles = "PlatformAdmin")]
    public async Task<IActionResult> CreateUser(CreateUserRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Email) || request.Email.Length > 320 || !System.Net.Mail.MailAddress.TryCreate(request.Email, out _))
            return BadRequest(new { error = "A valid email address no longer than 320 characters is required for sign-in verification." });
        var user = await _platformAdmin.CreateUserAsync(request.UserName, request.Password, request.IsPlatformAdmin, request.Email, ct);
        if (user is null)
            return Conflict("Username already exists.");

        return CreatedAtAction(nameof(AvailableTenants), new { userName = user.UserName }, new { user.Id, user.UserName, user.IsPlatformAdmin, user.Email });
    }

    [HttpPost("tenants")]
    [Authorize(Roles = "PlatformAdmin")]
    public async Task<IActionResult> CreateTenant(CreateTenantRequest request, CancellationToken ct)
    {
        var tenant = await _platformAdmin.CreateTenantAsync(request.TenantName, request.OwnerUserName, ct);
        if (tenant is null)
            return BadRequest("Owner user does not exist or tenant name is already in use.");

        return Created("/api/tenants", new { tenant.Id, tenant.Name, OwnerUserName = request.OwnerUserName, OwnerRole = "Admin" });
    }

    [HttpPost("login")]
    [AllowAnonymous]
    public async Task<IActionResult> Login(LoginRequest request, CancellationToken ct)
    {
        var throttleResult = await CheckLoginThrottleAsync(request.UserName, ct);
        if (throttleResult is not null) return throttleResult;

        var user = await _authentication.ValidateUserAsync(request.UserName, request.Password, ct);
        if (user is null)
        {
            await _audit.WriteAsync("LoginFailure", "Authentication", "Invalid username or password.", StatusCodes.Status401Unauthorized, request.UserName, ct: ct);
            return Unauthorized();
        }

        var membership = await _authentication.GetActiveMembershipAsync(user.Id, request.TenantName, ct);
        if (membership is null)
        {
            await _audit.WriteAsync("LoginFailure", "Authentication", "No active membership for selected tenant.", StatusCodes.Status401Unauthorized, user.UserName, ct: ct);
            return Unauthorized("No active membership exists for this tenant.");
        }

        var protectedHostname = Request.Host.Host;
        var siteTenantId = await _protectedSites.ResolveTenantIdByHostnameAsync(protectedHostname);
        if (string.IsNullOrWhiteSpace(protectedHostname) || !siteTenantId.HasValue)
            return BadRequest("Login must target an enabled protected-site hostname.");
        if (string.IsNullOrWhiteSpace(user.Email))
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new { error = "Email address is not configured for this account. Ask the platform administrator to add one before signing in." });

        var loginIp = ClientIpAddress.Get(HttpContext);
        if (string.IsNullOrWhiteSpace(loginIp))
            return BadRequest("Unable to determine the sign-in IP address for verification.");

        var code = RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6", System.Globalization.CultureInfo.InvariantCulture);
        var expiresAt = DateTime.UtcNow.AddMinutes(10);
        using var verificationTenantScope = HttpContext.RequestServices.GetRequiredService<ICurrentTenantService>().UseTenant(membership.TenantId);
        var verification = new AdminLoginVerification(membership.TenantId, membership.Tenant.Name, user.UserName, user.Email,
            loginIp, protectedHostname, siteTenantId.Value, code, expiresAt);
        _db.AdminLoginVerifications.Add(verification);
        await _db.SaveChangesAsync(ct);

        var body = $"A sign-in to tenant {membership.Tenant.Name} was detected from IP {loginIp}.\n\nYour six-digit verification code is: {code}\n\nEnter this code on the sign-in verification page within 10 minutes. If this was not you, do not enter the code.";
        try
        {
            await _emailSender.SendAsync(user.Email, "Your TalonSecurity sign-in verification code", body, ct);
        }
        catch
        {
            _db.AdminLoginVerifications.Remove(verification);
            await _db.SaveChangesAsync(ct);
            throw;
        }

        return Accepted(new AdminLoginVerificationRequired(verification.Id.ToString("D"), membership.Tenant.Name, user.UserName, loginIp, expiresAt));
    }
    [HttpPost("switch-tenant")]
    [Authorize]
    public async Task<IActionResult> SwitchTenant(SwitchTenantRequest request, CancellationToken ct)
    {
        var userName = User.FindFirstValue(ClaimTypes.NameIdentifier) ?? User.FindFirstValue("sub");
        if (string.IsNullOrWhiteSpace(userName)) return Unauthorized();

        var user = await _authentication.GetUserByNameAsync(userName, ct);
        if (user is null)
        {
            var username = User.Identity?.Name ?? userName;
            await _audit.WriteAsync("AuthorizationFailure", "Authentication", "Unable to resolve current user while switching tenant.", StatusCodes.Status401Unauthorized, username, ct: ct);
            return Unauthorized();
        }

        var membership = await _authentication.GetActiveMembershipAsync(user.Id, request.TenantName, ct);
        if (membership is null)
            return Forbid();

        var protectedHostname = User.FindFirstValue("hostname");
        if (string.IsNullOrWhiteSpace(protectedHostname)
            || !string.Equals(protectedHostname, Request.Host.Host, StringComparison.OrdinalIgnoreCase))
            return Forbid();

        var siteTenantId = await _protectedSites.ResolveTenantIdByHostnameAsync(protectedHostname);
        if (!siteTenantId.HasValue)
            return Forbid();

        return Ok(await _authentication.CreateTokenAsync(user, membership, protectedHostname, siteTenantId.Value));
    }

    [HttpPost("available-tenants")]
    [AllowAnonymous]
    public async Task<IActionResult> AvailableTenants(CredentialsRequest request, CancellationToken ct)
    {
        var throttleResult = await CheckLoginThrottleAsync(request.UserName, ct);
        if (throttleResult is not null) return throttleResult;

        var user = await _authentication.ValidateUserAsync(request.UserName, request.Password, ct);
        if (user is null) return Unauthorized();
        var membershipSummaries = await _authentication.GetAvailableTenantsAsync(request.UserName, request.Password, ct);
        return Ok(membershipSummaries.Select(x => new { x.TenantId, TenantName = x.TenantName, x.Role, x.Hostname }).ToList());
    }

    private async Task<IActionResult?> CheckLoginThrottleAsync(string? userName, CancellationToken ct)
    {
        var ipAddress = ClientIpAddress.Get(HttpContext);
        if (_loginThrottle.TryAcquire(userName, ipAddress, DateTimeOffset.UtcNow, out var retryAfter))
            return null;

        var seconds = Math.Max(1, (int)Math.Ceiling(retryAfter.TotalSeconds));
        Response.Headers.RetryAfter = seconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
        await _audit.WriteAsync("LoginThrottled", "Authentication", "Credential endpoint temporarily throttled.",
            StatusCodes.Status429TooManyRequests, userName, ct: ct);
        return StatusCode(StatusCodes.Status429TooManyRequests,
            new { error = "Too many sign-in attempts. Wait briefly and try again.", retryAfterSeconds = seconds });
    }

    public sealed record CreateUserRequest(string UserName, string Password, bool IsPlatformAdmin = false, string? Email = null);
    public sealed record CreateTenantRequest(string TenantName, string OwnerUserName);
    public sealed record CredentialsRequest(string UserName, string Password);
    public sealed record LoginRequest(string UserName, string Password, string TenantName, string? Hostname = null);
    public sealed record SwitchTenantRequest(string TenantName, string? Hostname = null);
    public sealed record AdminLoginVerificationRequired(string VerificationId, string TenantName, string UserName, string SourceIp, DateTime ExpiresAt);
}

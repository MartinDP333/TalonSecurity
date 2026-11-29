using Microsoft.AspNetCore.Components;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Shared;

namespace UI.Services;

public sealed class TalonApiClient
{
    private readonly IHttpClientFactory _factory;
    private readonly UiAuthState _auth;
    private readonly NavigationManager _navigationManager;
    private readonly BrowserClientIp _browserClientIp;
    private readonly IConfiguration _configuration;
    private AvailableTenant? _siteTenant;

    public TalonApiClient(IHttpClientFactory factory, UiAuthState auth, NavigationManager navigationManager, BrowserClientIp browserClientIp, IConfiguration configuration)
        => (_factory, _auth, _navigationManager, _browserClientIp, _configuration) = (factory, auth, navigationManager, browserClientIp, configuration);

    public async Task<IReadOnlyList<AvailableTenant>?> GetAvailableTenantsAsync(string u, string p, string? hostname = null, CancellationToken ct = default)
    {
        var client = _factory.CreateClient("TalonApi");
        AddTrustedClientIp(client);
        hostname ??= HostnameForRequest();
        if (!string.IsNullOrWhiteSpace(hostname)) client.DefaultRequestHeaders.Host = hostname;
        using var response = await client.PostAsJsonAsync("api/auth/available-tenants", new { userName = u, password = p, hostname }, ct);
        return response.IsSuccessStatusCode ? await response.Content.ReadFromJsonAsync<List<AvailableTenant>>(cancellationToken: ct) : null;
    }

    public async Task<IReadOnlyList<AvailableTenant>?> GetConnectedTenantsAsync(CancellationToken ct = default)
        => await GetConnectedTenantsAsync(null, ct);

    public async Task<IReadOnlyList<AvailableTenant>?> GetConnectedTenantsAsync(string? hostname, CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return null;
        if (!string.IsNullOrWhiteSpace(hostname)) client.DefaultRequestHeaders.Host = hostname;
        else SetTenantHost(client);
        using var response = await client.GetAsync("api/tenants", ct);
        if (!response.IsSuccessStatusCode) { _siteTenant = null; return null; }
        var tenants = await response.Content.ReadFromJsonAsync<List<AvailableTenant>>(cancellationToken: ct);
        var activeHostname = (hostname ?? HostnameForRequest())?.Trim().TrimEnd('.');
        _siteTenant = tenants?.FirstOrDefault(tenant => !string.IsNullOrWhiteSpace(tenant.Hostname)
            && string.Equals(tenant.Hostname.Trim().TrimEnd('.'), activeHostname, StringComparison.OrdinalIgnoreCase));
        return tenants;
    }

    public async Task<CartResult?> AddCartItemAsync(string item, CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return null;
        using var response = await client.PostAsJsonAsync("api/cart/add", item, ct);
        if (!response.IsSuccessStatusCode)
        {
            if (await AuthFailedAsync(response)) throw new InvalidOperationException("Your session is no longer valid. Please log in again.");
            throw new HttpRequestException($"Cart API returned {(int)response.StatusCode} ({response.StatusCode}).", null, response.StatusCode);
        }
        return await response.Content.ReadFromJsonAsync<CartResult>(cancellationToken: ct);
    }

    public async Task<BankingDashboard?> GetBankingDashboardAsync(CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return null;
        using var response = await client.GetAsync("api/banking/dashboard", ct);
        if (!response.IsSuccessStatusCode)
        {
            if (await AuthFailedAsync(response)) throw new InvalidOperationException("Your session is no longer valid. Please log in again.");
            throw new HttpRequestException($"Banking API returned {(int)response.StatusCode} ({response.StatusCode}).", null, response.StatusCode);
        }
        return await response.Content.ReadFromJsonAsync<BankingDashboard>(cancellationToken: ct);
    }

    public async Task<BankingTransferResult?> TransferBankAsync(string fromAccount, string toAccount, decimal amount, string? description = null, CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return null;
        using var response = await client.PostAsJsonAsync("api/banking/transfer", new { fromAccount, toAccount, amount, description }, ct);
        if (!response.IsSuccessStatusCode)
        {
            if (await AuthFailedAsync(response)) throw new InvalidOperationException("Your session is no longer valid. Please log in again.");
            throw new HttpRequestException($"Banking transfer returned {(int)response.StatusCode} ({response.StatusCode}).", null, response.StatusCode);
        }
        return await response.Content.ReadFromJsonAsync<BankingTransferResult>(cancellationToken: ct);
    }

    public async Task<PlatformAdminOverview?> GetPlatformAdminOverviewAsync(CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return null;
        using var response = await client.GetAsync("api/platform-admin/overview", ct);
        if (!response.IsSuccessStatusCode) { await AuthFailedAsync(response); return null; }
        return await response.Content.ReadFromJsonAsync<PlatformAdminOverview>(cancellationToken: ct);
    }

    public async Task<IReadOnlyList<AdminUser>?> GetAdminUsersAsync(CancellationToken ct = default) => await GetAdminList<AdminUser>("api/platform-admin/users", ct);
    public async Task<IReadOnlyList<AdminTenant>?> GetAdminTenantsAsync(CancellationToken ct = default) => await GetAdminList<AdminTenant>("api/platform-admin/tenants", ct);
    public async Task<IReadOnlyList<AdminMembership>?> GetAdminMembershipsAsync(CancellationToken ct = default) => await GetAdminList<AdminMembership>("api/platform-admin/memberships", ct);

    private async Task<IReadOnlyList<T>?> GetAdminList<T>(string path, CancellationToken ct)
    {
        var client = Authenticated();
        if (client is null) return null;
        using var response = await client.GetAsync(path, ct);
        if (!response.IsSuccessStatusCode) { await AuthFailedAsync(response); return null; }
        return await response.Content.ReadFromJsonAsync<List<T>>(cancellationToken: ct);
    }

    private async Task<bool> AuthFailedAsync(HttpResponseMessage response)
    {
        if (response.StatusCode != System.Net.HttpStatusCode.Unauthorized && response.StatusCode != System.Net.HttpStatusCode.Forbidden) return false;
        SessionExpired = true;
        await _auth.ClearAsync();
        return true;
    }

    public bool SessionExpired { get; private set; }
    public async Task<bool> CreateAdminUserAsync(string userName, string password, string email, CancellationToken ct = default) => await AdminPost("api/platform-admin/users", new { userName, password, email }, ct);
    public async Task<bool> UpdateAdminUserEmailAsync(string userName, string email, CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return false;
        using var response = await client.PutAsJsonAsync($"api/platform-admin/users/{Uri.EscapeDataString(userName)}/email", new { email }, ct);
        if (!response.IsSuccessStatusCode) await AuthFailedAsync(response);
        return response.IsSuccessStatusCode;
    }
    public async Task<int?> ForgetAdminIpsAsync(string userName, CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return null;
        using var response = await client.PostAsync($"api/platform-admin/users/{Uri.EscapeDataString(userName)}/forget-admin-ips", null, ct);
        if (!response.IsSuccessStatusCode) { await AuthFailedAsync(response); return null; }
        return (await response.Content.ReadFromJsonAsync<ForgetAdminIpsResponse>(cancellationToken: ct))?.RemovedIpCount;
    }
    public sealed record ForgetAdminIpsResponse(string UserName, int RemovedIpCount);
    public async Task<bool> CreateAdminTenantAsync(string name, string ownerUserName, CancellationToken ct = default) => await AdminPost("api/platform-admin/tenants", new { name, ownerUserName }, ct);
    public async Task<bool> AddAdminMembershipAsync(Guid tenantId, string userName, string role, CancellationToken ct = default) => await AdminPost("api/platform-admin/memberships", new { tenantId, userName, role }, ct);
    public async Task<bool> UpdateAdminMembershipAsync(Guid tenantId, string userName, string role, CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return false;
        using var response = await client.PostAsJsonAsync("api/platform-admin/memberships/update", new { tenantId, userName, role }, ct);
        if (!response.IsSuccessStatusCode) await AuthFailedAsync(response);
        return response.IsSuccessStatusCode;
    }

    public async Task<IReadOnlyList<string>?> GetTenantRolesAsync(CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return null;
        using var response = await client.GetAsync("api/memberships/roles", ct);
        return response.IsSuccessStatusCode ? await response.Content.ReadFromJsonAsync<List<string>>(cancellationToken: ct) : null;
    }

    public async Task<IReadOnlyList<MemberView>?> GetMembershipsAsync(CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return null;
        using var response = await client.GetAsync("api/memberships", ct);
        return response.IsSuccessStatusCode ? await response.Content.ReadFromJsonAsync<List<MemberView>>(cancellationToken: ct) : null;
    }

    public async Task<IReadOnlyList<string>?> GetTenantAttackTypesAsync(CancellationToken ct = default) => await GetTenantThreatValuesAsync("api/threatlogs/attack-types", ct);
    public async Task<IReadOnlyList<string>?> GetTenantRequestPathsAsync(CancellationToken ct = default) => await GetTenantThreatValuesAsync("api/threatlogs/request-paths", ct);

    private async Task<IReadOnlyList<string>?> GetTenantThreatValuesAsync(string path, CancellationToken ct)
    {
        var client = Authenticated();
        if (client is null) return null;
        using var response = await client.GetAsync(path, ct);
        if (!response.IsSuccessStatusCode)
        {
            if (await AuthFailedAsync(response)) throw new InvalidOperationException("Your session is no longer valid. Please log in again.");
            throw new HttpRequestException($"Threat values API returned {(int)response.StatusCode} ({response.StatusCode}).", null, response.StatusCode);
        }
        return await response.Content.ReadFromJsonAsync<List<string>>(cancellationToken: ct);
    }

    public async Task<IReadOnlyList<AlertRuleView>?> GetAlertRulesAsync(CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return null;
        using var response = await client.GetAsync("api/alert-rules", ct);
        if (!response.IsSuccessStatusCode)
        {
            if (await AuthFailedAsync(response)) throw new InvalidOperationException("Your session is no longer valid. Please log in again.");
            throw new HttpRequestException($"Alert rules API returned {(int)response.StatusCode} ({response.StatusCode}).", null, response.StatusCode);
        }
        return await response.Content.ReadFromJsonAsync<List<AlertRuleView>>(cancellationToken: ct);
    }

    public async Task<bool> CreateAlertRuleAsync(string ruleName, string triggerCondition, string? notificationEmail = null, string severityFilter = "Any", string eventSources = "Threat", CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return false;
        using var response = await client.PostAsJsonAsync("api/alert-rules", new { ruleName, triggerCondition, notificationEmail, severityFilter, eventSources }, ct);
        if (!response.IsSuccessStatusCode) await AuthFailedAsync(response);
        return response.IsSuccessStatusCode;
    }

    public async Task<bool> ToggleAlertRuleAsync(Guid id, CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return false;
        using var response = await client.PostAsync($"api/alert-rules/{id:D}/toggle", null, ct);
        if (!response.IsSuccessStatusCode) await AuthFailedAsync(response);
        return response.IsSuccessStatusCode;
    }

    public async Task<bool> AddMembershipAsync(string userName, string role, CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return false;
        using var response = await client.PostAsJsonAsync("api/memberships", new { userName, role }, ct);
        return response.IsSuccessStatusCode;
    }

    public async Task<bool> RemoveMembershipAsync(string userName, CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return false;
        using var response = await client.DeleteAsync($"api/memberships/{Uri.EscapeDataString(userName)}", ct);
        return response.IsSuccessStatusCode;
    }

    public async Task<bool> ActivateMembershipAsync(string userName, CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return false;
        using var response = await client.PostAsync($"api/memberships/{Uri.EscapeDataString(userName)}/activate", null, ct);
        return response.IsSuccessStatusCode;
    }

    public async Task<LoginResponse?> ConfirmAdminLoginAsync(string verificationId, string code, CancellationToken ct = default)
    {
        var client = _factory.CreateClient("TalonApi");
        AddTrustedClientIp(client);
        using var response = await client.PostAsJsonAsync("api/auth/admin-login-verification/confirm", new { verificationId, code }, ct);
        if (!response.IsSuccessStatusCode) return null;
        var result = await response.Content.ReadFromJsonAsync<AdminLoginConfirmationResponse>(cancellationToken: ct);
        if (result is null) return null;
        var login = new LoginResponse(result.AccessToken, result.TenantId, result.TenantName, result.Role, result.IsPlatformAdmin, result.Hostname, result.SiteTenantId);
        await _auth.SetAsync(login);
        return login;
    }

    public string? PendingAdminLoginVerificationId { get; private set; }
    public bool AdminLoginVerificationPending { get; private set; }

    public async Task<LoginResponse?> LoginAsync(string u, string p, string tenant, string? hostname = null, CancellationToken ct = default)
    {
        AdminLoginVerificationPending = false;
        PendingAdminLoginVerificationId = null;
        var client = _factory.CreateClient("TalonApi");
        hostname ??= HostnameForRequest();
        AddTrustedClientIp(client);
        if (!string.IsNullOrWhiteSpace(hostname)) client.DefaultRequestHeaders.Host = hostname;
        using var response = await client.PostAsJsonAsync("api/auth/login", new { userName = u, password = p, tenantName = tenant, hostname }, ct);
        if (response.StatusCode == System.Net.HttpStatusCode.Accepted)
        {
            var pending = await response.Content.ReadFromJsonAsync<AdminLoginVerificationPendingResponse>(cancellationToken: ct);
            AdminLoginVerificationPending = pending is not null;
            PendingAdminLoginVerificationId = pending?.VerificationId;
            return null;
        }
        if (!response.IsSuccessStatusCode) return null;
        var login = await response.Content.ReadFromJsonAsync<LoginResponse>(cancellationToken: ct);
        if (login is not null)
        {
            if (!string.IsNullOrWhiteSpace(hostname) && !string.Equals(hostname, login.Hostname, StringComparison.OrdinalIgnoreCase))
                login = login with { Hostname = hostname };
            await _auth.SetAsync(login);
        }
        return login;
    }

    public async Task<LoginResponse?> SwitchTenantAsync(string tenant, string? hostname = null, CancellationToken ct = default)
        => await Authenticate("api/auth/switch-tenant", new { tenantName = tenant, hostname = hostname ?? HostnameForRequest() }, ct);

    private async Task<LoginResponse?> Authenticate(string path, object body, CancellationToken ct)
    {
        var client = Authenticated();
        if (client is null) return null;
        var hostname = HostnameFromBody(body) ?? HostnameForRequest();
        if (!string.IsNullOrWhiteSpace(hostname)) client.DefaultRequestHeaders.Host = hostname;
        if (path.Contains("switch"))
        {
            var token = _auth.AccessToken;
            if (token is null) return null;
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }
        using var response = await client.PostAsJsonAsync(path, body, ct);
        if (!response.IsSuccessStatusCode) return null;
        var result = await response.Content.ReadFromJsonAsync<LoginResponse>(cancellationToken: ct);
        if (result is not null)
        {
            if (!string.IsNullOrWhiteSpace(hostname) && !string.Equals(hostname, result.Hostname, StringComparison.OrdinalIgnoreCase)) result = result with { Hostname = hostname };
            await _auth.SetAsync(result);
            if (!string.IsNullOrWhiteSpace(result.Hostname)) client.DefaultRequestHeaders.Host = result.Hostname;
        }
        return result;
    }

    private static string? HostnameFromBody(object body)
        => body.GetType().GetProperty("hostname")?.GetValue(body) as string;

    private string? HostnameForRequest()
    {
        if (Uri.TryCreate(_navigationManager.Uri, UriKind.Absolute, out var current)
            && !string.IsNullOrWhiteSpace(current.Host)
            && current.Host.EndsWith(".talon.test", StringComparison.OrdinalIgnoreCase)) return current.Host;
        return _auth.ProtectedSiteHostname;
    }

    private void AddTrustedClientIp(HttpClient client)
    {
        client.DefaultRequestHeaders.Remove(TrustedClientIpAssertion.IpHeader);
        client.DefaultRequestHeaders.Remove(TrustedClientIpAssertion.TimestampHeader);
        client.DefaultRequestHeaders.Remove(TrustedClientIpAssertion.SignatureHeader);
        var address = _browserClientIp.Address;
        var key = _configuration["TrustedClientIp:SigningKey"]
            ?? Environment.GetEnvironmentVariable("TRUSTED_CLIENT_IP_SIGNING_KEY");
        if (string.IsNullOrWhiteSpace(address) || string.IsNullOrWhiteSpace(key)) return;
        var timestamp = DateTimeOffset.UtcNow;
        client.DefaultRequestHeaders.TryAddWithoutValidation(TrustedClientIpAssertion.IpHeader, address);
        client.DefaultRequestHeaders.TryAddWithoutValidation(TrustedClientIpAssertion.TimestampHeader, timestamp.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture));
        client.DefaultRequestHeaders.TryAddWithoutValidation(TrustedClientIpAssertion.SignatureHeader, TrustedClientIpAssertion.Sign(address, key, timestamp));
    }

    private void SetTenantHost(HttpClient client)
    {
        var hostname = HostnameForRequest() ?? _auth.ProtectedSiteHostname;
        if (!string.IsNullOrWhiteSpace(hostname)) client.DefaultRequestHeaders.Host = hostname;
    }

    public async Task<IReadOnlyList<ThreatLogView>?> GetThreatLogsAsync(DateTime? since = null, CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return null;
        SetActiveTenantHeader(client);
        var query = "api/threatlogs" + (since.HasValue ? $"?since={Uri.EscapeDataString(since.Value.ToUniversalTime().ToString("O"))}" : "");
        using var response = await client.GetAsync(query, ct);
        if (!response.IsSuccessStatusCode)
        {
            if (await AuthFailedAsync(response)) throw new InvalidOperationException("Your session is no longer valid. Please log in again.");
            throw new HttpRequestException($"Threat-log API returned {(int)response.StatusCode} ({response.StatusCode}).", null, response.StatusCode);
        }
        return await response.Content.ReadFromJsonAsync<List<ThreatLogView>>(cancellationToken: ct);
    }

    public async Task<IReadOnlyList<TimelineItem>?> GetTimelineAsync(string type = "all", DateTime? since = null, CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return null;
        SetActiveTenantHeader(client);
        var query = "api/threatlogs/timeline?type=" + Uri.EscapeDataString(type ?? "all") + (since.HasValue ? $"&since={Uri.EscapeDataString(since.Value.ToUniversalTime().ToString("O"))}" : "");
        using var response = await client.GetAsync(query, ct);
        if (!response.IsSuccessStatusCode)
        {
            if (await AuthFailedAsync(response)) throw new InvalidOperationException("Your session is no longer valid. Please log in again.");
            throw new HttpRequestException($"Threat-log timeline returned {(int)response.StatusCode} ({response.StatusCode}).", null, response.StatusCode);
        }
        return await response.Content.ReadFromJsonAsync<List<TimelineItem>>(cancellationToken: ct);
    }

    public async Task<IReadOnlyList<PriorityNotification>?> GetPriorityNotificationsAsync(CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return null;
        using var response = await client.GetAsync("api/threatlogs/notifications", ct);
        if (!response.IsSuccessStatusCode)
        {
            if (await AuthFailedAsync(response)) throw new InvalidOperationException("Your session is no longer valid. Please log in again.");
            throw new HttpRequestException($"Priority notification API returned {(int)response.StatusCode} ({response.StatusCode}).", null, response.StatusCode);
        }
        return await response.Content.ReadFromJsonAsync<List<PriorityNotification>>(cancellationToken: ct);
    }

    public async Task<bool> MarkPriorityNotificationReadAsync(PriorityNotification notification, CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return false;
        using var response = await client.PostAsync($"api/threatlogs/notifications/{Uri.EscapeDataString(notification.RecordType)}/{notification.Id:D}/read", null, ct);
        if (!response.IsSuccessStatusCode) await AuthFailedAsync(response);
        return response.IsSuccessStatusCode;
    }

    private void SetActiveTenantHeader(HttpClient client)
    {
        var tenantId = _auth.TenantId ?? throw new InvalidOperationException("No active tenant is selected.");
        client.DefaultRequestHeaders.Remove("X-Tenant-Id");
        client.DefaultRequestHeaders.Add("X-Tenant-Id", tenantId.ToString());
    }

    public async Task<IReadOnlyList<AuditEventView>?> GetAuditEventsAsync(DateTime? since = null, CancellationToken ct = default)
    {
        var client = Authenticated();
        if (client is null) return null;
        var query = "api/threatlogs/audit" + (since.HasValue ? $"?since={Uri.EscapeDataString(since.Value.ToUniversalTime().ToString("O"))}" : "");
        using var response = await client.GetAsync(query, ct);
        return response.IsSuccessStatusCode ? await response.Content.ReadFromJsonAsync<List<AuditEventView>>(cancellationToken: ct) : null;
    }

    public async Task RestoreAuthAsync() => await _auth.RestoreAsync();
    public async Task LogoutAsync() => await _auth.ClearAsync();
    public string? AccessToken => _auth.AccessToken;
    public bool IsLoggedIn => _auth.IsLoggedIn;
    public string? CurrentTenantName => _auth.TenantName;
    public string? CurrentTenantId => _auth.TenantId?.ToString();
    public string? CurrentTenantRole => _auth.Role;
    public string? ProtectedSiteTenantName => _siteTenant?.TenantName;
    public string? ProtectedSiteTenantId => _auth.SiteTenantId?.ToString() ?? _siteTenant?.TenantId.ToString();
    public string? ProtectedSiteHostname => _auth.ProtectedSiteHostname;
    public bool IsPlatformAdmin => _auth.IsPlatformAdmin;

    private async Task<bool> AdminPost(string path, object body, CancellationToken ct)
    {
        var client = Authenticated();
        if (client is null) return false;
        using var response = await client.PostAsJsonAsync(path, body, ct);
        if (!response.IsSuccessStatusCode) await AuthFailedAsync(response);
        return response.IsSuccessStatusCode;
    }

    private HttpClient? Authenticated()
    {
        var token = _auth.AccessToken;
        if (string.IsNullOrWhiteSpace(token)) return null;
        var client = _factory.CreateClient("TalonApi");
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        AddTrustedClientIp(client);
        SetTenantHost(client);
        return client;
    }

    public sealed record PlatformAdminOverview(IReadOnlyList<AdminUser> Users, IReadOnlyList<AdminTenant> Tenants, IReadOnlyList<AdminMembership> Memberships, IReadOnlyList<string> Roles);
    public sealed record AdminUser(Guid Id, string UserName, bool IsPlatformAdmin, string? Email = null);
    public sealed record AdminTenant(Guid Id, string Name);
    public sealed record AdminMembership(Guid TenantId, string TenantName, string UserName, string Role, bool IsActive);
    public sealed record AvailableTenant(Guid TenantId, string TenantName, string Role, string? Hostname = null);
    public sealed record MemberView(string UserName, string Role, bool IsActive, Guid TenantId);
    public sealed record AlertRuleView(Guid Id, string RuleName, string TriggerCondition, string EventSources, string SeverityFilter, string? NotificationEmail, bool IsEnabled);
    public sealed record LoginResponse(string AccessToken, Guid TenantId, string TenantName, string Role, bool IsPlatformAdmin, string? Hostname = null, Guid SiteTenantId = default);
    public sealed record AdminLoginConfirmationResponse(string Status, string AccessToken, Guid TenantId, string TenantName, string Role, bool IsPlatformAdmin, string Hostname, Guid SiteTenantId);
    public sealed record AdminLoginVerificationPendingResponse(string VerificationId, string TenantName, string UserName, string SourceIp, DateTime ExpiresAt);
    public sealed record TimelineItem(Guid Id, string RecordType, DateTime OccurredAt, string EventType, string? SourceIp, string CountryCode, string HttpMethod, int? StatusCode, int Severity, int? HitCount, string? Details, string? RequestPath = null);
    public sealed record PriorityNotification(Guid Id, Guid TenantId, string TenantName, string RecordType, string EventType, int Severity, string? SourceIp, string RequestPath, string Details, DateTime OccurredAt, bool IsRead);
    public sealed record ThreatLogView(Guid Id, string SourceIp, string RequestPath, string AttackType, int Severity, int HitCount, DateTime FirstSeenAt, DateTime LastSeenAt, string CountryCode);
    public sealed record AuditEventView(Guid Id, string EventType, string Category, string? SourceIp, string CountryCode, string HttpMethod, string RequestPath, int? StatusCode, int Severity, string Details);
    public sealed record CartResult(string Message, string Ip, Guid? TenantId);
    public sealed record BankingDashboard(string Application, Guid? TenantId, string Message, string AccountHolder, string AccountNumber, decimal AvailableBalance, string SourceIp, DateTime Timestamp);
    public sealed record BankingTransferResult(string Application, Guid? TenantId, string Message, string SourceIp, string Status, DateTime Timestamp);
}

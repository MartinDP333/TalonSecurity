using Application.Interfaces;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace API.Controllers;

[ApiController]
[Authorize]
[Route("api/tenant-api-keys")]
public sealed class TenantApiKeysController : ControllerBase
{
    private readonly ICurrentTenantService _tenant;
    private readonly ITenantApiKeyService _keys;

    public TenantApiKeysController(ICurrentTenantService tenant, ITenantApiKeyService keys)
        => (_tenant, _keys) = (tenant, keys);

    [HttpGet]
    public async Task<IActionResult> List(CancellationToken cancellationToken)
    {
        if (!IsTenantAdmin() || !_tenant.TenantId.HasValue) return Forbid();
        var keys = await _keys.ListAsync(_tenant.TenantId.Value, cancellationToken);
        return Ok(keys.Select(x => new { x.Id, x.Name, x.CreatedAt, x.RevokedAt }));
    }

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CreateApiKeyRequest request, CancellationToken cancellationToken)
    {
        if (!IsTenantAdmin() || !_tenant.TenantId.HasValue) return Forbid();
        if (string.IsNullOrWhiteSpace(request.Name) || request.Name.Length > 100)
            return BadRequest(new { error = "name is required and must be 100 characters or fewer." });

        var (apiKey, secret) = await _keys.CreateAsync(_tenant.TenantId.Value, request.Name, cancellationToken);
        return Ok(new { apiKey.Id, apiKey.Name, apiKey.CreatedAt, secret });
    }

    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Revoke(Guid id, CancellationToken cancellationToken)
    {
        if (!IsTenantAdmin() || !_tenant.TenantId.HasValue) return Forbid();
        return await _keys.RevokeAsync(_tenant.TenantId.Value, id, cancellationToken) ? NoContent() : NotFound();
    }

    private bool IsTenantAdmin() => User.IsInRole("Admin") || User.IsInRole("PlatformAdmin");

    public sealed record CreateApiKeyRequest(string Name);
}

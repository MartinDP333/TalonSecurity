using System.Net;
using Microsoft.Extensions.Options;
using Shared;

namespace API.Services;

public interface ITrustedClientIpResolver
{
    bool TryResolve(HttpContext context, out string clientIp);
}

public sealed class TrustedClientIpOptions
{
    public string? SigningKey { get; set; }
    public string? TrustedUiPodCidr { get; set; }
    public string? TrustedLocalProxyCidr { get; set; }
}

public sealed class TrustedClientIpResolver : ITrustedClientIpResolver
{
    private readonly TrustedClientIpOptions _options;
    private readonly TimeProvider _timeProvider;

    public TrustedClientIpResolver(IOptions<TrustedClientIpOptions> options, TimeProvider timeProvider)
        => (_options, _timeProvider) = (options.Value, timeProvider);

    public bool TryResolve(HttpContext context, out string clientIp)
    {
        clientIp = string.Empty;
        var remoteIp = context.Connection.RemoteIpAddress;
        if (remoteIp is null || !IsTrustedUiProxy(remoteIp)) return false;

        return TrustedClientIpProof.TryValidate(
            context.Request.Headers[TrustedClientIpProof.IpHeader].FirstOrDefault(),
            context.Request.Headers[TrustedClientIpProof.TimestampHeader].FirstOrDefault(),
            context.Request.Headers[TrustedClientIpProof.SignatureHeader].FirstOrDefault(),
            _options.SigningKey,
            _timeProvider.GetUtcNow(),
            out clientIp);
    }

    private bool IsTrustedUiProxy(IPAddress remoteIp)
    {
        var normalizedRemoteIp = remoteIp.IsIPv4MappedToIPv6 ? remoteIp.MapToIPv4() : remoteIp;
        return IsInNetwork(normalizedRemoteIp, _options.TrustedUiPodCidr)
            || IsInNetwork(normalizedRemoteIp, _options.TrustedLocalProxyCidr);
    }

    private static bool IsInNetwork(IPAddress address, string? cidr)
        => !string.IsNullOrWhiteSpace(cidr)
            && System.Net.IPNetwork.TryParse(cidr, out var network)
            && network.Contains(address);
}

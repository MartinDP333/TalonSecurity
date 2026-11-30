using Infrastructure.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Isolation.Tests;

public sealed class GeoIpCountryLookupTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-an-ip")]
    [InlineData("127.0.0.1")]
    [InlineData("10.1.2.3")]
    [InlineData("192.168.1.5")]
    [InlineData("172.20.1.1")]
    [InlineData("::1")]
    [InlineData("fd00::1")]
    public void Returns_unknown_for_invalid_private_or_local_addresses(string? ip)
    {
        using var lookup = new GeoIpCountryLookup(NullLogger<GeoIpCountryLookup>.Instance, null);

        Assert.Equal("ZZ", lookup.LookupCountryCode(ip));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("C:\\missing\\GeoLite2-Country.mmdb")]
    public void Returns_unknown_when_database_is_not_configured_or_missing(string? databasePath)
    {
        using var lookup = new GeoIpCountryLookup(NullLogger<GeoIpCountryLookup>.Instance, databasePath);

        Assert.Equal("ZZ", lookup.LookupCountryCode("203.0.113.10"));
    }

    [Fact]
    public void Returns_unknown_when_database_file_is_invalid()
    {
        var invalidFile = Path.GetTempFileName();
        try
        {
            File.WriteAllText(invalidFile, "not a GeoIP database");
            using var lookup = new GeoIpCountryLookup(NullLogger<GeoIpCountryLookup>.Instance, invalidFile);

            Assert.Equal("ZZ", lookup.LookupCountryCode("203.0.113.10"));
        }
        finally
        {
            File.Delete(invalidFile);
        }
    }
}

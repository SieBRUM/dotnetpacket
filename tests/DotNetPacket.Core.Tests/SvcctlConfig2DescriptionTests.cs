using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Offline parse check for svcctl RQueryServiceConfig2W level SERVICE_CONFIG_DESCRIPTION
/// (<see cref="Svcctl.ParseServiceConfig2Description"/>). The stub is a real Samba DC reply captured in
/// the lab for the Spooler service. A correct decode proves the conformant byte-array walk plus the
/// SERVICE_DESCRIPTIONW interpretation (4-byte pointer field + UTF-16LE description). Also validated
/// live against the lab. No divergence — read-only recon.
/// </summary>
public class SvcctlConfig2DescriptionTests
{
    [Fact]
    public void ParsesSpoolerDescription()
    {
        // Real Samba lab reply for Spooler: lpBuffer MaxCount 112, SERVICE_DESCRIPTIONW pointer +
        // UTF-16LE description, then pcbBytesNeeded 112 and return 0.
        byte[] stub = Convert.FromHexString(
            "700000000400000049006e007400650072006e0061006c0020007300650072" +
            "007600690063006500200066006f0072002000730070006f006f006c006900" +
            "6e0067002000660069006c0065007300200074006f0020007000720069006e" +
            "00740020006400650076006900630065007300000000007000000000000000");

        (string description, uint needed, uint rc) = Svcctl.ParseServiceConfig2Description(stub);

        Assert.Equal(0u, rc);
        Assert.Equal(112u, needed);
        Assert.Equal("Internal service for spooling files to print devices", description);
    }
}

using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// MS-DSSP (machine_role.py) DsRolerGetPrimaryDomainInformation response parsing, asserted against
/// the exact NDR stub captured from the Samba AD DC lab (DomainInfoBasic: a unique pointer to a union
/// whose basic arm carries MachineRole + Flags + three LPWSTR referents + a GUID, then the deferred
/// string data). Lab values (LAB / lab.local), no secrets.
/// </summary>
public class DsspTests
{
    // Captured DsRolerGetPrimaryDomainInformation(InfoLevel=1) response stub from the lab DC.
    private const string ResponseStubHex =
        "0000020001000000050000000100000104000200080002000c000200" +
        "909cd4fe9262d94ebd9807ff0f054ea2" +                         // DomainGuid
        "0400000000000000040000004c00410042000000" +                 // "LAB"
        "0a000000000000000a0000006c00610062002e006c006f00630061006c000000" + // "lab.local"
        "0a000000000000000a0000006c00610062002e006c006f00630061006c00000000000000"; // "lab.local" + status

    [Fact]
    public void GetPrimaryDomainInformation_ParsesTheCapturedDcResponse()
    {
        MachineRoleInfo role = Dssp.ParsePrimaryDomainInfoBasic(Convert.FromHexString(ResponseStubHex));

        Assert.Equal(5u, role.MachineRole);
        Assert.Equal("Primary Domain Controller", role.MachineRoleName);
        Assert.Equal("LAB", role.DomainNameFlat);
        Assert.Equal("lab.local", role.DomainNameDns);
        Assert.Equal("lab.local", role.DomainForestName);
        Assert.Equal("fed49c90-6292-4ed9-bd98-07ff0f054ea2", role.DomainGuid.ToString());
    }

    [Theory]
    [InlineData(0u, "Standalone Workstation")]
    [InlineData(1u, "Domain-joined Workstation")]
    [InlineData(2u, "Standalone Server")]
    [InlineData(3u, "Domain-joined Server")]
    [InlineData(4u, "Backup Domain Controller")]
    [InlineData(5u, "Primary Domain Controller")]
    [InlineData(99u, "unknown")]
    public void RoleName_MapsEveryDsspRole(uint role, string expected) =>
        Assert.Equal(expected, Dssp.RoleName(role));
}

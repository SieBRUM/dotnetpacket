using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Offline parse check for lsarpc LsarQueryInformationPolicy2 / PolicyLsaServerRoleInformation
/// (<see cref="Lsarpc.ParseServerRole"/>). The stub is a real Samba DC reply captured in the lab
/// (a primary DC). A correct decode proves the union referent + tag 6 + LsaServerRole + NTSTATUS walk.
/// Also validated live against the lab. No divergence — read-only recon.
/// </summary>
public class LsaServerRoleTests
{
    [Fact]
    public void ParsesSambaPrimaryRole()
    {
        // referent, tag 6, LsaServerRole=3 (Primary), ErrorCode 0.
        byte[] stub = Convert.FromHexString("00000200060000000300000000000000");

        (uint role, string roleName, uint status) = Lsarpc.ParseServerRole(stub);

        Assert.Equal(0u, status);
        Assert.Equal(3u, role);
        Assert.Equal("Primary", roleName);
    }

    [Fact]
    public void ParsesBackupRole()
    {
        // Synthetic backup-DC reply: LsaServerRole=2 (Backup).
        byte[] stub = Convert.FromHexString("00000200060000000200000000000000");

        (uint role, string roleName, uint status) = Lsarpc.ParseServerRole(stub);

        Assert.Equal(0u, status);
        Assert.Equal(2u, role);
        Assert.Equal("Backup", roleName);
    }
}

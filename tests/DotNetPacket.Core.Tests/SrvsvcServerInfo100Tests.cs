using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Offline parse check for srvsvc NetrServerGetInfo level 100 (<see cref="Srvsvc.ParseServerInfo100"/>).
/// The stub is a real Samba DC reply captured in the lab. A correct decode proves the SERVER_INFO_100
/// union walk (Level discriminant + info referent + PlatformId + deferred ServerName). Also validated
/// live against the lab. No divergence — read-only recon.
/// </summary>
public class SrvsvcServerInfo100Tests
{
    [Fact]
    public void ParsesSambaServerInfo100()
    {
        // Level 100, PlatformId 0x1f4 (500, PLATFORM_ID_NT), ServerName "VM".
        byte[] stub = Convert.FromHexString(
            "6400000004000200f40100000800020003000000000000000300000056004d000000000000000000");

        ServerInfo100 info = Srvsvc.ParseServerInfo100(stub);

        Assert.Equal(500u, info.PlatformId);
        Assert.Equal("VM", info.Name);
    }
}

using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Offline parse check for lsarpc LsarGetUserName (<see cref="Lsarpc.ParseGetUserName"/>). The response
/// stub is a real Samba DC reply captured in the lab, so a correct decode proves the referenced
/// RPC_UNICODE_STRING walk (odd-length buffer + 4-byte realignment before the DomainName pointer).
/// Also validated live against the lab (LAB\Administrator). No divergence — read-only recon.
/// </summary>
public class LsaGetUserNameTests
{
    [Fact]
    public void ParsesUserWithNullDomain()
    {
        // LsarGetUserName response: UserName="Administrator" (13 chars), DomainName NULL, ErrorCode 0.
        byte[] stub = Convert.FromHexString(
            "000002001a001a00040002000d000000000000000d000000" +
            "410064006d0069006e006900730074007200610074006f00720000000000000000000000");

        (string user, string domain, uint status) = Lsarpc.ParseGetUserName(stub);

        Assert.Equal(0u, status);
        Assert.Equal("Administrator", user);
        Assert.Equal(string.Empty, domain);
    }
}

using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Offline parse checks for wkssvc NetrWkstaUserEnum level 1 (<see cref="Wkssvc.ParseWkstaUserEnumResponse"/>).
/// The response stub is marshalled by stock impacket (<c>wkst.NetrWkstaUserEnumResponse</c>) with one
/// WKSTA_USER_INFO_1 entry, so a correct decode proves the container/array/deferred-string NDR walk.
/// (Samba does not implement opnum 2, so this is validated offline against impacket, not the lab.)
/// </summary>
public class WkssvcUserEnumTests
{
    [Fact]
    public void ParsesLevel1Response_OneUser()
    {
        // impacket NetrWkstaUserEnumResponse: Level1 container, one user {alice, LAB, "", DC01}.
        byte[] stub = Convert.FromHexString(
            "010000000100000032550000010000008341000001000000f56e0000b7b9000049f40000ac75000005000000000000000500000061006c00690063006500abab0300000000000000030000004c0041004200abab0000000000000000000000000400000000000000040000004400430030003100010000000000000000000000");

        IReadOnlyList<WkstaUserInfo1> users = Wkssvc.ParseWkstaUserEnumResponse(stub);

        Assert.Single(users);
        Assert.Equal("alice", users[0].UserName);
        Assert.Equal("LAB", users[0].LogonDomain);
        Assert.Equal(string.Empty, users[0].OtherDomains);
        Assert.Equal("DC01", users[0].LogonServer);
    }

    [Fact]
    public void ThrowsOnNonZeroErrorCode()
    {
        // Minimal stub whose trailing ErrorCode is non-zero (5 = ERROR_ACCESS_DENIED).
        // Level/tag/container-null/entries/buffer-null then TotalEntries/Resume/Error=5.
        byte[] stub = Convert.FromHexString(
            "01000000010000000000000000000000000000000000000005000000");
        Assert.Throws<IOException>(() => Wkssvc.ParseWkstaUserEnumResponse(stub));
    }
}

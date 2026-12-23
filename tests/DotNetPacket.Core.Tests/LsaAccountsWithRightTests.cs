using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Offline parse checks for lsarpc LsarEnumerateAccountsWithUserRight
/// (<see cref="Lsarpc.ParseAccountsWithUserRight"/>). The response stub is marshalled by stock impacket
/// (<c>lsad.LsarEnumerateAccountsWithUserRightResponse</c>), so a correct decode proves the
/// enum-buffer → SID-pointer-array → deferred-RPC_SID NDR walk. Also validated live against the lab.
/// </summary>
public class LsaAccountsWithRightTests
{
    [Fact]
    public void ParsesOneSid()
    {
        // impacket LSAPR_ACCOUNT_ENUM_BUFFER with one account S-1-5-32-544, ErrorCode 0.
        byte[] stub = Convert.FromHexString(
            "0100000051720000010000008cef0000020000000102000000000005200000002002000000000000");

        (IReadOnlyList<string> sids, uint status) = Lsarpc.ParseAccountsWithUserRight(stub);

        Assert.Equal(0u, status);
        Assert.Single(sids);
        Assert.Equal("S-1-5-32-544", sids[0]);
    }

    [Fact]
    public void ParsesEmptyWhenNullArray()
    {
        // EntriesRead=0, Information pointer NULL, ErrorCode = STATUS_NO_MORE_ENTRIES (0x8000001A).
        byte[] stub = Convert.FromHexString("00000000000000001a000080");
        (IReadOnlyList<string> sids, uint status) = Lsarpc.ParseAccountsWithUserRight(stub);
        Assert.Empty(sids);
        Assert.Equal(0x8000001Au, status);
    }
}

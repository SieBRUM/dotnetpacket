using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-bytes check that the SamrConnect5 (opnum 64) response parser lands on the right 20-byte
/// server handle after the OutVersion + OutRevisionInfo prologue. The stub is a real Samba DC reply
/// captured in the lab. Connect5 is the connect a current Windows client makes (see docs/WIRE_DIFF.md);
/// Connect() prefers it and falls back to the legacy opnum-0 call. Validated live across the SAMR suite.
/// </summary>
public class SamrConnect5Tests
{
    [Fact]
    public void ParsesServerHandleAfterRevisionInfo()
    {
        // OutVersion=1, OutRevisionInfo{switch=1, Revision=3, Features=0}, handle (attr 0 + GUID), status 0.
        byte[] stub = Convert.FromHexString(
            "01000000" + "010000000300000000000000" +
            "000000009b9395d5386b01419029784d198ae50f" + "00000000");

        var (handle, status) = Samr.ParseConnect5(stub);

        Assert.Equal(0u, status);
        Assert.Equal(20, handle.Length);
        Assert.Equal("9b9395d5386b01419029784d198ae50f", Convert.ToHexString(handle[4..]).ToLowerInvariant());
    }
}

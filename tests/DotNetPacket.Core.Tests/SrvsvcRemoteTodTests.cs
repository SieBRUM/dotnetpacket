using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Offline parse check for srvsvc NetrRemoteTOD (<see cref="Srvsvc.ParseRemoteTod"/>). The response stub
/// is a real Samba DC reply captured in the lab, so a correct decode proves the TIME_OF_DAY_INFO walk
/// (referent + 12 DWORDs + NTSTATUS). Also validated live against the lab. Read-only recon; no divergence.
/// </summary>
public class SrvsvcRemoteTodTests
{
    [Fact]
    public void ParsesTimeOfDay()
    {
        // NetrRemoteTOD response: 2026-12-23 13:41:30 UTC, weekday 3, timezone 0.
        byte[] stub = Convert.FromHexString(
            "000002008acf2b6b000000000d000000290000001e000000000000000000000010270000170000000c000000ea0700000300000000000000");

        (RemoteTimeOfDay? tod, uint status) = Srvsvc.ParseRemoteTod(stub);

        Assert.Equal(0u, status);
        Assert.NotNull(tod);
        Assert.Equal(13u, tod!.Hours);
        Assert.Equal(41u, tod.Minutes);
        Assert.Equal(30u, tod.Seconds);
        Assert.Equal(23u, tod.Day);
        Assert.Equal(12u, tod.Month);
        Assert.Equal(2026u, tod.Year);
        Assert.Equal(3u, tod.Weekday);
        Assert.Equal(0, tod.TimezoneMinutes);
    }
}

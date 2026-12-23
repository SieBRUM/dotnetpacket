using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Offline parse check for winreg BaseRegQueryInfoKey (<see cref="Winreg.ParseQueryInfoKey"/>). The
/// stub is a real Samba DC reply captured in the lab for HKLM\SOFTWARE (NULL class buffer, which is
/// exactly what trips stock impacket's own parser — this one follows MS-RRP and tolerates it). A
/// correct decode proves the RRP_UNICODE_STRING header + seven DWORD counters + FILETIME (two DWORDs,
/// not an 8-aligned hyper) + ErrorCode walk. Also validated live against the lab.
/// </summary>
public class WinregQueryInfoKeyTests
{
    [Fact]
    public void ParsesSambaSoftwareKeyInfo()
    {
        // HKLM\SOFTWARE: class NULL, 3 subkeys, maxSubKeyLen 0x12, 0 values, SD 0x78 bytes, lastWrite 0.
        byte[] stub = Convert.FromHexString(
            "000000000000000003000000120000000000000000000000" +
            "020000000000000078000000000000000000000000000000");

        Winreg.RegKeyInfo info = Winreg.ParseQueryInfoKey(stub);

        Assert.True(info.Success);
        Assert.Equal(string.Empty, info.ClassName);
        Assert.Equal(3u, info.SubKeys);
        Assert.Equal(0x12u, info.MaxSubKeyLen);
        Assert.Equal(0u, info.Values);
        Assert.Equal(0x78u, info.SecurityDescriptorSize);
        Assert.Equal(0L, info.LastWriteTime);
        Assert.Null(info.LastWriteUtc);
    }
}

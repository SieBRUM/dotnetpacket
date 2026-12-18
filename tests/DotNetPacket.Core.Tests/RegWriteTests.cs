using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// MS-RRP write/save request builders (reg.py: BaseRegCreateKey opnum 6, BaseRegSetValue 22,
/// BaseRegDeleteKey 7, BaseRegDeleteValue 8, BaseRegSaveKey 20) asserted against stock impacket
/// v0.13.1 (<c>dcerpc.v5.rrp</c>). The expected vectors are the impacket captures with the NDR
/// referent ids patched to this port's clean sequential values (0x00020000, +4; impacket emits
/// uninitialized low words) and the 2/3-byte alignment pads set to 0x00 (impacket fills 0xAB/0xBF/
/// 0xAA) — the two documented NDR divergences — plus, in CreateKey only, <c>dwOptions = 0</c>
/// (REG_OPTION_NON_VOLATILE, what a real Windows "reg add" sends) where impacket sends 0x00000001
/// (REG_OPTION_VOLATILE). Every other byte matches impacket exactly, so these pin both the faithful
/// wire shape and the intended divergences. Handle = 00 01 02 03 + 16 zero bytes; sample/lab values.
/// </summary>
public class RegWriteTests
{
    private static byte[] SampleHandle()
    {
        var h = new byte[20];
        h[1] = 1; h[2] = 2; h[3] = 3;
        return h;
    }

    private static string Hex(byte[] b) => System.Convert.ToHexString(b).ToLowerInvariant();

    [Fact]
    public void CreateKey_MatchesImpacketExceptReferentsAndNonVolatileOption()
    {
        const string expected =
            "0001020300000000000000000000000000000000" +     // hKey (attrs 00010203 + zero uuid)
            "32003200" + "00000200" +                        // lpSubKey Length=50 Max=50 bufref=0x00020000
            "19000000" + "00000000" + "19000000" +           // MaxCount=25 Offset=0 Actual=25
            "53004f004600540057004100520045005c0044006f0074004e00650074005000610063006b00650074004c00610062000000" + // "SOFTWARE\DotNetPacketLab\0"
            "0000" +                                         // align pad (0x0000; impacket 0xABAB)
            "0000" + "0000" + "00000000" +                   // lpClass (NULL buffer): Len=0 Max=0 ptr=NULL
            "00000000" +                                     // dwOptions = 0 (NON_VOLATILE; impacket 0x01)
            "00000002" +                                     // samDesired = MAXIMUM_ALLOWED
            "04000200" +                                     // lpSecurityAttributes referent 0x00020004
            "00000000" +                                     // nLength
            "00000000" +                                     // RpcSecurityDescriptor.lpSecurityDescriptor = NULL
            "00000000" + "00000000" +                        // cbIn / cbOut
            "00" + "000000" +                                // bInheritHandle + align pad (impacket 0xAAAAAA)
            "08000200" +                                     // lpdwDisposition referent 0x00020008
            "01000000";                                      // REG_CREATED_NEW_KEY
        Assert.Equal(expected, Hex(Winreg.BuildCreateKey(SampleHandle(), "SOFTWARE\\DotNetPacketLab")));
    }

    [Fact]
    public void SetValue_Sz_MatchesImpacketExceptReferent()
    {
        const string expected =
            "0001020300000000000000000000000000000000" +     // hKey
            "14001400" + "00000200" +                        // lpValueName Length=20 Max=20 bufref
            "0a000000" + "00000000" + "0a000000" +           // MaxCount=10 Offset=0 Actual=10
            "5400650073007400560061006c00750065000000" +     // "TestValue\0"
            "01000000" +                                     // dwType = REG_SZ
            "0c000000" +                                     // lpData MaxCount = 12
            "680065006c006c006f000000" +                     // "hello\0"
            "0c000000";                                      // cbData = 12
        Assert.Equal(expected, Hex(Winreg.BuildSetValue(SampleHandle(), "TestValue", Winreg.RegSz, Winreg.PackSz("hello"))));
    }

    [Fact]
    public void SetValue_Dword_MatchesImpacketExceptReferent()
    {
        const string expected =
            "0001020300000000000000000000000000000000" +     // hKey
            "0c000c00" + "00000200" +                        // lpValueName Length=12 Max=12 bufref
            "06000000" + "00000000" + "06000000" +           // MaxCount=6 Offset=0 Actual=6
            "44007700560061006c000000" +                     // "DwVal\0"
            "04000000" +                                     // dwType = REG_DWORD
            "04000000" +                                     // lpData MaxCount = 4
            "44434241" +                                     // 0x41424344 little-endian
            "04000000";                                      // cbData = 4
        Assert.Equal(expected, Hex(Winreg.BuildSetValue(SampleHandle(), "DwVal", Winreg.RegDword, Winreg.PackDword(0x41424344))));
    }

    [Fact]
    public void DeleteKey_HasNoTrailingPad_MatchesImpacketExceptReferent()
    {
        // lpSubKey is the final field, so there is NO trailing alignment pad (90 bytes, like Windows).
        const string expected =
            "0001020300000000000000000000000000000000" +
            "32003200" + "00000200" +
            "19000000" + "00000000" + "19000000" +
            "53004f004600540057004100520045005c0044006f0074004e00650074005000610063006b00650074004c00610062000000";
        byte[] actual = Winreg.BuildDeleteKey(SampleHandle(), "SOFTWARE\\DotNetPacketLab");
        Assert.Equal(90, actual.Length);
        Assert.Equal(expected, Hex(actual));
    }

    [Fact]
    public void DeleteValue_MatchesImpacketExceptReferent()
    {
        const string expected =
            "0001020300000000000000000000000000000000" +
            "14001400" + "00000200" +
            "0a000000" + "00000000" + "0a000000" +
            "5400650073007400560061006c00750065000000";
        Assert.Equal(expected, Hex(Winreg.BuildDeleteValue(SampleHandle(), "TestValue")));
    }

    [Fact]
    public void SaveKey_MatchesImpacketExceptReferentAndPad()
    {
        // The secretsdump/regsecrets hive-exfil op: handle + lpFile + NULL pSecurityAttributes.
        const string expected =
            "0001020300000000000000000000000000000000" +
            "32003200" + "00000200" +
            "19000000" + "00000000" + "19000000" +
            "43003a005c00570069006e0064006f00770073005c00540065006d0070005c00730061006d002e0073006100760065000000" + // "C:\Windows\Temp\sam.save\0"
            "0000" +                                         // align pad (0x0000; impacket 0xBFBF)
            "00000000";                                      // pSecurityAttributes = NULL
        Assert.Equal(expected, Hex(Winreg.BuildSaveKey(SampleHandle(), "C:\\Windows\\Temp\\sam.save")));
    }
}

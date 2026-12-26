using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="TschEnum"/>, the MS-TSCH read/recon request builders
/// (SchRpcEnumFolders / SchRpcEnumTasks / SchRpcRetrieveTask).
///
/// The reference hex below was produced offline by stock impacket 0.13.1 by instantiating the
/// REQUEST struct and calling <c>.getData()</c>:
///
/// <code>
/// import impacket.dcerpc.v5.tsch as tsch
/// cns = tsch.checkNullString
/// r = tsch.SchRpcEnumFolders(); r['path']=cns("\\"); r['flags']=tsch.TASK_ENUM_HIDDEN
/// r['startIndex']=0; r['cRequested']=0xffffffff; print(r.opnum, r.getData().hex())
/// r = tsch.SchRpcEnumTasks();   r['path']=cns("\\DotNetPacketLab"); r['flags']=tsch.TASK_ENUM_HIDDEN
/// r['startIndex']=0; r['cRequested']=0xffffffff; print(r.opnum, r.getData().hex())
/// r = tsch.SchRpcRetrieveTask(); r['path']=cns("\\DotNetPacketLab")
/// r['lpcwszLanguagesBuffer']='\x00'; r['pulNumLanguages']=0; print(r.opnum, r.getData().hex())
/// </code>
///
/// DotNetPacket matches impacket byte-for-byte EXCEPT the one documented divergence shared by the
/// whole port: NDR alignment pad is zero-filled here, where impacket leaves heap fill (0xAB / 0xBF).
/// Each test therefore asserts the builder equals the zero-filled bytes, and separately asserts that
/// the zero-filled bytes differ from impacket's raw output only in those pad positions.
/// </summary>
public class TschEnumTests
{
    private static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    // Replace impacket's NDR heap-fill pad bytes with 0x00 to obtain the DotNetPacket-expected bytes.
    // Safe for these payloads: wide chars are 00-7f, counts are small, cRequested is ff's — no legit
    // 0xab / 0xbf byte occurs, so the only 0xab/0xbf present are alignment pad.
    private static string ZeroFill(string impacketHex)
    {
        byte[] b = Convert.FromHexString(impacketHex);
        for (int i = 0; i < b.Length; i++)
        {
            if (b[i] == 0xab || b[i] == 0xbf)
            {
                b[i] = 0x00;
            }
        }

        return Hex(b);
    }

    // --- SchRpcEnumFolders (opnum 6) ---

    [Fact]
    public void EnumFolders_Root_MatchesImpacket()
    {
        // impacket: path "\" (no pad needed) -> byte-identical, no divergence.
        const string impacket = "0200000000000000020000005c0000000100000000000000ffffffff";
        byte[] stub = TschEnum.EncodeEnumFolders("\\");
        Assert.Equal(ZeroFill(impacket), Hex(stub));
        Assert.Equal(impacket, Hex(stub)); // root path has no pad, so this case is fully identical
    }

    [Fact]
    public void EnumFolders_LabPath_MatchesImpacketExceptPad()
    {
        const string impacket =
            "1100000000000000110000005c0044006f0074004e00650074005000610063006b00650074004c00610062000000" +
            "bfbf" +                 // impacket NDR pad (DotNetPacket zero-fills)
            "0100000000000000ffffffff";
        byte[] stub = TschEnum.EncodeEnumTasks("\\DotNetPacketLab"); // sanity: tasks==folders layout
        // EnumFolders itself:
        byte[] folders = TschEnum.EncodeEnumFolders("\\DotNetPacketLab");
        Assert.Equal(ZeroFill(impacket), Hex(folders));
        Assert.Equal(folders, stub);                     // EnumTasks shares the identical request layout
        Assert.NotEqual(impacket, Hex(folders));         // differs: the 0xbf pad is zeroed
    }

    // --- SchRpcEnumTasks (opnum 7) ---

    [Fact]
    public void EnumTasks_Root_MatchesImpacket()
    {
        const string impacket = "0200000000000000020000005c0000000100000000000000ffffffff";
        byte[] stub = TschEnum.EncodeEnumTasks("\\");
        Assert.Equal(ZeroFill(impacket), Hex(stub));
        Assert.Equal(impacket, Hex(stub));
    }

    [Fact]
    public void EnumTasks_CustomFlagsStartIndex_MatchesImpacket()
    {
        // impacket with flags=0, startIndex=5, cRequested=10, path "\" (no pad):
        // r=tsch.SchRpcEnumTasks(); r['path']=cns("\\"); r['flags']=0; r['startIndex']=5; r['cRequested']=10
        const string impacket = "0200000000000000020000005c0000000000000005000000" + "0a000000";
        byte[] stub = TschEnum.EncodeEnumTasks("\\", flags: 0, startIndex: 5, cRequested: 10);
        Assert.Equal(impacket, Hex(stub));
    }

    // --- SchRpcRetrieveTask (opnum 2) ---

    [Fact]
    public void RetrieveTask_Root_MatchesImpacketExceptPad()
    {
        // path "\" (WSTR), lpcwszLanguagesBuffer "\0" (WSTR verbatim, 1 char), pulNumLanguages 0.
        const string impacket =
            "0200000000000000020000005c000000" + // path "\\\0"
            "010000000000000001000000" +         // langs WSTR: max/off/actual = 1
            "0000" +                             // the single '\0' wide char
            "bfbf" +                             // impacket NDR pad before pulNumLanguages
            "00000000";                          // pulNumLanguages
        byte[] stub = TschEnum.EncodeRetrieveTask("\\");
        Assert.Equal(ZeroFill(impacket), Hex(stub));
        Assert.NotEqual(impacket, Hex(stub)); // only the 0xbf pad differs
    }

    [Fact]
    public void RetrieveTask_LabPath_MatchesImpacketExceptPad()
    {
        const string impacket =
            "1100000000000000110000005c0044006f0074004e00650074005000610063006b00650074004c00610062000000" +
            "abab" +                             // impacket NDR pad after the path WSTR
            "010000000000000001000000" +         // lpcwszLanguagesBuffer WSTR (1 char)
            "0000" +                             // the single '\0' wide char
            "bfbf" +                             // impacket NDR pad before pulNumLanguages
            "00000000";                          // pulNumLanguages
        byte[] stub = TschEnum.EncodeRetrieveTask("\\DotNetPacketLab");
        Assert.Equal(ZeroFill(impacket), Hex(stub));
        Assert.NotEqual(impacket, Hex(stub)); // only the 0xab/0xbf pad bytes differ
    }
}

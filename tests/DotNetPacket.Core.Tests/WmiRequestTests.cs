using DotNetPacket.Protocols.Dcom;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// WMI ORPC request builders (IWbemLevel1Login::NTLMLogin opnum 6, IWbemServices::ExecQuery opnum 20)
/// asserted against stock impacket (<c>dcom.wmi</c>), with the ORPCTHIS causality id zeroed. The only
/// bytes that differ from impacket are the NDR referent ids (impacket emits uninitialized low words;
/// this port emits clean sequential ids) and the one alignment pad in NTLMLogin (0x0000 here vs
/// impacket's 0xBFBF) — the documented NDR divergences. The expected vectors below are the impacket
/// captures with those exact positions patched to our values, so the test proves every other byte
/// matches impacket. Sample/lab values only.
/// </summary>
public class WmiRequestTests
{
    // impacket IWbemLevel1Login_NTLMLogin for '//./root/cimv2', cid=0, with the referent 0x00020000
    // and the trailing 2-byte alignment pad set to 0x0000 (impacket had referent 0x6abf, pad 0xBFBF).
    private const string NtlmLoginExpected =
        "0500070000000000000000000000000000000000000000000000000000000000" + // ORPCTHIS(32), flags=0
        "00000200" +                                                         // wszNetworkResource referent 0x00020000
        "0f00000000000000" + "0f000000" +                                    // MaxCount=15, Offset=0, ActualCount=15
        "2f002f002e002f0072006f006f0074002f00630069006d00760032000000" +     // "//./root/cimv2\0"
        "0000" +                                                             // alignment pad (0x0000)
        "00000000" +                                                         // wszPreferredLocale (NULL)
        "00000000" +                                                         // lFlags
        "00000000";                                                          // pCtx (NULL)

    // impacket IWbemServices_ExecQuery for 'SELECT * FROM Win32_Process', cid=0, referents 0x00020000
    // (WQL) and 0x00020004 (query).
    private const string ExecQueryExpected =
        "0500070000000000000000000000000000000000000000000000000000000000" + // ORPCTHIS(32), flags=0
        "00000200" + "04000000" + "08000000" + "04000000" +                  // strQueryLanguage BSTR: ref, MaxCount=4, cBytes=8, clSize=4
        "570051004c000000" +                                                 // "WQL\0"
        "04000200" + "1c000000" + "38000000" + "1c000000" +                  // strQuery BSTR: ref, MaxCount=28, cBytes=56, clSize=28
        "530045004c0045004300540020002a002000460052004f004d002000570069006e00330032005f00500072006f00630065007300730000000000000000000000";

    [Fact]
    public void NtlmLogin_MatchesImpacketExceptReferentAndPad()
    {
        var orpc = new OrpcThis { Flags = 0, Cid = Guid.Empty };
        byte[] actual = WmiRequests.BuildNtlmLogin(WmiConstants.RootCimV2, orpc);
        Assert.Equal(NtlmLoginExpected, Convert.ToHexString(actual).ToLowerInvariant());
    }

    [Fact]
    public void ExecQuery_MatchesImpacketExceptReferentIds()
    {
        var orpc = new OrpcThis { Flags = 0, Cid = Guid.Empty };
        byte[] actual = WmiRequests.BuildExecQuery("SELECT * FROM Win32_Process", orpcThis: orpc);
        Assert.Equal(ExecQueryExpected, Convert.ToHexString(actual).ToLowerInvariant());
    }

    [Fact]
    public void ParseReturnedInterface_LiftsTheObjRefFromAnMInterfacePointer()
    {
        // Build ORPCTHAT + MInterfacePointer { referent, MaxCount, ulCntData, abData=OBJREF_STANDARD }.
        var objRef = new ObjRef
        {
            Flags = DcomConstants.FlagsObjRefStandard,
            Iid = WmiConstants.IidIWbemServices,
            Std = new StdObjRef { Oxid = 9, Oid = 9, Ipid = Guid.Parse("00000000-1111-2222-3333-444455556666") },
            Resolver = new DualStringArray(),
        };
        byte[] blob = objRef.Pack();

        var w = new DotNetPacket.Core.ByteWriter(DotNetPacket.Core.ByteOrder.Little);
        w.WriteUInt32(0);                  // ORPCTHAT.Flags
        w.WriteUInt32(0);                  // ORPCTHAT.pExtensions (NULL)
        w.WriteUInt32(0x00020000);         // referent
        w.WriteUInt32((uint)blob.Length);  // MaxCount
        w.WriteUInt32((uint)blob.Length);  // ulCntData
        w.WriteBytes(blob);
        w.WriteUInt32(0);                  // ErrorCode

        ObjRef? parsed = WmiRequests.ParseReturnedInterface(w.ToArray());
        Assert.NotNull(parsed);
        Assert.Equal(WmiConstants.IidIWbemServices, parsed!.Iid);
        Assert.Equal(Guid.Parse("00000000-1111-2222-3333-444455556666"), parsed.Ipid);
    }
}

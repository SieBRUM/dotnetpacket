using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="SvcctlWrite"/> — the MS-SCMR service write
/// request-body builders (CreateServiceW / DeleteService / StartServiceW).
///
/// Each expected blob was produced offline (no network) by stock impacket 0.13.1 by
/// instantiating the request NDRCALL, setting exactly the fields the matching
/// <c>hR*</c> helper sets, and calling <c>.getData()</c>. impacket's one non-null
/// pointer in these stubs (the CreateService display name, and the StartService argv
/// pointers) is assigned a heap-derived ReferentID; for a deterministic fixture it is
/// forced to the sequential value that this repo's <see cref="NdrWriter"/> emits
/// (0x00020000, then 0x00020004). All other bytes are impacket's verbatim.
///
/// Lab/sample values only: a fixed 20-byte handle, service name "DotNetPacketSvc",
/// binPath "%COMSPEC% /c echo lab".
/// </summary>
public class SvcctlWriteTests
{
    // A fixed, obviously-synthetic 20-byte SC_RPC_HANDLE used across the fixtures.
    private static readonly byte[] Handle =
        Convert.FromHexString("000000000102030405060708090a0b0c0d0e0f10");

    [Fact]
    public void BuildCreateServiceW_MatchesImpacketBytes()
    {
        // Python oracle (impacket 0.13.1, offline):
        //   r = scmr.RCreateServiceW()
        //   r['hSCManager']=handle
        //   r['lpServiceName']=checkNullString('DotNetPacketSvc')
        //   r['lpDisplayName']=checkNullString('DotNetPacketSvc')
        //   r['dwDesiredAccess']=scmr.SERVICE_ALL_ACCESS           # 0x000f01ff
        //   r['dwServiceType']=scmr.SERVICE_WIN32_OWN_PROCESS      # 0x10
        //   r['dwStartType']=scmr.SERVICE_AUTO_START               # 0x02
        //   r['dwErrorControl']=scmr.SERVICE_ERROR_IGNORE          # 0x00
        //   r['lpBinaryPathName']=checkNullString('%COMSPEC% /c echo lab')
        //   r['lpLoadOrderGroup']=r['lpdwTagId']=r['lpDependencies']=NULL
        //   r['dwDependSize']=0; r['lpServiceStartName']=r['lpPassword']=NULL; r['dwPwSize']=0
        //   r.fields['lpDisplayName'].fields['ReferentID']=0x00020000   # (force; impacket randomizes)
        //   r.getData().hex()
        const string expected =
            "000000000102030405060708090a0b0c0d0e0f10" + // hSCManager (20-byte handle)
            "100000000000000010000000" +                 // lpServiceName WSTR: Max=0x10, Off=0, Act=0x10
            "44006f0074004e00650074005000610063006b00650074005300760063000000" + // "DotNetPacketSvc\0"
            "00000200" +                                 // lpDisplayName referent (0x00020000)
            "100000000000000010000000" +                 // display conformant: Max=0x10, Off=0, Act=0x10
            "44006f0074004e00650074005000610063006b00650074005300760063000000" + // "DotNetPacketSvc\0"
            "ff010f00" +                                 // dwDesiredAccess = 0x000f01ff
            "10000000" +                                 // dwServiceType = 0x10
            "02000000" +                                 // dwStartType = 0x02
            "00000000" +                                 // dwErrorControl = 0x00
            "160000000000000016000000" +                 // lpBinaryPathName WSTR: Max=0x16, Off=0, Act=0x16
            "250043004f004d005300500045004300250020002f00630020006500630068006f0020006c006100620000" + // "%COMSPEC% /c echo lab\0"
            "00" +                                       // (binpath 44 bytes, already 4-aligned; last byte of NUL)
            "00000000" +                                 // lpLoadOrderGroup (NULL)
            "00000000" +                                 // lpdwTagId (NULL)
            "00000000" +                                 // lpDependencies (NULL)
            "00000000" +                                 // dwDependSize = 0
            "00000000" +                                 // lpServiceStartName (NULL)
            "00000000" +                                 // lpPassword (NULL)
            "00000000";                                  // dwPwSize = 0

        byte[] stub = SvcctlWrite.BuildCreateServiceW(Handle, "DotNetPacketSvc", "DotNetPacketSvc", "%COMSPEC% /c echo lab");

        Assert.Equal(expected, Convert.ToHexString(stub).ToLowerInvariant());
    }

    [Fact]
    public void BuildDeleteService_MatchesImpacketBytes()
    {
        // Python oracle: d=scmr.RDeleteService(); d['hService']=handle; d.getData().hex()
        const string expected = "000000000102030405060708090a0b0c0d0e0f10"; // just the 20-byte handle

        byte[] stub = SvcctlWrite.BuildDeleteService(Handle);

        Assert.Equal(expected, Convert.ToHexString(stub).ToLowerInvariant());
    }

    [Fact]
    public void BuildStartServiceW_NoArgs_MatchesImpacketBytes()
    {
        // Python oracle: s=scmr.RStartServiceW(); s['hService']=handle; s['argc']=0; s['argv']=NULL; s.getData().hex()
        const string expected =
            "000000000102030405060708090a0b0c0d0e0f10" + // hService (handle)
            "00000000" +                                 // argc = 0
            "00000000";                                  // argv = NULL referent

        byte[] stub = SvcctlWrite.BuildStartServiceW(Handle);

        Assert.Equal(expected, Convert.ToHexString(stub).ToLowerInvariant());
    }

    [Fact]
    public void BuildStartServiceW_OneArg_MatchesImpacketBytes()
    {
        // Python oracle:
        //   s=scmr.RStartServiceW(); s['hService']=handle; s['argc']=1
        //   it=LPWSTR(); it['Data']=checkNullString('lab'); s['argv'].append(it)
        //   # force the two argv referents (array unique ptr, inner LPWSTR) to the repo's
        //   # sequential NdrWriter values 0x00020000 / 0x00020004 (impacket randomizes both)
        //   s.getData().hex()
        const string expected =
            "000000000102030405060708090a0b0c0d0e0f10" + // hService (handle)
            "01000000" +                                 // argc = 1
            "00000200" +                                 // argv unique pointer referent (0x00020000)
            "01000000" +                                 // array MaxCount = 1
            "04000200" +                                 // inner LPWSTR referent (0x00020004)
            "040000000000000004000000" +                 // conformant-varying: Max=4, Off=0, Act=4
            "6c00610062000000";                          // "lab\0"

        byte[] stub = SvcctlWrite.BuildStartServiceW(Handle, "lab");

        Assert.Equal(expected, Convert.ToHexString(stub).ToLowerInvariant());
    }

    [Fact]
    public void BuildCreateServiceW_FirstReferentIsDisplayName()
    {
        // The only non-null pointer in the create stub is lpDisplayName; it must carry the
        // first sequential referent id (0x00020000) and the service/binary names (WSTR, ref)
        // must carry none.
        byte[] stub = SvcctlWrite.BuildCreateServiceW(Handle, "DotNetPacketSvc", "DotNetPacketSvc", "%COMSPEC% /c echo lab");

        // Referent id 0x00020000 sits immediately after the 20-byte handle + the service-name
        // WSTR (12-byte header + 32-byte "DotNetPacketSvc\0").
        int referentOffset = 20 + 12 + 32;
        uint referent = BitConverter.ToUInt32(stub, referentOffset);
        Assert.Equal(0x00020000u, referent);
    }
}

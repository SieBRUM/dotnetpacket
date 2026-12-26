using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="Tsts"/>, the MS-TSTS session-enumeration recon request builders
/// (the qwinsta path): RpcOpenEnum / RpcGetEnumResult / RpcCloseEnum (TermSrvEnumeration) and
/// RpcGetLoggedOnCount / RpcGetSessionInformationEx (TermSrvSession).
///
/// The reference hex below was produced offline by stock impacket 0.13.1 by instantiating each
/// REQUEST struct, setting the same fields the <c>hRpc*</c> helpers set, and calling <c>.getData()</c>:
///
/// <code>
/// from impacket.dcerpc.v5 import tsts
/// print(tsts.RpcOpenEnum().getData().hex())                                   # opnum 0
/// r = tsts.RpcGetEnumResult(); r['hEnum']=tsts.ENUM_HANDLE(); r['Level']=1
/// print(r.getData().hex())                                                    # opnum 5
/// r = tsts.RpcCloseEnum(); r['phEnum']=tsts.ENUM_HANDLE(); print(r.getData().hex())  # opnum 1
/// print(tsts.RpcGetLoggedOnCount().getData().hex())                           # opnum 15
/// r = tsts.RpcGetSessionInformationEx(); r['SessionId']=1; r['Level']=1
/// print(r.getData().hex())                                                    # opnum 17
/// # non-null handle (ENUM_HANDLE = ULONG attributes + 16-byte UUID):
/// h = tsts.ENUM_HANDLE(); h.from_tuple(('11223344-5566-7788-99aa-bbccddeeff00', 1))
/// print(h.getData().hex())  # 01000000443322116655887799aabbccddeeff00
/// </code>
///
/// Every body here is either a null 20-byte NDR handle (<c>handle_t</c> / <c>context_handle</c>
/// marshals as 20 zero bytes in impacket) or small little-endian integers, so NO NDR heap pad appears
/// and the builder matches impacket <b>byte-for-byte with no divergence at all</b>.
/// </summary>
public class TstsTests
{
    private static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    // The 20 bytes impacket emits for a null 20-byte NDR handle (handle_t or a zeroed context_handle).
    private const string NullHandle20 = "0000000000000000000000000000000000000000";

    // A sample non-null ENUM_HANDLE: attributes=1, UUID 11223344-5566-7788-99aa-bbccddeeff00.
    // impacket's context_handle marshals it as ULONG(LE) + mixed-endian GUID; this is the exact 20
    // bytes h.getData() produces, which the builder writes back verbatim.
    private const string SampleHandle20 = "01000000443322116655887799aabbccddeeff00";

    private static byte[] SampleHandle() => Convert.FromHexString(SampleHandle20);

    // --- TermSrvEnumeration: the qwinsta session-list cursor ---

    [Fact]
    public void OpenEnum_IsTwentyZeroBytes_MatchesImpacket()
    {
        // impacket: tsts.RpcOpenEnum().getData() -> handle_t binding handle, 20 zero bytes.
        Assert.Equal(NullHandle20, Hex(Tsts.EncodeOpenEnum()));
        Assert.Equal(0, Tsts.OpnumOpenEnum);
    }

    [Fact]
    public void GetEnumResult_NullHandleLevel1_MatchesImpacket()
    {
        // impacket: ENUM_HANDLE (20 zero bytes) + Level DWORD = 1.
        const string impacket = NullHandle20 + "01000000";
        Assert.Equal(impacket, Hex(Tsts.EncodeGetEnumResult()));
        Assert.Equal(5, Tsts.OpnumGetEnumResult);
    }

    [Fact]
    public void GetEnumResult_SampleHandleLevel2_MatchesImpacket()
    {
        // impacket: non-null ENUM_HANDLE + Level DWORD = 2.
        const string impacket = SampleHandle20 + "02000000";
        Assert.Equal(impacket, Hex(Tsts.EncodeGetEnumResult(SampleHandle(), level: 2)));
    }

    [Fact]
    public void CloseEnum_NullHandle_MatchesImpacket()
    {
        Assert.Equal(NullHandle20, Hex(Tsts.EncodeCloseEnum()));
        Assert.Equal(1, Tsts.OpnumCloseEnum);
    }

    [Fact]
    public void CloseEnum_SampleHandle_MatchesImpacket()
    {
        Assert.Equal(SampleHandle20, Hex(Tsts.EncodeCloseEnum(SampleHandle())));
    }

    // --- TermSrvSession: per-host and per-session detail ---

    [Fact]
    public void GetLoggedOnCount_IsTwentyZeroBytes_MatchesImpacket()
    {
        // impacket: tsts.RpcGetLoggedOnCount().getData() -> handle_t binding handle, 20 zero bytes.
        Assert.Equal(NullHandle20, Hex(Tsts.EncodeGetLoggedOnCount()));
        Assert.Equal(15, Tsts.OpnumGetLoggedOnCount);
    }

    [Fact]
    public void GetSessionInformationEx_Session1Level1_MatchesImpacket()
    {
        // impacket: SessionId LONG = 1, Level DWORD = 1 (the hRpc helper default).
        const string impacket = "0100000001000000";
        Assert.Equal(impacket, Hex(Tsts.EncodeGetSessionInformationEx(1)));
        Assert.Equal(17, Tsts.OpnumGetSessionInformationEx);
    }

    [Fact]
    public void GetSessionInformationEx_Session2Level1_MatchesImpacket()
    {
        // impacket: SessionId LONG = 2, Level DWORD = 1.
        const string impacket = "0200000001000000";
        Assert.Equal(impacket, Hex(Tsts.EncodeGetSessionInformationEx(2)));
    }

    // --- interface identity ---

    [Fact]
    public void InterfaceUuidsAndVersions_MatchImpacket()
    {
        // impacket tsts.py: TermSrvEnumeration_UUID / TermSrvSession_UUID, both version 1.0,
        // both served over \pipe\LSM_API_service.
        Assert.Equal(new Guid("88143fd0-c28d-4b2b-8fef-8d882f6a9390"), Tsts.TermSrvEnumeration.Uuid);
        Assert.Equal(new Guid("484809d6-4239-471b-b5bc-61df8c23ac48"), Tsts.TermSrvSession.Uuid);
        Assert.Equal(1, Tsts.TermSrvEnumeration.VersionMajor);
        Assert.Equal(0, Tsts.TermSrvEnumeration.VersionMinor);
        Assert.Equal("LSM_API_service", Tsts.TermSrvSession.Pipe);
    }
}

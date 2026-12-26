namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Terminal Services Terminal Server Runtime (MS-TSTS) <b>session-enumeration recon</b> request
/// builders — the <c>qwinsta</c> / "who is logged on over RDP" path. Port of the session-list and
/// session-info calls in impacket's <c>impacket/dcerpc/v5/tsts.py</c> (author @nopernik). These build
/// only the REQUEST (IN) PDU bodies: the exact stub bytes a client puts on the wire to walk a host's
/// Terminal-Services sessions. Faithful, lab-first, request-side only.
///
/// <para>Two interfaces are covered, both served over the named pipe <c>\pipe\LSM_API_service</c>:</para>
/// <list type="bullet">
/// <item><b>TermSrvEnumeration</b> (UUID <c>88143fd0-c28d-4b2b-8fef-8d882f6a9390</c> v1.0) — the
/// session-list cursor: <c>RpcOpenEnum</c> (opnum 0) -&gt; <c>RpcGetEnumResult</c> (opnum 5) -&gt;
/// <c>RpcCloseEnum</c> (opnum 1). This is impacket's TSHandler session walk.</item>
/// <item><b>TermSrvSession</b> (UUID <c>484809d6-4239-471b-b5bc-61df8c23ac48</c> v1.0) — per-host and
/// per-session detail: <c>RpcGetLoggedOnCount</c> (opnum 15) and <c>RpcGetSessionInformationEx</c>
/// (opnum 17).</item>
/// </list>
///
/// <para>Byte-faithful to impacket: structures, field order and opnums mirror
/// <c>impacket/dcerpc/v5/tsts.py</c> exactly. The <c>handle_t</c> binding handle and the
/// <c>ENUM_HANDLE</c>/<c>context_handle</c> are both 20-byte NDR blobs; impacket emits them in the
/// request body (<c>handle_t.structure = (('Data','20s=b""'),)</c>,
/// <c>context_handle = ULONG attributes + 16-byte UUID</c>), so a null handle marshals as 20 zero
/// bytes and this port reproduces that byte-for-byte. None of these bodies contain NDR heap pad, so
/// there is no divergence from impacket at all. See the KAT in
/// tests/DotNetPacket.Core.Tests/TstsTests.cs.</para>
/// </summary>
public static class Tsts
{
    /// <summary>
    /// TermSrvEnumeration interface (tsts.py <c>TermSrvEnumeration_UUID</c>): the session-list cursor.
    /// Served over <c>\pipe\LSM_API_service</c>.
    /// </summary>
    public static readonly DcerpcInterface TermSrvEnumeration =
        new("TermSrvEnumeration", new Guid("88143fd0-c28d-4b2b-8fef-8d882f6a9390"), 1, 0, "LSM_API_service");

    /// <summary>
    /// TermSrvSession interface (tsts.py <c>TermSrvSession_UUID</c>): per-session / per-host detail.
    /// Served over <c>\pipe\LSM_API_service</c>.
    /// </summary>
    public static readonly DcerpcInterface TermSrvSession =
        new("TermSrvSession", new Guid("484809d6-4239-471b-b5bc-61df8c23ac48"), 1, 0, "LSM_API_service");

    // Opnums taken verbatim from the impacket NDRCALL structs' `opnum` attribute
    // (impacket/dcerpc/v5/tsts.py), not guessed.
    /// <summary>RpcOpenEnum.opnum = 0 (TermSrvEnumeration).</summary>
    public const ushort OpnumOpenEnum = 0;

    /// <summary>RpcCloseEnum.opnum = 1 (TermSrvEnumeration).</summary>
    public const ushort OpnumCloseEnum = 1;

    /// <summary>RpcGetEnumResult.opnum = 5 (TermSrvEnumeration).</summary>
    public const ushort OpnumGetEnumResult = 5;

    /// <summary>RpcGetLoggedOnCount.opnum = 15 (TermSrvSession).</summary>
    public const ushort OpnumGetLoggedOnCount = 15;

    /// <summary>RpcGetSessionInformationEx.opnum = 17 (TermSrvSession).</summary>
    public const ushort OpnumGetSessionInformationEx = 17;

    /// <summary>
    /// SESSIONENUM level 1 — the impacket default for <c>RpcGetSessionInformationEx</c> and the usual
    /// level for <c>RpcGetEnumResult</c> (tsts.py <c>hRpcGetSessionInformationEx</c> sets Level=1).
    /// </summary>
    public const uint Level1 = 1;

    /// <summary>A null 20-byte RPC context handle (attributes + 16-byte UUID, all zero).</summary>
    private static readonly byte[] NullHandle = new byte[20];

    /// <summary>
    /// RpcOpenEnum request body (opnum 0, TermSrvEnumeration). Port of
    /// <c>RpcOpenEnum</c> (impacket/dcerpc/v5/tsts.py): struct = <c>hBinding</c> (handle_t).
    /// The binding handle marshals as 20 zero bytes, so the body is 20 zero bytes. The server replies
    /// with an <c>ENUM_HANDLE</c> (<c>phEnum</c>) to feed to <see cref="EncodeGetEnumResult"/>.
    /// </summary>
    public static byte[] EncodeOpenEnum()
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(NullHandle); // handle_t hBinding (20s=b"") -> 20 zero bytes
        return ndr.ToArray();
    }

    /// <summary>
    /// RpcGetEnumResult request body (opnum 5, TermSrvEnumeration). Port of
    /// <c>RpcGetEnumResult</c> (impacket/dcerpc/v5/tsts.py): struct =
    /// <c>hEnum</c> (ENUM_HANDLE / context_handle) + <c>Level</c> (DWORD). Returns the session list
    /// (<c>ppSessionEnumResult</c>, a SESSIONENUM array) at the requested level.
    /// </summary>
    /// <param name="enumHandle">The 20-byte ENUM_HANDLE returned by <c>RpcOpenEnum</c>; null = all-zero handle.</param>
    /// <param name="level">SESSIONENUM level (impacket uses 1).</param>
    public static byte[] EncodeGetEnumResult(byte[]? enumHandle = null, uint level = Level1)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(enumHandle ?? NullHandle); // ENUM_HANDLE hEnum (attributes + UUID)
        ndr.WriteUInt32(level);                            // Level (DWORD)
        return ndr.ToArray();
    }

    /// <summary>
    /// RpcCloseEnum request body (opnum 1, TermSrvEnumeration). Port of
    /// <c>RpcCloseEnum</c> (impacket/dcerpc/v5/tsts.py): struct = <c>phEnum</c> (ENUM_HANDLE).
    /// Closes the cursor opened by <c>RpcOpenEnum</c>.
    /// </summary>
    /// <param name="enumHandle">The 20-byte ENUM_HANDLE to close; null = all-zero handle.</param>
    public static byte[] EncodeCloseEnum(byte[]? enumHandle = null)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(enumHandle ?? NullHandle); // ENUM_HANDLE phEnum
        return ndr.ToArray();
    }

    /// <summary>
    /// RpcGetLoggedOnCount request body (opnum 15, TermSrvSession). Port of
    /// <c>hRpcGetLoggedOnCount</c> / <c>RpcGetLoggedOnCount</c> (impacket/dcerpc/v5/tsts.py):
    /// struct = <c>hBinding</c> (handle_t). The helper sets no fields, so the body is 20 zero bytes.
    /// The server replies with <c>pUserSessions</c> + <c>pDeviceSessions</c> counts.
    /// </summary>
    public static byte[] EncodeGetLoggedOnCount()
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(NullHandle); // handle_t hBinding -> 20 zero bytes
        return ndr.ToArray();
    }

    /// <summary>
    /// RpcGetSessionInformationEx request body (opnum 17, TermSrvSession). Port of
    /// <c>hRpcGetSessionInformationEx</c> / <c>RpcGetSessionInformationEx</c>
    /// (impacket/dcerpc/v5/tsts.py): struct = <c>SessionId</c> (LONG) + <c>Level</c> (DWORD). The
    /// impacket helper defaults Level=1. Returns the LSM_SESSIONINFO_EX for that session (state,
    /// flags, session/domain/user name, connect/disconnect/logon times).
    /// </summary>
    /// <param name="sessionId">The Terminal-Services session id to query (e.g. a session id from the enum).</param>
    /// <param name="level">LSM_SESSIONINFO_EX level (impacket helper default 1).</param>
    public static byte[] EncodeGetSessionInformationEx(int sessionId, uint level = Level1)
    {
        var ndr = new NdrWriter();
        ndr.WriteUInt32(unchecked((uint)sessionId)); // SessionId (LONG)
        ndr.WriteUInt32(level);                       // Level (DWORD)
        return ndr.ToArray();
    }
}

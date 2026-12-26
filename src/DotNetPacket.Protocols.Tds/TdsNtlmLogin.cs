using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Tds;

/// <summary>
/// The TDS integrated / Windows-authentication (NTLM) login glue for <c>mssqlclient.py</c> — a port of
/// the <c>useWindowsAuth=True</c> branch of impacket's <c>tds.MSSQL.login</c> (impacket/tds.py, the
/// <c>if useWindowsAuth is True</c> path around <c>TDS_INTEGRATED_SECURITY_ON</c>).
///
/// <para>Flow it implements (all byte-faithful to impacket):</para>
/// <list type="number">
///   <item>The client sends a LOGIN7 (<c>tds.TDS_LOGIN</c>) with <see cref="TdsOptionFlags2.IntegratedSecurityOn"/>
///   OR-ed into OptionFlags2, empty UserName/Password, and an NTLMSSP NEGOTIATE (Type 1) token in the
///   <c>SSPI</c> field (impacket: <c>login["SSPI"] = auth.getData()</c>). See <see cref="BuildLogin7"/>.</item>
///   <item>The server answers with a <c>TDS_SSPI_TOKEN</c> (0xED) whose body is the NTLMSSP CHALLENGE
///   (Type 2). impacket lifts it with <c>serverChallenge = tds["Data"][3:]</c> (strip the token byte +
///   2-byte length); see <see cref="ExtractChallenge"/>.</item>
///   <item>The client replies with a <see cref="TdsConstants.Sspi"/> packet (<c>TDS_SSPI = 17</c>) whose
///   body is the NTLMSSP AUTHENTICATE (Type 3) with its MIC over NEGOTIATE || CHALLENGE || AUTHENTICATE;
///   see <see cref="BuildSspiAuthenticate"/>.</item>
/// </list>
///
/// <para>The LOGIN7 offset/length framing is delegated to <see cref="TdsLogin7"/>, so it is byte-identical
/// to impacket's <c>TDS_LOGIN.getData()</c> for the same inputs, carrying this repo's realistic LOGIN7
/// defaults (TDS 7.4, stable per-machine ClientId — see <c>TdsLogin7.ForClient</c> / docs/WIRE_DIFF.md).
/// The NTLMSSP Type 1 / Type 3 tokens are produced by <c>NtlmClient</c> at the call site and passed in
/// here (<see cref="BuildLogin7"/> takes the Type 1 blob; <see cref="BuildSspiAuthenticate"/> takes a
/// delegate that turns the Type 2 challenge into a Type 3 token, e.g.
/// <c>ch =&gt; ntlm.CreateAuthenticate(ch, domain, user, password).Message</c>). Keeping the NTLM stack at
/// the call site mirrors how impacket's <c>login()</c> orchestrates <c>ntlm.getNTLMSSPType1/Type3</c> and
/// avoids a protocol-layer dependency from TDS onto NTLM. A real client targets the <c>MSSQLSvc</c> SPN,
/// which impacket passes to <c>getNTLMSSPType3</c> as <c>service="MSSQLSvc"</c>; see
/// <see cref="MssqlSpnService"/>. This is a realism port — no evasion, no invented divergence beyond the
/// ones <see cref="TdsLogin7"/> already documents.</para>
/// </summary>
public static class TdsNtlmLogin
{
    /// <summary>The SPN service class a SQL Server client targets — impacket's <c>service="MSSQLSvc"</c>.</summary>
    public const string MssqlSpnService = "MSSQLSvc";

    /// <summary>The server's SSPI response token type (impacket <c>TDS_SSPI_TOKEN = 0xED</c>).</summary>
    public const byte SspiToken = 0xED;

    /// <summary>
    /// Builds the LOGIN7 (<c>TDS_LOGIN</c>) for the Windows-auth path: <see cref="TdsOptionFlags2.IntegratedSecurityOn"/>
    /// set, empty UserName/Password, and <paramref name="negotiateType1"/> (an NTLMSSP NEGOTIATE / Type 1
    /// token, e.g. from <c>NtlmClient.CreateNegotiate()</c>) placed in the <c>SSPI</c> field. Mirrors
    /// impacket's <c>login(useWindowsAuth=True)</c> field assignments: HostName, AppName,
    /// CltIntName = AppName, ServerName, Database, and OptionFlags2 = INIT_LANG_FATAL | ODBC_ON |
    /// INTEGRATED_SECURITY_ON. The actual serialization (offset/length table, SSPI length rules) is
    /// <see cref="TdsLogin7.Build"/>, so the bytes match impacket's <c>TDS_LOGIN.getData()</c> exactly.
    /// </summary>
    public static TdsLogin7 BuildLogin7(
        string hostName, string appName, string serverName, string? database, byte[] negotiateType1)
    {
        ArgumentNullException.ThrowIfNull(negotiateType1);

        TdsLogin7 login = TdsLogin7.ForClient(hostName, appName, serverName, database);
        login.OptionFlags2 |= TdsOptionFlags2.IntegratedSecurityOn;
        login.UserName = string.Empty;   // empty for integrated auth: credentials ride in the NTLM exchange
        login.Password = string.Empty;
        login.Sspi = negotiateType1;
        return login;
    }

    /// <summary>
    /// Lifts the NTLMSSP CHALLENGE (Type 2) out of the server's SSPI reply payload — the body of a
    /// recvTDS() whose first bytes are the <see cref="SspiToken"/> (0xED) and a little-endian USHORT
    /// length. Equivalent to impacket's <c>serverChallenge = tds["Data"][3:]</c>, but it reads and honours
    /// the declared token length rather than blindly slicing. Returns the embedded NTLMSSP token bytes.
    /// </summary>
    public static byte[] ExtractChallenge(byte[] serverReplyData)
    {
        ArgumentNullException.ThrowIfNull(serverReplyData);
        if (serverReplyData.Length < 3 || serverReplyData[0] != SspiToken)
        {
            // Some servers hand back the raw NTLMSSP token with no TDS token wrapper; pass it through.
            return serverReplyData;
        }

        var reader = new ByteReader(serverReplyData, ByteOrder.Little);
        reader.ReadByte();                 // TDS_SSPI_TOKEN (0xED)
        int length = reader.ReadUInt16();  // token length (USHORT, LE)
        int available = serverReplyData.Length - 3;
        if (length <= 0 || length > available)
        {
            length = available;            // tolerate a short/zero length by taking the rest
        }

        return reader.ReadBytes(length);
    }

    /// <summary>
    /// Builds the body of the follow-up <see cref="TdsConstants.Sspi"/> message (the NTLMSSP AUTHENTICATE /
    /// Type 3) from the server's SSPI reply. It first extracts the Type 2 challenge
    /// (<see cref="ExtractChallenge"/>), then hands it to <paramref name="authenticateFromChallenge"/>,
    /// which turns the challenge into a Type 3 token — reuse <c>NtlmClient</c> here, e.g.
    /// <c>ch =&gt; ntlm.CreateAuthenticate(ch, domain, user, password).Message</c> (set
    /// <c>ntlm.TargetSpnService = <see cref="MssqlSpnService"/></c> first, as impacket passes
    /// <c>service="MSSQLSvc"</c>). The returned bytes are the raw NTLMSSP token; impacket sends them
    /// verbatim as the TDS_SSPI packet body (<c>sendTDS(TDS_SSPI, type3.getData())</c>).
    /// </summary>
    public static byte[] BuildSspiAuthenticate(byte[] serverReplyData, Func<byte[], byte[]> authenticateFromChallenge)
    {
        ArgumentNullException.ThrowIfNull(authenticateFromChallenge);
        byte[] challenge = ExtractChallenge(serverReplyData);
        return authenticateFromChallenge(challenge);
    }
}

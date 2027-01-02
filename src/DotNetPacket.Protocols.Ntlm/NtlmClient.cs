using System.Security.Cryptography;
using System.Text;
using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Ntlm;

/// <summary>Result of building an AUTHENTICATE message: the bytes and the exported session key.</summary>
public readonly record struct NtlmAuthResult(byte[] Message, byte[] SessionKey);

/// <summary>
/// Drives the client side of an NTLMv2 exchange: builds the NEGOTIATE (Type 1),
/// consumes the CHALLENGE (Type 2), and builds the AUTHENTICATE (Type 3) the way a
/// modern Windows client does — a Windows-like flag set, a NEGOTIATE_VERSION block,
/// NTLMv2 responses with the server's target info echoed back, key exchange, and
/// the message integrity code (MIC). See <c>docs/REALISM.md</c>.
/// </summary>
public sealed class NtlmClient
{
    /// <summary>Windows 11 24H2 (build 26100) version block for the NEGOTIATE_VERSION field.</summary>
    public static readonly byte[] Windows10Version = { 0x0A, 0x00, 0xF4, 0x65, 0x00, 0x00, 0x00, 0x0F };

    // Offset of the 16-byte MIC in the AUTHENTICATE message (after 6 field descriptors,
    // flags and the version block): 8 + 4 + 8*6 + 4 + 8 = 72.
    private const int Type3MicOffset = 72;
    private const int Type3FixedLength = 88; // through the MIC

    public NtlmNegotiateFlags Flags { get; set; } =
        NtlmNegotiateFlags.NegotiateUnicode |
        NtlmNegotiateFlags.RequestTarget |
        NtlmNegotiateFlags.NegotiateSign |
        NtlmNegotiateFlags.NegotiateLmKey |
        NtlmNegotiateFlags.NegotiateNtlm |
        NtlmNegotiateFlags.NegotiateAlwaysSign |
        NtlmNegotiateFlags.NegotiateExtendedSessionSecurity |
        NtlmNegotiateFlags.NegotiateVersion |
        NtlmNegotiateFlags.Negotiate128 |
        NtlmNegotiateFlags.Negotiate56;

    /// <summary>
    /// The workstation name sent in the AUTHENTICATE (Type 3). Defaults to a Windows-shaped NetBIOS
    /// name (see <see cref="NetbiosWorkstationName"/>) rather than the raw host name: impacket leaves
    /// this field empty by default, and our previous default (<c>Environment.MachineName</c>) leaked the
    /// .NET/Linux host name verbatim — a tool/platform tell. A real Windows client sends its uppercase
    /// NetBIOS computer name here.
    /// </summary>
    public string Workstation { get; set; } = NetbiosWorkstationName();

    /// <summary>
    /// Derives a NetBIOS-legal workstation name from the local host name the way a Windows machine's
    /// name appears on the wire: take the first DNS label, keep only NetBIOS-legal characters
    /// (<c>A–Z 0–9 - _</c>), uppercase it, and cap it at the 15-character NetBIOS limit. Falls back to
    /// <c>WORKSTATION</c> when nothing usable remains. Stable per machine (it is the machine's own name),
    /// consistent with the stable SMB2 ClientGuid.
    /// </summary>
    public static string NetbiosWorkstationName() => NetbiosWorkstationName(Environment.MachineName);

    /// <summary>Shapes an arbitrary host name into a NetBIOS-legal workstation name (see the overload).</summary>
    public static string NetbiosWorkstationName(string host)
    {
        int dot = host.IndexOf('.');
        if (dot >= 0)
        {
            host = host[..dot];
        }

        var sb = new StringBuilder(15);
        foreach (char c in host.ToUpperInvariant())
        {
            if (sb.Length == 15)
            {
                break;
            }

            if (c is (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '-' or '_')
            {
                sb.Append(c);
            }
        }

        return sb.Length > 0 ? sb.ToString() : "WORKSTATION";
    }

    /// <summary>
    /// Enables NTLMSSP key exchange: the client picks a random exported session key,
    /// sends it RC4-wrapped under the NTLMv2 key-exchange key, and adds NEGOTIATE_SEAL.
    /// This is what a Windows client does for DCERPC sign/seal; leave it off for the
    /// SMB/SPNEGO path, whose MIC stays deterministic without it.
    /// </summary>
    public bool KeyExchange { get; set; }

    /// <summary>
    /// Whether to include an NTLM message-integrity code (MIC) in the AUTHENTICATE and
    /// signal it via MsvAvFlags. The SMB/SPNEGO path needs it; the DCERPC sign/seal path
    /// (like impacket) omits it, so the server does not expect a MIC over the raw tokens.
    /// </summary>
    public bool IncludeMic { get; set; } = true;

    /// <summary>
    /// Whether to add an MsvAvTargetName (0x0009) pair to the NTLMv2 response's target info — the
    /// SPN of the server the client is authenticating to (e.g. <c>cifs/dc.lab.local</c>), built from
    /// <see cref="TargetSpnService"/> and the server's DNS computer name echoed in the CHALLENGE. A
    /// real Windows client (and impacket) always sends it; DotNetPacket previously omitted it, which
    /// was itself a tell and could trip SPN target-name validation. On for the authenticated path.
    /// </summary>
    public bool IncludeTargetName { get; set; } = true;

    /// <summary>The service part of the MsvAvTargetName SPN (default <c>cifs</c> for SMB).</summary>
    public string TargetSpnService { get; set; } = "cifs";

    /// <summary>
    /// Whether to add an MsvAvChannelBindings (0x000A) pair to the NTLMv2 response's target info.
    /// A real Windows client's NTLM SSPI <b>always</b> emits this pair; on a non-TLS channel (plain
    /// SMB/RPC) the value is the documented all-zero 16-byte token ([MS-NLMP] 2.2.2.1: an all-zero
    /// hash signals the absence of channel bindings). impacket omits the pair entirely unless a
    /// caller passes an explicit binding value (its EPA relay paths), so emitting the all-zero pair is
    /// both a match to Windows and a divergence from the Python tool. The SMB/SPNEGO login path
    /// (<c>Smb2Client</c>) turns it on; it is left off by default so the DCERPC sign/seal, LDAP and
    /// relay paths keep their established (impacket-mirroring) blobs until each is validated. The
    /// <see cref="ChannelBindingToken"/> can be overridden for a real TLS binding.
    /// </summary>
    public bool IncludeChannelBindings { get; set; }

    /// <summary>
    /// The 16-byte MsvAvChannelBindings value. All zeros (the default) is what Windows sends over a
    /// non-TLS channel; a GSS channel-bindings MD5 hash would be supplied for a TLS-bound connection.
    /// </summary>
    public byte[] ChannelBindingToken { get; set; } = new byte[16];

    /// <summary>
    /// Process-wide pass-the-hash override. When set to a 16-byte NT hash, every
    /// <see cref="CreateAuthenticate"/> derives NTOWFv2 from this hash instead of the supplied
    /// password (which is then ignored) — impacket's <c>-hashes LMHASH:NTHASH</c> behaviour. Set once
    /// from the CLI's <c>-hashes</c> option; null means ordinary password auth.
    /// </summary>
    public static byte[]? NtHashOverride { get; set; }

    private byte[] _negotiateMessage = Array.Empty<byte>();

    /// <summary>Builds the NTLMSSP NEGOTIATE (Type 1) message and remembers it for the MIC.</summary>
    public byte[] CreateNegotiate()
    {
        if (KeyExchange)
        {
            Flags |= NtlmNegotiateFlags.NegotiateSeal | NtlmNegotiateFlags.NegotiateKeyExchange;
        }

        // NEGOTIATE_OEM (0x2) on the Type 1 only: a real Windows SSPI client advertises BOTH charset
        // capabilities it supports — UNICODE and OEM — in the NEGOTIATE (the MS-NLMP 4.2.1 worked
        // NEGOTIATE example carries NTLMSSP_NEGOTIATE_OEM). impacket's Type 1 sets UNICODE only (ntlm.py
        // NTLMAuthNegotiate flags), so offering OEM here diverges from impacket toward Windows. It is a
        // capability advertisement only: once the server selects UNICODE (which Samba/AD and Windows
        // always do), OEM is ignored, so auth/signing are unaffected. We add it to the Type 1 flag word
        // alone — not the persistent Flags used for the Type 3 AUTHENTICATE, whose negotiated flag word
        // keeps the agreed UNICODE-only charset. The MIC over the remembered NEGOTIATE covers these bytes.
        NtlmNegotiateFlags type1Flags = Flags | NtlmNegotiateFlags.NegotiateOem;

        var writer = new ByteWriter(ByteOrder.Little);
        writer.WriteBytes(Ntlm.Signature);
        writer.WriteUInt32(Ntlm.NegotiateMessage);
        writer.WriteUInt32((uint)type1Flags);
        WriteField(writer, 0, 40); // DomainName (empty)
        WriteField(writer, 0, 40); // Workstation (empty)
        writer.WriteBytes(Windows10Version);
        _negotiateMessage = writer.ToArray();
        return _negotiateMessage;
    }

    /// <summary>
    /// Parses the CHALLENGE and builds the AUTHENTICATE (Type 3). Call
    /// <see cref="CreateNegotiate"/> first so the MIC covers the whole exchange.
    /// </summary>
    public NtlmAuthResult CreateAuthenticate(byte[] challengeMessage, string domain, string user, string password)
    {
        NtlmChallenge challenge = NtlmChallenge.Parse(challengeMessage);

        // Negotiate Type 3 flags: the server's CHALLENGE drives TARGET_INFO, and LM_KEY
        // (advertised in the Type 1 for compatibility) is dropped once extended session
        // security is in play — matching real Windows 11 Type 3 flag sets.
        Flags |= NtlmNegotiateFlags.NegotiateTargetInfo;
        Flags &= ~NtlmNegotiateFlags.NegotiateLmKey;

        byte[] clientChallenge = RandomNumberGenerator.GetBytes(8);
        AvPairs targetInfo = AvPairs.Parse(challenge.TargetInfo);
        byte[] timestamp = targetInfo.Get(NtlmAvId.Timestamp) ?? NtlmCrypto.FileTime(DateTime.UtcNow);

        // Signal that a MIC is present (MsvAvFlags bit 0x2), like a real client.
        if (IncludeMic)
        {
            byte[] existingFlags = targetInfo.Get(NtlmAvId.Flags) ?? new byte[4];
            uint avFlags = BitConverter.ToUInt32(existingFlags, 0) | 0x00000002;
            targetInfo.Set(NtlmAvId.Flags, BitConverter.GetBytes(avFlags));
        }

        // Add the all-zero MsvAvChannelBindings (0x000A) a real Windows client's NTLM SSPI always
        // sends on a non-TLS channel ([MS-NLMP] 2.2.2.1); impacket sends none on plain SMB. 16 bytes.
        if (IncludeChannelBindings)
        {
            byte[] cbt = ChannelBindingToken.Length == 16 ? ChannelBindingToken : new byte[16];
            targetInfo.Set(NtlmAvId.ChannelBindings, cbt);
        }

        // Add the SPN target name a real client sends (MsvAvTargetName = "cifs/<server-dns-name>",
        // UTF-16LE), built from the DNS computer name the server echoed in its CHALLENGE — exactly
        // as impacket and Windows do. Supports server SPN target-name validation.
        if (IncludeTargetName && targetInfo.Get(NtlmAvId.DnsComputerName) is { } dnsName)
        {
            byte[] prefix = System.Text.Encoding.Unicode.GetBytes($"{TargetSpnService}/");
            var spn = new byte[prefix.Length + dnsName.Length];
            Buffer.BlockCopy(prefix, 0, spn, 0, prefix.Length);
            Buffer.BlockCopy(dnsName, 0, spn, prefix.Length, dnsName.Length);
            targetInfo.Set(NtlmAvId.TargetName, spn);
        }

        byte[] targetInfoBytes = targetInfo.ToArray();

        byte[] ntowf = NtHashOverride is { } ptHash
            ? NtlmCrypto.NtowfV2FromNtHash(ptHash, user, domain)
            : NtlmCrypto.NtowfV2(password, user, domain);
        NtlmCrypto.NtlmV2Response v2 = NtlmCrypto.ComputeV2(
            ntowf, challenge.ServerChallenge, clientChallenge, timestamp, targetInfoBytes);

        // Without key exchange the exported session key is the NTLMv2 base key and the
        // encrypted-key field is empty — this keeps the SPNEGO mechListMIC deterministic.
        // With key exchange (the DCERPC sign/seal path) the client picks a random
        // exported session key and ships it RC4-wrapped under the key-exchange key
        // (= the NTLMv2 session base key); the MIC and GSS keys then derive from it.
        byte[] exportedSessionKey;
        byte[] encryptedSessionKey;
        if (KeyExchange)
        {
            exportedSessionKey = RandomNumberGenerator.GetBytes(16);
            encryptedSessionKey = NtlmCrypto.Rc4(v2.SessionBaseKey, exportedSessionKey);
        }
        else
        {
            exportedSessionKey = v2.SessionBaseKey;
            encryptedSessionKey = Array.Empty<byte>();
        }

        byte[] authenticate = BuildType3(
            v2.LmChallengeResponse, v2.NtChallengeResponse, domain, user, Workstation, encryptedSessionKey);

        // MIC = HMAC-MD5(exportedSessionKey, NEGOTIATE || CHALLENGE || AUTHENTICATE[mic=0]).
        if (IncludeMic)
        {
            byte[] mic = NtlmCrypto.HmacMd5(
                exportedSessionKey,
                Concat(_negotiateMessage, challenge.Raw, authenticate));
            Array.Copy(mic, 0, authenticate, Type3MicOffset, 16);
        }

        return new NtlmAuthResult(authenticate, exportedSessionKey);
    }

    /// <summary>
    /// Builds an anonymous NTLM AUTHENTICATE (Type 3) with an empty NT response (and a single-NUL
    /// LM response) — the shape a credential-less probe sends, e.g. CheckLDAPStatus's signing
    /// check. No NTLMv2 is computed. A server evaluates its signing policy on this bind before it
    /// would validate credentials, so a signing-required DC answers with strongerAuthRequired
    /// rather than invalidCredentials. SEAL + KEY_EXCH are negotiated to match a real client's
    /// GSS-SPNEGO bind; the 16-byte MIC field is left zero (the policy check precedes MIC
    /// validation).
    /// </summary>
    public byte[] CreateAnonymousAuthenticate(string domain)
    {
        Flags |= NtlmNegotiateFlags.NegotiateSeal | NtlmNegotiateFlags.NegotiateKeyExchange;
        byte[] lm = new byte[1];                             // single NUL (impacket's anonymous LM)
        byte[] nt = Array.Empty<byte>();                     // empty NT response = anonymous
        byte[] sessionKey = RandomNumberGenerator.GetBytes(16);
        return BuildType3(lm, nt, domain, string.Empty, string.Empty, sessionKey);
    }

    /// <summary>
    /// Builds a true anonymous (null-session) NTLM AUTHENTICATE (Type 3), per MS-NLMP
    /// 3.2.5.1.2: an empty NT response, a single-NUL LM response (Z(1)), the
    /// NEGOTIATE_ANONYMOUS flag, and no exchanged session key. No NTLMv2 is computed. This is
    /// what a Windows client sends for an anonymous SMB bind; a server that allows null
    /// sessions answers SUCCESS, one that forbids them LOGON_FAILURE. Used by DumpNTLMInfo's
    /// null-session test. Unlike <see cref="CreateAnonymousAuthenticate"/> (the GSS sign/seal
    /// probe), it negotiates neither SEAL nor key exchange, so it is a plain anonymous bind.
    /// </summary>
    public byte[] CreateNullSessionAuthenticate()
    {
        Flags |= NtlmNegotiateFlags.NegotiateAnonymous;
        byte[] lm = new byte[1];                             // Z(1): single NUL
        byte[] nt = Array.Empty<byte>();                     // empty NT response = anonymous
        return BuildType3(lm, nt, string.Empty, string.Empty, Workstation, Array.Empty<byte>());
    }

    private byte[] BuildType3(byte[] lm, byte[] nt, string domain, string user, string workstation, byte[] sessionKey)
    {
        byte[] domainBytes = Encoding.Unicode.GetBytes(domain);
        byte[] userBytes = Encoding.Unicode.GetBytes(user);
        byte[] workstationBytes = Encoding.Unicode.GetBytes(workstation);

        int offset = Type3FixedLength;
        int lmOffset = offset; offset += lm.Length;
        int ntOffset = offset; offset += nt.Length;
        int domainOffset = offset; offset += domainBytes.Length;
        int userOffset = offset; offset += userBytes.Length;
        int wsOffset = offset; offset += workstationBytes.Length;
        int keyOffset = offset;

        var writer = new ByteWriter(ByteOrder.Little);
        writer.WriteBytes(Ntlm.Signature);
        writer.WriteUInt32(Ntlm.AuthenticateMessage);
        WriteField(writer, lm.Length, lmOffset);
        WriteField(writer, nt.Length, ntOffset);
        WriteField(writer, domainBytes.Length, domainOffset);
        WriteField(writer, userBytes.Length, userOffset);
        WriteField(writer, workstationBytes.Length, wsOffset);
        WriteField(writer, sessionKey.Length, keyOffset);
        writer.WriteUInt32((uint)Flags);
        writer.WriteBytes(Windows10Version);
        writer.WriteBytes(new byte[16]); // MIC placeholder (patched by the caller)

        writer.WriteBytes(lm);
        writer.WriteBytes(nt);
        writer.WriteBytes(domainBytes);
        writer.WriteBytes(userBytes);
        writer.WriteBytes(workstationBytes);
        writer.WriteBytes(sessionKey);

        return writer.ToArray();
    }

    private static void WriteField(ByteWriter writer, int length, int offset)
    {
        writer.WriteUInt16((ushort)length); // Len
        writer.WriteUInt16((ushort)length); // MaxLen
        writer.WriteUInt32((uint)offset);   // BufferOffset
    }

    private static byte[] Concat(params byte[][] parts)
    {
        int total = 0;
        foreach (byte[] part in parts)
        {
            total += part.Length;
        }

        var result = new byte[total];
        int position = 0;
        foreach (byte[] part in parts)
        {
            Array.Copy(part, 0, result, position, part.Length);
            position += part.Length;
        }

        return result;
    }
}

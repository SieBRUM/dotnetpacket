using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DotNetPacket.Core.Diagnostics;
using DotNetPacket.Protocols.Ntlm;

namespace DotNetPacket.Protocols.Ldap;

/// <summary>Parsed LDAP BindResponse (RFC 4511 4.2.2): result code, diagnostic, and optional server SASL creds.</summary>
public sealed record LdapBindResponse(int ResultCode, string DiagnosticMessage, byte[] ServerSaslCreds)
{
    public bool Success => ResultCode == LdapResultCode.Success;
    public bool SaslInProgress => ResultCode == LdapResultCode.SaslBindInProgress;
    public bool StrongerAuthRequired => ResultCode == LdapResultCode.StrongerAuthRequired;
}

/// <summary>
/// Minimal LDAP (RFC 4511) client over TCP — the bind path only. Port of the parts of
/// impacket's <c>impacket.ldap.ldap.LDAPConnection</c> used by <c>CheckLDAPStatus.py</c>:
/// a GSS-SPNEGO (NTLM) SASL bind, used to probe whether a DC requires LDAP signing.
/// LDAP PDUs are BER-encoded LDAPMessage structures framed directly on the TCP stream
/// (no extra length prefix). Reuses the existing NTLM / SPNEGO stack for the SASL creds.
/// </summary>
public sealed class LdapConnection : IDisposable
{
    private static readonly Asn1Tag BindRequestTag = new(TagClass.Application, 0, isConstructed: true);
    private static readonly Asn1Tag BindResponseTag = new(TagClass.Application, 1, isConstructed: true);
    private static readonly Asn1Tag SaslCredentialsTag = new(TagClass.ContextSpecific, 3, isConstructed: true);
    private static readonly Asn1Tag SimplePasswordTag = new(TagClass.ContextSpecific, 0, isConstructed: false);
    private static readonly Asn1Tag ServerSaslCredsTag = new(TagClass.ContextSpecific, 7, isConstructed: false);
    private static readonly Asn1Tag SearchRequestTag = new(TagClass.Application, 3, isConstructed: true);
    private static readonly Asn1Tag SearchResultEntryTag = new(TagClass.Application, 4, isConstructed: true);
    private static readonly Asn1Tag SearchResultDoneTag = new(TagClass.Application, 5, isConstructed: true);
    private static readonly Asn1Tag SearchResultReferenceTag = new(TagClass.Application, 19, isConstructed: true);
    private static readonly Asn1Tag ModifyRequestTag = new(TagClass.Application, 6, isConstructed: true);
    private static readonly Asn1Tag AddRequestTag = new(TagClass.Application, 8, isConstructed: true);
    private static readonly Asn1Tag DelRequestTag = new(TagClass.Application, 10, isConstructed: false);
    private static readonly Asn1Tag ControlsTag = new(TagClass.ContextSpecific, 0, isConstructed: true);
    private static readonly Asn1Tag ExtendedRequestTag = new(TagClass.Application, 23, isConstructed: true);
    private static readonly Asn1Tag ExtendedResponseTag = new(TagClass.Application, 24, isConstructed: true);
    private static readonly Asn1Tag ExtRequestNameTag = new(TagClass.ContextSpecific, 0, isConstructed: false);
    private static readonly Asn1Tag ExtResponseValueTag = new(TagClass.ContextSpecific, 11, isConstructed: false);

    /// <summary>The RFC 4532 "Who am I?" extended-operation request OID.</summary>
    public const string WhoAmIOid = "1.3.6.1.4.1.4203.1.11.3";

    /// <summary>LDAP_SERVER_SD_FLAGS_OID (MS-ADTS): scope a security-descriptor read/write to given SD parts.</summary>
    public const string SdFlagsControlOid = "1.2.840.113556.1.4.801";

    /// <summary>
    /// LDAP_PAGED_RESULT_OID_STRING (RFC 2696 / MS-ADTS): simple paged results. Active Directory caps an
    /// unpaged search at MaxPageSize (1000 by default) and silently drops the rest, so enumerations must
    /// page or they return a truncated set. impacket pages every enumeration with this control (criticality
    /// TRUE); so does <see cref="Search"/> when given a non-zero <c>pageSize</c>.
    /// </summary>
    public const string PagedResultsControlOid = "1.2.840.113556.1.4.319";

    /// <summary>SD flags (LDAP_SERVER_SD_FLAGS): which parts of the security descriptor a request touches.</summary>
    public const int SdFlagsOwner = 0x01;
    public const int SdFlagsGroup = 0x02;
    public const int SdFlagsDacl = 0x04;
    public const int SdFlagsSacl = 0x08;

    private const string GssSpnego = "GSS-SPNEGO";

    private readonly TcpClient _tcp;
    private readonly Stream _stream;
    private int _messageId;
    private ILdapSealer? _sealer;

    /// <summary>True when this connection runs over TLS (LDAPS). TLS already provides confidentiality, so
    /// a sealed SASL layer is not stacked on top of it.</summary>
    public bool IsTls { get; private set; }

    /// <summary>Negotiated TLS protocol (e.g. <c>Tls13</c>) — populated for an LDAPS connection.</summary>
    public string TlsProtocol { get; private set; } = string.Empty;

    /// <summary>Negotiated TLS cipher suite (e.g. <c>TLS_AES_256_GCM_SHA384</c>) — LDAPS only.</summary>
    public string TlsCipher { get; private set; } = string.Empty;

    /// <summary>The server certificate subject / issuer presented during the LDAPS handshake.</summary>
    public string ServerCertSubject { get; private set; } = string.Empty;

    public string ServerCertIssuer { get; private set; } = string.Empty;

    private LdapConnection(TcpClient tcp, Stream stream)
    {
        _tcp = tcp;
        _stream = stream;
    }

    /// <summary>
    /// Enables SASL sign-and-seal on this connection after a successful Kerberos (GSS-SPNEGO) bind:
    /// every subsequent LDAP PDU is wrapped/unwrapped by <paramref name="sealer"/> and framed with a
    /// 4-byte big-endian length, as the DC requires when it negotiates integrity/confidentiality.
    /// </summary>
    public void EnableSealing(ILdapSealer sealer) => _sealer = sealer;

    // Writes one encoded LDAPMessage, sealing + length-framing it when sealing is active.
    private void SendRaw(byte[] message)
    {
        PacketTrace.Sent("ldap", message);
        if (_sealer is null)
        {
            _stream.Write(message);
            return;
        }

        byte[] wrapped = _sealer.Wrap(message);
        var framed = new byte[4 + wrapped.Length];
        BinaryPrimitives.WriteUInt32BigEndian(framed, (uint)wrapped.Length);
        Buffer.BlockCopy(wrapped, 0, framed, 4, wrapped.Length);
        _stream.Write(framed);
    }

    /// <summary>Opens a plaintext LDAP connection to <paramref name="host"/>:<paramref name="port"/> (default 389).</summary>
    public static LdapConnection Connect(string host, int port = 389)
    {
        TcpClient tcp = DotNetPacket.Core.Net.ProxyConnector.Connect(host, port);
        return new LdapConnection(tcp, tcp.GetStream());
    }

    /// <summary>
    /// Opens an LDAPS connection: TCP to <paramref name="host"/>:<paramref name="port"/> (default 636)
    /// wrapped in TLS. The server certificate is intentionally <b>not</b> validated — AD DCs commonly
    /// present a self-signed / internal-CA certificate, and ldap3/impacket do not validate by default.
    /// TLS supplies confidentiality and the protected channel that satisfies a DC's "require strong auth"
    /// / LDAP-signing policy, so a <see cref="SimpleBind"/> is accepted where plaintext 389 would be
    /// refused with <c>strongerAuthRequired</c>.
    /// </summary>
    /// <param name="sniHost">TLS SNI / target host name for the handshake; defaults to <paramref name="host"/>.</param>
    public static LdapConnection ConnectTls(string host, int port = 636, string? sniHost = null)
    {
        TcpClient tcp = DotNetPacket.Core.Net.ProxyConnector.Connect(host, port);
        var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false,
            userCertificateValidationCallback: (_, _, _, _) => true);
        ssl.AuthenticateAsClient(sniHost ?? host);

        var conn = new LdapConnection(tcp, ssl)
        {
            IsTls = true,
            TlsProtocol = ssl.SslProtocol.ToString(),
            TlsCipher = ssl.NegotiatedCipherSuite.ToString(),
        };

        if (ssl.RemoteCertificate is { } cert)
        {
            using var parsed = new X509Certificate2(cert);
            conn.ServerCertSubject = parsed.Subject;
            conn.ServerCertIssuer = parsed.Issuer;
        }

        return conn;
    }

    /// <summary>
    /// Relay target side (ntlmrelayx ldapattack): sends the victim's NTLM NEGOTIATE (Type 1) to the
    /// DC's LDAP as the first leg of a GSS-SPNEGO SASL bind and returns the DC's CHALLENGE (Type 2).
    /// The bind is deliberately unsigned (the relay holds no session key), which is exactly what LDAP
    /// signing / channel binding is meant to reject.
    /// </summary>
    public byte[] RelayBindChallenge(byte[] victimType1)
    {
        LdapBindResponse first = SaslBind(GssSpnego, Spnego.WrapInitialToken(victimType1));
        if (!first.SaslInProgress)
        {
            throw new InvalidOperationException(
                $"DC did not continue the SASL bind (result {first.ResultCode}: {first.DiagnosticMessage}).");
        }

        return Spnego.ExtractResponseToken(first.ServerSaslCreds); // the DC's Type 2
    }

    /// <summary>
    /// Relay target side (ntlmrelayx ldapattack): forwards the victim's NTLM AUTHENTICATE (Type 3) and
    /// optional mechListMIC to the DC's LDAP as the second SASL-bind leg, and returns the LDAP result
    /// code (0 = bind succeeded, i.e. the relay is now authenticated as the victim).
    /// </summary>
    public int RelayBindAuthenticate(byte[] victimType3, byte[]? mechListMic)
    {
        LdapBindResponse final = SaslBind(GssSpnego, Spnego.WrapResponseToken(victimType3, mechListMic));
        return final.ResultCode;
    }

    /// <summary>
    /// Runs the <c>CheckLDAPStatus</c> signing probe: an unsigned GSS-SPNEGO NTLM bind.
    /// If the DC requires LDAP signing it answers the final bind with
    /// <c>strongerAuthRequired</c> (result 8); otherwise the bind proceeds past it. The probe
    /// needs no valid credentials — the server enforces signing before it checks the password —
    /// so (like impacket) it binds with an empty user/password.
    /// </summary>
    public LdapBindResponse NtlmSigningProbe(string domain)
    {
        // Match impacket's GSS-SPNEGO signing probe: negotiate SEAL + KEY_EXCH (flags 0xe2888235)
        // and send an ANONYMOUS NTLM AUTHENTICATE (empty NT response). A signing-required DC
        // answers that bind with strongerAuthRequired before it would validate any credentials.
        var ntlm = new NtlmClient { KeyExchange = true };
        byte[] negotiate = ntlm.CreateNegotiate();                    // NTLM Type 1
        LdapBindResponse first = SaslBind(GssSpnego, Spnego.WrapInitialToken(negotiate));
        if (!first.SaslInProgress)
        {
            return first; // server refused the first leg outright
        }

        Spnego.ExtractResponseToken(first.ServerSaslCreds);           // NTLM Type 2 (challenge, unused for anon)
        byte[] authenticate = ntlm.CreateAnonymousAuthenticate(domain); // anonymous NTLM Type 3
        return SaslBind(GssSpnego, Spnego.WrapResponseToken(authenticate)); // NTLM Type 3
    }

    /// <summary>
    /// Performs a credentialed GSS-SPNEGO (NTLMSSP) sign-and-seal bind — the authentication a modern
    /// Windows LDAP client, and impacket's <c>LDAPConnection</c> with its default <c>signing=True</c>,
    /// use on a plaintext (389) connection in place of a cleartext simple bind. Three legs:
    /// NEGOTIATE (Type 1, signing/seal flags) → the DC's CHALLENGE (Type 2) → AUTHENTICATE (Type 3,
    /// NTLMv2 + MIC + key exchange) carrying the SPNEGO <c>mechListMIC</c>. On success, when
    /// <paramref name="seal"/> is set, SASL sign-and-seal is enabled so every subsequent PDU is
    /// wrapped (see <see cref="NtlmLdapSealer"/>) — the DC's LDAP-signing / sealing policy is then
    /// satisfied, where a plaintext simple bind on 389 would be refused with <c>strongerAuthRequired</c>.
    /// </summary>
    /// <param name="spnService">MsvAvTargetName SPN service prefix (default <c>ldap</c>); the client
    /// completes it with the DNS computer name the DC echoes in its CHALLENGE.</param>
    public LdapBindResponse NtlmBind(string user, string password, string domain, string spnService = "ldap", bool seal = true)
    {
        var ntlm = new NtlmClient
        {
            KeyExchange = true,                 // NEGOTIATE_SEAL + KEY_EXCH: a random exported session key
            IncludeChannelBindings = !IsTls,    // Windows sends the all-zero channel-bindings pair off-TLS
            TargetSpnService = spnService,      // MsvAvTargetName = "ldap/<server-dns-name>"
        };

        byte[] negotiate = ntlm.CreateNegotiate();                       // NTLM Type 1
        LdapBindResponse first = SaslBind(GssSpnego, Spnego.WrapInitialToken(negotiate));
        if (!first.SaslInProgress)
        {
            return first; // server refused the first leg (or answered outright)
        }

        byte[] type2 = Spnego.ExtractResponseToken(first.ServerSaslCreds); // NTLM Type 2 (challenge)
        NtlmAuthResult auth = ntlm.CreateAuthenticate(type2, domain, user, password); // NTLM Type 3

        // The final SASL token carries a sealed mechListMIC (computed at sequence 0, which also arms the
        // sealer for sequence 1 onward). The bind legs themselves ride unsealed; sealing is switched on
        // only after the bind succeeds, so the first wrapped PDU is the first post-bind operation.
        byte[]? mechListMic = null;
        NtlmLdapSealer? sealer = null;
        if (seal)
        {
            sealer = new NtlmLdapSealer(auth.SessionKey);
            mechListMic = sealer.SignMechListMic(Spnego.NtlmMechListDer);
        }

        LdapBindResponse final = SaslBind(GssSpnego, Spnego.WrapResponseToken(auth.Message, mechListMic));
        if (final.Success && sealer is not null)
        {
            EnableSealing(sealer);
        }

        return final;
    }

    /// <summary>
    /// Performs an LDAP simple bind (RFC 4511 4.2): name (a DN or UPN) + password in the
    /// <c>simple [0]</c> CHOICE. The password crosses the wire in cleartext, so a real
    /// deployment does this only under TLS; the lab allows it on plaintext 389 for validation
    /// (see docs). Returns the parsed BindResponse (ResultCode 0 = success).
    /// </summary>
    public LdapBindResponse SimpleBind(string name, string password)
    {
        int id = ++_messageId;
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())                       // LDAPMessage
        {
            writer.WriteInteger(id);                         // messageID
            using (writer.PushSequence(BindRequestTag))     // BindRequest [APPLICATION 0]
            {
                writer.WriteInteger(3);                      // version
                writer.WriteOctetString(Encoding.UTF8.GetBytes(name)); // name (LDAPDN / UPN)
                writer.WriteOctetString(Encoding.UTF8.GetBytes(password), SimplePasswordTag); // simple [0]
            }
        }

        SendRaw(writer.Encode());
        return ParseBindResponse(ReadMessage());
    }

    /// <summary>
    /// LDAP AddRequest (RFC 4511 4.7): create <paramref name="dn"/> with <paramref name="attributes"/>
    /// (each a type plus one or more raw values). Returns the LDAPResult.
    /// </summary>
    public LdapResult Add(string dn, IReadOnlyList<(string Type, IReadOnlyList<byte[]> Values)> attributes)
    {
        SendRaw(EncodeAddRequest(++_messageId, dn, attributes));
        return ParseLdapResult(ReadMessage(), new Asn1Tag(TagClass.Application, 9, isConstructed: true)); // AddResponse
    }

    /// <summary>LDAP DelRequest (RFC 4511 4.8): delete <paramref name="dn"/>. Returns the LDAPResult.</summary>
    public LdapResult Delete(string dn)
    {
        int id = ++_messageId;
        var w = new AsnWriter(AsnEncodingRules.BER);
        using (w.PushSequence())
        {
            w.WriteInteger(id);
            w.WriteOctetString(Encoding.UTF8.GetBytes(dn), DelRequestTag); // DelRequest [APPLICATION 10] primitive
        }

        SendRaw(w.Encode());
        return ParseLdapResult(ReadMessage(), new Asn1Tag(TagClass.Application, 11, isConstructed: true)); // DelResponse
    }

    /// <summary>
    /// LDAP "Who am I?" extended operation (RFC 4532): returns the authorization identity the server
    /// has associated with this bound connection — e.g. <c>u:LAB\Administrator</c> — the LDAP analogue
    /// of <c>rpc-whoami</c>. Mirrors impacket's <c>ldap3</c> extend.standard.who_am_i. The request value
    /// is absent; the authzId comes back in the ExtendedResponse responseValue [11].
    /// </summary>
    public string WhoAmI()
    {
        int id = ++_messageId;
        var w = new AsnWriter(AsnEncodingRules.BER);
        using (w.PushSequence())
        {
            w.WriteInteger(id);
            using (w.PushSequence(ExtendedRequestTag))
            {
                w.WriteOctetString(Encoding.UTF8.GetBytes(WhoAmIOid), ExtRequestNameTag); // requestName [0] LDAPOID
            }
        }

        SendRaw(w.Encode());
        return ParseWhoAmI(ReadMessage());
    }

    /// <summary>
    /// Parses an ExtendedResponse (RFC 4511 4.12): resultCode + matchedDN + diagnosticMessage, then the
    /// optional responseValue [11] carrying the authzId. Returns the authzId (empty if none). Exposed
    /// for tests / offline analysis.
    /// </summary>
    public static string ParseWhoAmI(byte[] message)
    {
        var top = new AsnReader(message, AsnEncodingRules.BER);
        AsnReader ldapMessage = top.ReadSequence();
        ldapMessage.ReadInteger();                       // messageID
        AsnReader op = ldapMessage.ReadSequence(ExtendedResponseTag);

        int code = 0;
        foreach (byte b in op.ReadEnumeratedBytes().Span) // resultCode ENUMERATED
        {
            code = (code << 8) | b;
        }

        op.ReadOctetString();                            // matchedDN
        string diag = Encoding.UTF8.GetString(op.ReadOctetString()); // diagnosticMessage
        if (code != LdapResultCode.Success)
        {
            throw new InvalidOperationException($"LDAP WhoAmI failed: result {code} {diag}");
        }

        // Optional: referral [3], responseName [10], responseValue [11]. The authzId is in [11].
        while (op.HasData)
        {
            Asn1Tag tag = op.PeekTag();
            if (tag.HasSameClassAndValue(ExtResponseValueTag))
            {
                return Encoding.UTF8.GetString(op.ReadOctetString(ExtResponseValueTag));
            }

            op.ReadEncodedValue(); // skip referral [3] / responseName [10]
        }

        return string.Empty;
    }

    /// <summary>
    /// LDAP ModifyRequest (RFC 4511 4.6) with a single replace of <paramref name="attribute"/> to
    /// <paramref name="values"/>. Returns the LDAPResult.
    /// </summary>
    public LdapResult ModifyReplace(string dn, string attribute, IReadOnlyList<byte[]> values, int sdFlags = 0)
    {
        SendRaw(EncodeModifyReplace(++_messageId, dn, attribute, values, sdFlags));
        return ParseLdapResult(ReadMessage(), new Asn1Tag(TagClass.Application, 7, isConstructed: true)); // ModifyResponse
    }

    /// <summary>
    /// Encodes a ModifyRequest LDAPMessage replacing <paramref name="attribute"/> (exposed for tests).
    /// When <paramref name="sdFlags"/> is non-zero an LDAP_SERVER_SD_FLAGS control is attached, as
    /// dacledit does (sdflags=0x04) to replace only the DACL of nTSecurityDescriptor.
    /// </summary>
    public static byte[] EncodeModifyReplace(int messageId, string dn, string attribute, IReadOnlyList<byte[]> values, int sdFlags = 0)
    {
        var w = new AsnWriter(AsnEncodingRules.BER);
        using (w.PushSequence())
        {
            w.WriteInteger(messageId);
            using (w.PushSequence(ModifyRequestTag))     // ModifyRequest [APPLICATION 6]
            {
                w.WriteOctetString(Encoding.UTF8.GetBytes(dn)); // object
                using (w.PushSequence())                 // changes SEQUENCE OF
                using (w.PushSequence())                 // change
                {
                    w.WriteEnumeratedValue(LdapModifyOp.Replace); // operation
                    using (w.PushSequence())             // modification PartialAttribute
                    {
                        w.WriteOctetString(Encoding.UTF8.GetBytes(attribute));
                        using (w.PushSetOf())
                        {
                            foreach (byte[] v in values)
                            {
                                w.WriteOctetString(v);
                            }
                        }
                    }
                }
            }

            WriteControls(w, sdFlags, pageSize: 0, pagedCookie: null);
        }

        return w.Encode();
    }

    /// <summary>Encodes an AddRequest LDAPMessage (exposed for tests / offline analysis).</summary>
    public static byte[] EncodeAddRequest(int messageId, string dn, IReadOnlyList<(string Type, IReadOnlyList<byte[]> Values)> attributes)
    {
        var w = new AsnWriter(AsnEncodingRules.BER);
        using (w.PushSequence())                         // LDAPMessage
        {
            w.WriteInteger(messageId);
            using (w.PushSequence(AddRequestTag))        // AddRequest [APPLICATION 8]
            {
                w.WriteOctetString(Encoding.UTF8.GetBytes(dn)); // entry
                using (w.PushSequence())                 // attributes SEQUENCE OF
                {
                    foreach ((string type, IReadOnlyList<byte[]> values) in attributes)
                    {
                        using (w.PushSequence())         // attribute
                        {
                            w.WriteOctetString(Encoding.UTF8.GetBytes(type));
                            using (w.PushSetOf())        // vals SET OF
                            {
                                foreach (byte[] v in values)
                                {
                                    w.WriteOctetString(v);
                                }
                            }
                        }
                    }
                }
            }
        }

        return w.Encode();
    }

    // Parses an LDAPResult-bearing response (AddResponse/ModifyResponse/DelResponse share the shape).
    private static LdapResult ParseLdapResult(byte[] message, Asn1Tag responseTag)
    {
        var top = new AsnReader(message, AsnEncodingRules.BER);
        AsnReader ldapMessage = top.ReadSequence();
        ldapMessage.ReadInteger();                       // messageID
        AsnReader op = ldapMessage.ReadSequence(responseTag);

        int code = 0;
        foreach (byte b in op.ReadEnumeratedBytes().Span) // resultCode ENUMERATED
        {
            code = (code << 8) | b;
        }

        op.ReadOctetString();                            // matchedDN
        string diag = Encoding.UTF8.GetString(op.ReadOctetString()); // diagnosticMessage
        return new LdapResult(code, diag);
    }

    /// <summary>
    /// Runs an LDAP search (RFC 4511 4.5) and returns every SearchResultEntry. Reads messages
    /// until the SearchResultDone. Referrals/continuations are skipped.
    /// <para>
    /// When <paramref name="pageSize"/> is non-zero the search uses the simple paged-results control
    /// (RFC 2696): it issues one request per page, follows the server's cookie, and concatenates every
    /// page — so the result is complete even past Active Directory's MaxPageSize (1000) cap, which an
    /// unpaged search silently hits. <paramref name="pageSize"/> == 0 (the default) keeps the single
    /// unpaged request.
    /// </para>
    /// </summary>
    public IReadOnlyList<SearchEntry> Search(
        string baseObject,
        LdapFilter filter,
        IReadOnlyList<string> attributes,
        LdapSearchScope scope = LdapSearchScope.WholeSubtree,
        int sizeLimit = 0,
        int timeLimit = 0,
        int sdFlags = 0,
        int pageSize = 0)
    {
        var entries = new List<SearchEntry>();
        byte[] cookie = Array.Empty<byte>();

        do
        {
            int id = ++_messageId;
            SendRaw(EncodeSearchRequest(
                id, baseObject, filter, attributes, scope, sizeLimit, timeLimit, sdFlags, pageSize, cookie));
            cookie = ReadSearchResult(entries);
        }
        while (pageSize > 0 && cookie.Length > 0);   // empty cookie = last page (or unpaged)

        return entries;
    }

    /// <summary>
    /// The directory's default naming context (the domain DN), as discovered by
    /// <see cref="ProbeDefaultNamingContext"/>. Null until that probe runs, or if the server returns none.
    /// </summary>
    public string? DefaultNamingContext { get; private set; }

    /// <summary>
    /// Issues the RootDSE discovery query a real Windows LDAP client sends right after a serverless
    /// bind and before it enumerates: a base-scoped search (<c>baseObject = ""</c>,
    /// <c>scope = baseObject</c>, <c>filter = (objectClass=*)</c>) requesting the operational attribute
    /// <c>defaultNamingContext</c> (MS-ADTS 3.1.1.3.2.1). Returns the discovered domain DN (also cached in
    /// <see cref="DefaultNamingContext"/>), or null if the server supplied none.
    /// <para>
    /// impacket's recon examples never send this probe — they derive the base DN from the supplied
    /// domain string — so emitting it is a deliberate divergence toward real-client behaviour, matching
    /// Windows. See docs/WIRE_DIFF.md.
    /// </para>
    /// </summary>
    public string? ProbeDefaultNamingContext()
    {
        IReadOnlyList<SearchEntry> entries = Search(
            baseObject: string.Empty,
            filter: LdapFilter.PresentOf("objectClass"),
            attributes: new[] { "defaultNamingContext" },
            scope: LdapSearchScope.BaseObject);

        foreach (SearchEntry e in entries)
        {
            string dn = e.Get("defaultNamingContext");
            if (!string.IsNullOrEmpty(dn))
            {
                DefaultNamingContext = dn;
                return dn;
            }
        }

        return null;
    }

    /// <summary>
    /// Reads SearchResultEntry messages into <paramref name="entries"/> until the SearchResultDone,
    /// and returns the paged-results cookie from the Done message's controls (empty when none / unpaged).
    /// </summary>
    private byte[] ReadSearchResult(List<SearchEntry> entries)
    {
        while (true)
        {
            var top = new AsnReader(ReadMessage(), AsnEncodingRules.BER);
            AsnReader message = top.ReadSequence();
            message.ReadInteger();                           // messageID
            Asn1Tag tag = message.PeekTag();

            if (tag.HasSameClassAndValue(SearchResultEntryTag))
            {
                entries.Add(ParseSearchEntry(message.ReadSequence(SearchResultEntryTag)));
            }
            else if (tag.HasSameClassAndValue(SearchResultDoneTag))
            {
                message.ReadEncodedValue();                  // LDAPResult protocolOp (result code ignored here)
                if (message.HasData && message.PeekTag().HasSameClassAndValue(ControlsTag))
                {
                    return ExtractPagedCookie(message.ReadSequence(ControlsTag));
                }

                return Array.Empty<byte>();                  // no controls -> no more pages
            }
            else
            {
                message.ReadEncodedValue(); // SearchResultReference or anything else — skip
            }
        }
    }

    /// <summary>
    /// Pulls the next cookie out of a response <c>controls [0]</c> sequence: finds the paged-results
    /// control (OID 1.2.840.113556.1.4.319) and returns the cookie from its <c>SEQUENCE { size, cookie }</c>
    /// value. Returns empty if the control is absent or carries an empty cookie (the final page).
    /// </summary>
    private static byte[] ExtractPagedCookie(AsnReader controls)
    {
        while (controls.HasData)
        {
            AsnReader ctrl = controls.ReadSequence();
            string oid = Encoding.ASCII.GetString(ctrl.ReadOctetString());  // controlType
            if (ctrl.HasData && ctrl.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean))
            {
                ctrl.ReadBoolean();                                         // criticality (optional)
            }

            if (oid != PagedResultsControlOid || !ctrl.HasData)
            {
                continue;
            }

            return ParsePagedResultsControlValue(ctrl.ReadOctetString()).Cookie;
        }

        return Array.Empty<byte>();
    }

    /// <summary>
    /// Parses a simple paged-results controlValue (RFC 2696 <c>SEQUENCE { size INTEGER, cookie OCTET
    /// STRING }</c>) into its estimated result-set size and opaque continuation cookie. Exposed for tests.
    /// </summary>
    public static (int Size, byte[] Cookie) ParsePagedResultsControlValue(byte[] controlValue)
    {
        AsnReader seq = new AsnReader(controlValue, AsnEncodingRules.BER).ReadSequence();
        int size = (int)seq.ReadInteger();
        byte[] cookie = seq.ReadOctetString();
        return (size, cookie);
    }

    /// <summary>
    /// Encodes a SearchRequest LDAPMessage (RFC 4511 4.5.1) to its BER bytes (exposed for
    /// tests / offline analysis). Deterministic for a given message id and search.
    /// </summary>
    public static byte[] EncodeSearchRequest(
        int messageId,
        string baseObject,
        LdapFilter filter,
        IReadOnlyList<string> attributes,
        LdapSearchScope scope = LdapSearchScope.WholeSubtree,
        int sizeLimit = 0,
        int timeLimit = 0,
        int sdFlags = 0,
        int pageSize = 0,
        byte[]? pagedCookie = null)
    {
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())                       // LDAPMessage
        {
            writer.WriteInteger(messageId);                  // messageID
            using (writer.PushSequence(SearchRequestTag))   // SearchRequest [APPLICATION 3]
            {
                writer.WriteOctetString(Encoding.UTF8.GetBytes(baseObject)); // baseObject
                writer.WriteEnumeratedValue(scope);                          // scope
                writer.WriteEnumeratedValue(LdapDerefAliases.NeverDerefAliases); // derefAliases
                writer.WriteInteger(sizeLimit);              // sizeLimit
                writer.WriteInteger(timeLimit);              // timeLimit
                writer.WriteBoolean(false);                  // typesOnly
                filter.Write(writer);                        // filter
                using (writer.PushSequence())                // attributes (SEQUENCE OF LDAPString)
                {
                    foreach (string attr in attributes)
                    {
                        writer.WriteOctetString(Encoding.UTF8.GetBytes(attr));
                    }
                }
            }

            WriteControls(writer, sdFlags, pageSize, pagedCookie);
        }

        return writer.Encode();
    }

    /// <summary>
    /// Writes the LDAPMessage-level <c>controls [0]</c> sequence carrying any combination of the
    /// LDAP_SERVER_SD_FLAGS control (OID 1.2.840.113556.1.4.801, when <paramref name="sdFlags"/> is
    /// non-zero; criticality defaulted FALSE, matching ldap3's <c>security_descriptor_control</c>) and
    /// the simple paged-results control (OID 1.2.840.113556.1.4.319, when <paramref name="pageSize"/> is
    /// non-zero; criticality TRUE). No-op when neither applies. Must be called inside the LDAPMessage
    /// SEQUENCE, after the protocolOp.
    ///
    /// Note on the paged-results criticality: impacket does NOT send it TRUE — ldap3's
    /// <c>SimplePagedResultsControl</c> leaves criticality unset and the Control type defaults it to
    /// FALSE (ldapasn1.py), and GetADUsers.py pages with no criticality. We send TRUE, which is the
    /// stricter, Windows-leaning posture (an AD client that depends on paging generally marks it
    /// critical) and already diverges from impacket. The exact criticality a given Windows client sends
    /// is capture-dependent, so this is pinned as a deliberate choice, not asserted as byte-identical to
    /// a real client.
    /// </summary>
    private static void WriteControls(AsnWriter w, int sdFlags, int pageSize, byte[]? pagedCookie)
    {
        if (sdFlags == 0 && pageSize <= 0)
        {
            return;
        }

        using (w.PushSequence(ControlsTag))                   // controls [0] Controls
        {
            if (sdFlags != 0)
            {
                using (w.PushSequence())                      // Control
                {
                    w.WriteOctetString(Encoding.ASCII.GetBytes(SdFlagsControlOid)); // controlType
                    w.WriteOctetString(EncodeSdFlagsControlValue(sdFlags));         // controlValue
                }
            }

            if (pageSize > 0)
            {
                using (w.PushSequence())                      // Control
                {
                    w.WriteOctetString(Encoding.ASCII.GetBytes(PagedResultsControlOid)); // controlType
                    w.WriteBoolean(true);                                                // criticality TRUE
                    w.WriteOctetString(EncodePagedResultsControlValue(pageSize, pagedCookie ?? Array.Empty<byte>()));
                }
            }
        }
    }

    /// <summary>
    /// Encodes the simple paged-results controlValue (RFC 2696 <c>realSearchControlValue</c>):
    /// BER of <c>SEQUENCE { size INTEGER, cookie OCTET STRING }</c>. Exposed for tests / offline analysis.
    /// </summary>
    public static byte[] EncodePagedResultsControlValue(int size, byte[] cookie)
    {
        var cv = new AsnWriter(AsnEncodingRules.BER);
        using (cv.PushSequence())
        {
            cv.WriteInteger(size);
            cv.WriteOctetString(cookie);
        }

        return cv.Encode();
    }

    /// <summary>
    /// Encodes the LDAP_SERVER_SD_FLAGS controlValue: BER of SEQUENCE { INTEGER sdflags } (e.g. 0x04
    /// -&gt; 30 03 02 01 04). Exposed for tests / offline analysis.
    /// </summary>
    public static byte[] EncodeSdFlagsControlValue(int sdFlags)
    {
        var cv = new AsnWriter(AsnEncodingRules.BER);
        using (cv.PushSequence())
        {
            cv.WriteInteger(sdFlags);
        }

        return cv.Encode();
    }

    /// <summary>Parses a SearchResultEntry LDAPMessage (exposed for tests / offline analysis).</summary>
    public static SearchEntry ParseSearchEntry(byte[] message)
    {
        var top = new AsnReader(message, AsnEncodingRules.BER);
        AsnReader ldapMessage = top.ReadSequence();
        ldapMessage.ReadInteger();                           // messageID
        return ParseSearchEntry(ldapMessage.ReadSequence(SearchResultEntryTag));
    }

    private static SearchEntry ParseSearchEntry(AsnReader entry)
    {
        string objectName = Encoding.UTF8.GetString(entry.ReadOctetString()); // objectName LDAPDN

        var attributes = new List<SearchAttribute>();
        AsnReader attrList = entry.ReadSequence();           // PartialAttributeList
        while (attrList.HasData)
        {
            AsnReader attr = attrList.ReadSequence();
            string type = Encoding.UTF8.GetString(attr.ReadOctetString()); // type
            var values = new List<byte[]>();
            AsnReader vals = attr.ReadSetOf();               // vals SET OF AttributeValue
            while (vals.HasData)
            {
                values.Add(vals.ReadOctetString());
            }

            attributes.Add(new SearchAttribute(type, values));
        }

        return new SearchEntry(objectName, attributes);
    }

    /// <summary>Sends one SASL BindRequest (RFC 4511 4.2) and returns the parsed BindResponse.</summary>
    public LdapBindResponse SaslBind(string mechanism, byte[] credentials)
    {
        int id = ++_messageId;
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())                       // LDAPMessage
        {
            writer.WriteInteger(id);                         // messageID
            using (writer.PushSequence(BindRequestTag))     // BindRequest [APPLICATION 0]
            {
                writer.WriteInteger(3);                      // version
                writer.WriteOctetString(ReadOnlySpan<byte>.Empty); // name (LDAPDN "")
                using (writer.PushSequence(SaslCredentialsTag)) // authentication CHOICE sasl [3]
                {
                    writer.WriteOctetString(Encoding.ASCII.GetBytes(mechanism)); // mechanism
                    writer.WriteOctetString(credentials);    // credentials
                }
            }
        }

        SendRaw(writer.Encode());
        return ParseBindResponse(ReadMessage());
    }

    /// <summary>
    /// Parses an LDAPMessage carrying a BindResponse (exposed for tests / offline analysis).
    /// </summary>
    public static LdapBindResponse ParseBindResponse(byte[] message)
    {
        var top = new AsnReader(message, AsnEncodingRules.BER);
        AsnReader ldapMessage = top.ReadSequence();
        ldapMessage.ReadInteger();                          // messageID
        AsnReader bind = ldapMessage.ReadSequence(BindResponseTag);

        int resultCode = 0;
        foreach (byte b in bind.ReadEnumeratedBytes().Span) // resultCode ENUMERATED
        {
            resultCode = (resultCode << 8) | b;
        }

        bind.ReadOctetString();                              // matchedDN (LDAPDN, ignored)
        string diagnostic = Encoding.UTF8.GetString(bind.ReadOctetString()); // diagnosticMessage (LDAPString)

        byte[] serverSaslCreds = Array.Empty<byte>();
        while (bind.HasData)
        {
            Asn1Tag tag = bind.PeekTag();
            if (tag.HasSameClassAndValue(ServerSaslCredsTag))
            {
                serverSaslCreds = bind.ReadOctetString(ServerSaslCredsTag);
            }
            else
            {
                bind.ReadEncodedValue(); // referral [3] or anything else we don't need
            }
        }

        return new LdapBindResponse(resultCode, diagnostic, serverSaslCreds);
    }

    /// <summary>Reads one complete BER-framed LDAPMessage (tag + length + content) off the stream.</summary>
    private byte[] ReadMessage()
    {
        byte[] message = ReadMessageCore();
        PacketTrace.Received("ldap", message);
        return message;
    }

    private byte[] ReadMessageCore()
    {
        if (_sealer is not null)
        {
            return ReadSealedMessage();
        }

        int tag = ReadByteOrThrow();
        int first = ReadByteOrThrow();

        var header = new List<byte> { (byte)tag, (byte)first };
        int contentLength;
        if (first < 0x80)
        {
            contentLength = first;              // short-form length
        }
        else
        {
            int lengthBytes = first & 0x7F;     // long-form: this many length octets follow
            contentLength = 0;
            for (int i = 0; i < lengthBytes; i++)
            {
                int b = ReadByteOrThrow();
                header.Add((byte)b);
                contentLength = (contentLength << 8) | b;
            }
        }

        var content = new byte[contentLength];
        int read = 0;
        while (read < contentLength)
        {
            int n = _stream.Read(content, read, contentLength - read);
            if (n <= 0)
            {
                throw new EndOfStreamException("LDAP connection closed mid-message.");
            }

            read += n;
        }

        var message = new byte[header.Count + contentLength];
        header.CopyTo(message);
        Array.Copy(content, 0, message, header.Count, contentLength);
        return message;
    }

    private byte[] _sealPending = Array.Empty<byte>();
    private int _sealPendingPos;

    // Returns one LDAPMessage from the sealed stream. A single unwrapped SASL buffer may carry several
    // concatenated LDAPMessages (e.g. a page of SearchResultEntry + SearchResultDone), so the leftover
    // is buffered and handed out one PDU at a time; a new SASL buffer is read only when it is drained.
    private byte[] ReadSealedMessage()
    {
        if (_sealPendingPos >= _sealPending.Length)
        {
            byte[] lenBuf = ReadExactly(4);
            uint len = BinaryPrimitives.ReadUInt32BigEndian(lenBuf);
            byte[] token = ReadExactly((int)len);
            _sealPending = _sealer!.Unwrap(token);
            _sealPendingPos = 0;
        }

        int start = _sealPendingPos;
        int i = start + 1;                         // skip the sequence tag
        int first = _sealPending[i++];
        int contentLength;
        if (first < 0x80)
        {
            contentLength = first;
        }
        else
        {
            int lengthBytes = first & 0x7F;
            contentLength = 0;
            for (int k = 0; k < lengthBytes; k++)
            {
                contentLength = (contentLength << 8) | _sealPending[i++];
            }
        }

        int total = (i - start) + contentLength;
        byte[] message = _sealPending[start..(start + total)];
        _sealPendingPos = start + total;
        return message;
    }

    private byte[] ReadExactly(int count)
    {
        var buf = new byte[count];
        int read = 0;
        while (read < count)
        {
            int n = _stream.Read(buf, read, count - read);
            if (n <= 0)
            {
                throw new EndOfStreamException("LDAP connection closed mid-message.");
            }

            read += n;
        }

        return buf;
    }

    private int ReadByteOrThrow()
    {
        int b = _stream.ReadByte();
        if (b < 0)
        {
            throw new EndOfStreamException("LDAP connection closed.");
        }

        return b;
    }

    public void Dispose()
    {
        _stream.Dispose();
        _tcp.Dispose();
    }
}

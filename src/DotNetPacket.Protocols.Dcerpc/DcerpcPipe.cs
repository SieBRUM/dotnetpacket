using DotNetPacket.Protocols.Krb5;
using DotNetPacket.Protocols.Ntlm;
using DotNetPacket.Protocols.Smb;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Drives the DCERPC protocol (bind, per-PDU sign/seal, call) over an
/// <see cref="IDcerpcTransport"/> — either an SMB2 named pipe (ncacn_np) or a direct
/// TCP connection (ncacn_ip_tcp). This is how impacket's DCE/RPC examples reach
/// srvsvc/lsarpc/svcctl/samr and the endpoint mapper. Supports an unauthenticated
/// bind and an NTLMSSP-authenticated bind with per-PDU packet integrity or privacy.
/// </summary>
public sealed class DcerpcPipe
{
    private readonly IDcerpcTransport _transport;
    private uint _callId = 1;

    private NtlmSecurityContext? _security;
    private KerberosDcerpcSecurity? _kerberos;
    private DcerpcAuthLevel _authLevel = DcerpcAuthLevel.None;
    private byte _authType = Dcerpc.AuthTypeNtlm;
    private uint _authContextId;
    private byte[]? _sessionKey;
    private ushort _contextId;
    private bool _ndr64;

    public DcerpcPipe(IDcerpcTransport transport) => _transport = transport;

    /// <summary>
    /// The NTLMSSP exported session key negotiated by the authenticated bind (null until
    /// <see cref="BindAuthenticated"/> succeeds). This is the key MS-DRSR uses to decrypt
    /// ENCRYPTED_PAYLOAD attribute values during replication (DCSync) — the DCERPC sign/seal
    /// session key, NOT any SMB session key.
    /// </summary>
    public byte[]? SessionKey => _sessionKey;

    /// <summary>
    /// True when the negotiated presentation context uses NDR64 (context 1 in a
    /// Windows-style 3-context bind). Callers that parse response stubs (e.g. Mgmt)
    /// must use 8-byte referents and counts instead of 4-byte NDR32 ones.
    /// </summary>
    public bool IsNdr64 => _ndr64;

    /// <summary>Opens <paramref name="pipeName"/> on an IPC$ tree and wraps it as a pipe (ncacn_np).</summary>
    public static DcerpcPipe Open(Smb2Client client, uint ipcTreeId, string pipeName) =>
        new(SmbPipeTransport.Open(client, ipcTreeId, pipeName));

    /// <summary>Connects to a DCERPC endpoint directly over TCP (ncacn_ip_tcp), e.g. the mapper on 135.</summary>
    public static DcerpcPipe OverTcp(string host, int port = 135) =>
        new(new TcpDcerpcTransport(host, port));

    /// <summary>Sends one PDU and reads the reply.</summary>
    public byte[] Transceive(byte[] pdu) => _transport.Transceive(pdu);

    /// <summary>Sends one PDU with no reply expected (used for AUTH3).</summary>
    public void Send(byte[] pdu) => _transport.Send(pdu);

    /// <summary>Binds to an interface and returns the parsed BIND_ACK.</summary>
    public DcerpcBindAck Bind(DcerpcInterface iface)
    {
        var bind = new DcerpcBind
        {
            InterfaceUuid = iface.Uuid,
            InterfaceVersionMajor = iface.VersionMajor,
            InterfaceVersionMinor = iface.VersionMinor,
            CallId = _callId++,
            OfferWindowsContexts = true, // offer NDR v2 + NDR64 + BTFN, like a real Windows RPC client
        };

        DcerpcBindAck ack = DcerpcBindAck.Parse(_transport.Transceive(bind.Pack()));
        ApplyAcceptedContext(ack);
        return ack;
    }

    /// <summary>
    /// Binds offering a second presentation context with an alternate transfer syntax
    /// (e.g. NDR64) and returns the BIND_ACK with its per-context result list — the
    /// getarch probe. The server accepts the syntaxes it supports and rejects the rest.
    /// </summary>
    public DcerpcBindAck BindProbe(DcerpcInterface iface, Guid secondSyntax, ushort major, ushort minor)
    {
        var bind = new DcerpcBind
        {
            InterfaceUuid = iface.Uuid,
            InterfaceVersionMajor = iface.VersionMajor,
            InterfaceVersionMinor = iface.VersionMinor,
            CallId = _callId++,
            SecondTransferSyntax = secondSyntax,
            SecondTransferVersionMajor = major,
            SecondTransferVersionMinor = minor,
        };

        return DcerpcBindAck.Parse(_transport.Transceive(bind.Pack()));
    }

    /// <summary>
    /// Binds with NTLMSSP authentication and establishes per-PDU protection at
    /// <paramref name="level"/> (packet integrity or privacy): BIND (+Type1) → BIND_ACK
    /// (Type2) → AUTH3 (Type3). After this, <see cref="Call"/> signs and, at privacy
    /// level, seals every request. Mirrors a modern Windows RPC client's sign/seal bind.
    /// </summary>
    public DcerpcBindAck BindAuthenticated(
        DcerpcInterface iface,
        string domain,
        string user,
        string password,
        DcerpcAuthLevel level = DcerpcAuthLevel.PacketPrivacy)
    {
        _authLevel = level;
        _authType = Dcerpc.AuthTypeGssNegotiate;
        _authContextId = 0;

        // SPNEGO wrapping: a real Windows RPC client uses RPC_C_AUTHN_GSS_NEGOTIATE (0x09) and wraps
        // NTLM tokens in SPNEGO — not the raw RPC_C_AUTHN_WINNT (0x0A) that impacket uses. Windows DC
        // rejects raw NTLMSSP at packet-privacy level with BIND_NAK reason 8 ("authentication type not
        // recognized"). Wrapping in SPNEGO + using auth type 9 is the Windows-realistic path and a
        // deliberate divergence from impacket (see WIRE_DIFF).
        var ntlm = new NtlmClient { KeyExchange = true, IncludeMic = true, IncludeChannelBindings = true };
        byte[] type1 = ntlm.CreateNegotiate();
        byte[] spnegoInit = Spnego.WrapInitialToken(type1);

        uint bindCallId = _callId++;
        var bind = new DcerpcBind
        {
            InterfaceUuid = iface.Uuid,
            InterfaceVersionMajor = iface.VersionMajor,
            InterfaceVersionMinor = iface.VersionMinor,
            CallId = bindCallId,
            OfferWindowsContexts = true,
            AuthTrailer = new DcerpcSecTrailer
            {
                AuthType = Dcerpc.AuthTypeGssNegotiate,
                AuthLevel = (byte)level,
                AuthContextId = _authContextId,
            },
            AuthToken = spnegoInit,
        };

        DcerpcBindAck ack = DcerpcBindAck.Parse(_transport.Transceive(bind.Pack()));
        ApplyAcceptedContext(ack);
        if (!ack.Accepted || ack.AuthValue.Length == 0)
        {
            return ack;
        }

        byte[] challenge = Spnego.ExtractResponseToken(ack.AuthValue);
        NtlmAuthResult auth = ntlm.CreateAuthenticate(challenge, domain, user, password);

        byte[] mechListMic = ntlm.KeyExchange
            ? new NtlmSecurityContext(auth.SessionKey).Wrap(Spnego.NtlmMechListDer, toSeal: null).Signature
            : NtlmCrypto.GssMic(NtlmCrypto.ClientSigningKey(auth.SessionKey), 0, Spnego.NtlmMechListDer);
        byte[] spnegoResp = Spnego.WrapResponseToken(auth.Message, mechListMic);

        var auth3 = new DcerpcAuth3
        {
            CallId = bindCallId,
            AuthTrailer = new DcerpcSecTrailer
            {
                AuthType = Dcerpc.AuthTypeGssNegotiate,
                AuthLevel = (byte)level,
                AuthContextId = _authContextId,
            },
            AuthToken = spnegoResp,
        };
        _transport.Send(auth3.Pack());

        _security = new NtlmSecurityContext(auth.SessionKey);
        _sessionKey = auth.SessionKey;
        return ack;
    }

    /// <summary>
    /// Binds with Kerberos (RPC_C_AUTHN_GSS_NEGOTIATE) using <paramref name="ticket"/>, at
    /// <paramref name="level"/>, via the DCE-style three-leg handshake: BIND carries a DCE-style GSS
    /// AP-REQ; BIND_ACK returns the AP-REP; the ALTER_CONTEXT returns the mutual-auth completion token.
    /// After this, <see cref="Call"/> seals/signs each request with the AP-REP acceptor subkey.
    /// </summary>
    public DcerpcBindAck BindKerberos(DcerpcInterface iface, ServiceTicket ticket, DcerpcAuthLevel level)
    {
        _authLevel = level;
        // auth_context_id: Windows SSPI uses 0 for the single/primary security context on a
        // connection. impacket uses famous constants (747920 on the bind, _ctx+79231 on requests;
        // rpcrt.py), and we previously randomised a 32-bit value — a per-run tell. Fix it to 0 to
        // match a real Windows client. MS-RPCE 2.2.2.11: the receiver keys on this to pair the
        // verifier with its context, and 0 is the correct id for the only context we open.
        _authContextId = 0;

        KerberosApReq apReq = KerberosGss.BuildApReqToken(ticket, mutualAuth: true, gssFlags: KerberosGss.DcerpcGssFlags);
        byte[] spnegoInit = Spnego.WrapKerberosInitialToken(apReq.GssToken);

        uint bindCallId = _callId++;
        var bind = new DcerpcBind
        {
            InterfaceUuid = iface.Uuid,
            InterfaceVersionMajor = iface.VersionMajor,
            InterfaceVersionMinor = iface.VersionMinor,
            CallId = bindCallId,
            OfferWindowsContexts = true, // offer NDR v2 + NDR64 + BTFN, like a real Windows RPC client
            AuthTrailer = new DcerpcSecTrailer
            {
                AuthType = Dcerpc.AuthTypeGssNegotiate,
                AuthLevel = (byte)level,
                AuthContextId = _authContextId,
            },
            AuthToken = spnegoInit,
        };

        DcerpcBindAck ack = DcerpcBindAck.Parse(_transport.Transceive(bind.Pack()));
        ApplyAcceptedContext(ack);
        if (!ack.Accepted || ack.AuthValue.Length == 0)
        {
            return ack;
        }

        // Process the AP-REP and build the third-leg (ALTER_CONTEXT) completion token.
        byte[] apRepToken = Spnego.ExtractResponseToken(ack.AuthValue);
        KerberosApRep.DceApRep dce = KerberosApRep.ProcessDceApRep(apRepToken, ticket.SessionKey, ticket.SessionKeyEtype);

        // The GSS context is keyed on the AP-REP acceptor subkey. The ALTER_CONTEXT carries the SPNEGO
        // mechListMIC (GSS MIC over the offered MechTypeList) — the first per-message token (seq 0), so
        // data messages start at seq 1.
        // The GSS context is keyed on the AP-REP acceptor subkey. Samba's strict SPNEGO requires the
        // client to send a mechListMIC (a GSS MIC over the offered MS-KRB5 MechTypeList) in the
        // ALTER_CONTEXT to complete the context — it is the first per-message token (seq 0), so data
        // messages start at seq 1.
        _kerberos = new KerberosDcerpcSecurity(dce.Subkey.Key, dce.Subkey.Etype);
        byte[] mechListMic = _kerberos.GetMic(Spnego.KerberosMechListDer());

        var alter = new DcerpcBind
        {
            InterfaceUuid = iface.Uuid,
            InterfaceVersionMajor = iface.VersionMajor,
            InterfaceVersionMinor = iface.VersionMinor,
            CallId = bindCallId,
            PduType = DcerpcPduType.AlterContext,
            OfferWindowsContexts = true, // match the BIND's context list in the third leg (bind and alter agree)
            AuthTrailer = new DcerpcSecTrailer
            {
                AuthType = Dcerpc.AuthTypeGssNegotiate,
                AuthLevel = (byte)level,
                AuthContextId = _authContextId,
            },
            AuthToken = Spnego.WrapResponseToken(dce.AltContextApRep, mechListMic),
        };

        _transport.Transceive(alter.Pack()); // ALTER_CONTEXT_RESP — context accepted
        _sessionKey = dce.Subkey.Key;
        return ack;
    }

    /// <summary>
    /// Invokes an opnum with an NDR request stub and returns the NDR response stub (throws on FAULT).
    /// A response larger than the server's fragment size arrives as several PDUs (PFC_FIRST_FRAG …
    /// PFC_LAST_FRAG); they are read and their stub bodies concatenated until the last fragment, with
    /// each fragment independently unsealed/verified (as the server sealed it).
    /// </summary>
    public byte[] Call(ushort opnum, byte[] stub) => Call(opnum, stub, null);

    /// <summary>
    /// As <see cref="Call(ushort, byte[])"/>, but with an ORPC object UUID: when
    /// <paramref name="objectUuid"/> is set the REQUEST carries PFC_OBJECT_UUID and that UUID (the
    /// target interface's IPID), as a DCOM ORPC call does.
    /// </summary>
    public byte[] Call(ushort opnum, byte[] stub, Guid? objectUuid)
    {
        var request = new DcerpcRequest { Opnum = opnum, Stub = stub, CallId = _callId++, ObjectUuid = objectUuid, ContextId = _contextId };
        byte[] pdu = _kerberos is not null
            ? request.PackKerberos(_kerberos, _authLevel, _authContextId)
            : _security is null
                ? request.Pack()
                : request.PackAuthenticated(_security, _authLevel, _authContextId, _authType);

        DcerpcResponse first = ParseResponse(_transport.Transceive(pdu));
        if (first.IsLastFragment)
        {
            return first.Stub;
        }

        // Reassemble a fragmented response: keep reading PDUs until PFC_LAST_FRAG.
        var assembled = new List<byte>(first.Stub);
        while (true)
        {
            DcerpcResponse next = ParseResponse(_transport.Receive());
            assembled.AddRange(next.Stub);
            if (next.IsLastFragment)
            {
                return assembled.ToArray();
            }
        }
    }

    private DcerpcResponse ParseResponse(byte[] pdu) => _kerberos is not null
        ? DcerpcResponse.ParseKerberos(pdu, _kerberos, _authLevel)
        : DcerpcResponse.Parse(pdu, _security, _authLevel);

    private void ApplyAcceptedContext(DcerpcBindAck ack)
    {
        if (ack.AcceptedContextIndex >= 0)
        {
            _contextId = (ushort)ack.AcceptedContextIndex;
            _ndr64 = ack.AcceptedContextIndex == 1;
        }
    }

    /// <summary>Closes the underlying transport.</summary>
    public void Close() => _transport.Close();
}

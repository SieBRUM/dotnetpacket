using DotNetPacket.Core;
using DotNetPacket.Protocols.Krb5;
using DotNetPacket.Protocols.Ntlm;
using DotNetPacket.Transport;

namespace DotNetPacket.Protocols.Smb;

/// <summary>Outcome of a NEGOTIATE exchange: the structures and the exact bytes seen on the wire.</summary>
public sealed class Smb2NegotiateResult
{
    public required Smb2NegotiateRequest Request { get; init; }

    public required byte[] RequestBytes { get; init; }

    public required byte[] ResponseBytes { get; init; }

    public required Smb2NegotiateResponse Response { get; init; }
}

/// <summary>Outcome of an NTLM SESSION_SETUP: both handshake rounds and the final status.</summary>
public sealed class Smb2LoginResult
{
    public required ulong SessionId { get; init; }

    public required uint Round1Status { get; init; }

    public required uint Round2Status { get; init; }

    public bool Authenticated => Round2Status == NtStatus.Success;

    /// <summary>True once an SMB 3.1.1 signing key has been derived for the session.</summary>
    public required bool Signed { get; init; }

    public required byte[] Round1Request { get; init; }

    public required byte[] Round1Response { get; init; }

    public required byte[] Round2Request { get; init; }

    public required byte[] Round2Response { get; init; }
}

/// <summary>
/// Outcome of the credential-less NTLM-info probe (DumpNTLMInfo.py): the parsed NTLM
/// CHALLENGE the server returned to an anonymous SESSION_SETUP, plus the status of a
/// follow-up blank-credential AUTHENTICATE (the "null session" test).
/// </summary>
public sealed class Smb2NtlmInfoResult
{
    public required NtlmChallenge Challenge { get; init; }

    /// <summary>Status of the blank-credential AUTHENTICATE: SUCCESS means a null session is allowed.</summary>
    public required uint NullSessionStatus { get; init; }

    public bool NullSession => NullSessionStatus == NtStatus.Success;

    public required byte[] ChallengeRequest { get; init; }

    public required byte[] ChallengeResponse { get; init; }

    public required byte[] NullSessionRequest { get; init; }

    public required byte[] NullSessionResponse { get; init; }
}

/// <summary>Outcome of a TREE_CONNECT: the granted share info and whether the server's reply verified.</summary>
public sealed class Smb2TreeConnectResult
{
    public required uint Status { get; init; }

    public required uint TreeId { get; init; }

    public required Smb2TreeConnectResponse Response { get; init; }

    public required bool ServerSignatureValid { get; init; }

    public required byte[] RequestBytes { get; init; }

    public required byte[] ResponseBytes { get; init; }

    public bool Connected => Status == NtStatus.Success;
}

/// <summary>Outcome of a CREATE (open): status plus the parsed response (FileId, size, ...).</summary>
public sealed class Smb2CreateResult
{
    public required uint Status { get; init; }

    public required Smb2CreateResponse Response { get; init; }

    public bool Succeeded => Status == NtStatus.Success;
}

/// <summary>Outcome of a READ: status plus the bytes returned.</summary>
public sealed class Smb2ReadResult
{
    public required uint Status { get; init; }

    public required byte[] Data { get; init; }

    public bool Succeeded => Status == NtStatus.Success;
}

/// <summary>Outcome of an IOCTL/FSCTL: status plus the output buffer.</summary>
public sealed class Smb2IoctlResult
{
    public required uint Status { get; init; }

    public required byte[] Output { get; init; }

    public bool Succeeded => Status == NtStatus.Success || Status == NtStatus.BufferOverflow;
}

/// <summary>
/// A stateful SMB2 client connection: NEGOTIATE, NTLMv2 SESSION_SETUP, then signed
/// TREE_CONNECT — the realistic opening of an SMB session through reaching a share,
/// over a single <see cref="DirectTcpTransport"/>. SMB 3.1.1 preauth integrity and
/// AES-CMAC signing are applied end to end. Create/Read/Write build on top
/// (tracked in PORTING_STATUS).
/// </summary>
public sealed class Smb2Client : IDisposable
{
    private readonly DirectTcpTransport _transport = new();
    private ulong _messageId;
    private ulong _sessionId;
    private byte[] _preauthHash = Smb2Crypto.PreauthInit();
    private byte[]? _signingKey;
    private Smb2Dialect _dialect;
    private ushort _cipher;             // the cipher the server selected (0 = encryption not negotiated)
    private ushort _signingAlgo = Smb2SigningAlgorithm.AesCmac; // signing algorithm the server selected
    private Smb2Transform? _transform;  // set once SMB3 encryption is active for the session
    private string _host = string.Empty;

    // --- SMB2 credit model (MS-SMB2 3.2.4.1.2 / 3.1.5.2) ---
    // Real clients run a credit window: each request charges credits (more for large transfers) and
    // asks the server to replenish, keeping a healthy number outstanding. impacket ramps its request
    // to 127; a flat CreditRequest of 1 (and CreditCharge of 1 on a large op) is both a tell and, on a
    // large-MTU connection, a protocol error. We track the granted window and charge/request properly.
    private int _creditWindow;                     // credits granted by the server, not yet consumed
    private const int CreditTargetWindow = 128;    // the window a modern client keeps topped up
    private uint _maxReadSize = 65536;             // server-advertised caps (from NEGOTIATE)
    private uint _maxWriteSize = 65536;

    /// <summary>The number of credits currently granted to this connection (observability).</summary>
    public int CreditWindow => _creditWindow;

    /// <summary>
    /// CreditCharge for a payload of this many bytes (MS-SMB2 3.1.5.2): <c>1 + (len-1)/65536</c>, min 1
    /// — the number of 64 KiB credit units a request/response of this size consumes on a large-MTU
    /// connection. Public so the charge rule can be unit-tested.
    /// </summary>
    public static ushort CreditChargeForPayload(int payloadBytes) =>
        (ushort)(payloadBytes <= 0 ? 1 : 1 + (payloadBytes - 1) / 65536);

    // Ask the server to top the window back up toward the target, never requesting fewer than the
    // credits this request consumes (so a multi-credit op never starves the next one).
    private ushort CreditRequestFor(ushort charge)
    {
        int topUp = Math.Max(charge, CreditTargetWindow - _creditWindow);
        return (ushort)Math.Clamp(topUp, 1, ushort.MaxValue);
    }

    // Sets CreditCharge + CreditRequest on an outgoing header and returns the charge.
    private ushort ApplyCredits(Smb2Header header, int dataPayload = 0)
    {
        ushort charge = CreditChargeForPayload(dataPayload);
        header.CreditCharge = charge;
        header.CreditRequest = CreditRequestFor(charge);
        return charge;
    }

    // After a response: advance the MessageId by the charge (a 0-charge command still consumes one
    // sequence number) and fold the server's granted credits (the CreditResponse field) into the window.
    private void AccountCredits(ushort charge, Smb2Header responseHeader)
    {
        _messageId += charge == 0 ? 1u : charge;
        _creditWindow = Math.Max(0, _creditWindow - charge + responseHeader.CreditRequest);
    }

    /// <summary>
    /// Process-wide opt-in to SMB 3.x session encryption (impacket's <c>-force-encryption</c> spirit).
    /// When true and the server negotiated a cipher (SMB 3.1.1), every post-authentication request is
    /// wrapped in an SMB2 TRANSFORM_HEADER (AES-CCM/GCM) and responses are decrypted — the only way to
    /// talk to an <c>smb encrypt = required</c> share.
    /// </summary>
    public static bool EncryptionRequested { get; set; }

    /// <summary>The cipher the server selected during NEGOTIATE (0 = none); see <see cref="Smb2Cipher"/>.</summary>
    public ushort NegotiatedCipher => _cipher;

    /// <summary>True once SMB 3.x message encryption is active for this session.</summary>
    public bool Encrypting => _transform is not null;

    /// <summary>
    /// Process-wide Kerberos (-k) auth switch. When true, <see cref="Login"/> authenticates with a
    /// Kerberos AP-REQ (one-round SESSION_SETUP) instead of NTLM, treating the login's domain as the
    /// realm and the connected host as the SPN host (<c>cifs/&lt;host&gt;</c>).
    /// </summary>
    public static bool UseKerberos { get; set; }

    /// <summary>The KDC address for Kerberos auth (impacket's <c>-dc-ip</c>); defaults to the connected host.</summary>
    public static string? KerberosKdc { get; set; }

    /// <summary>
    /// An AES Kerberos key supplied directly (impacket's <c>-aesKey</c>): 16 bytes for aes128-cts or
    /// 32 bytes for aes256-cts. When set, <see cref="LoginKerberos"/> uses it as the client key instead
    /// of deriving one from the password or NT hash.
    /// </summary>
    public static byte[]? KerberosAesKey { get; set; }

    /// <summary>
    /// Connect the socket to this IP instead of the host argument (impacket's <c>-target-ip</c>), while
    /// still using the host argument as the Kerberos SPN / logical name. Needed when the SPN host and
    /// the reachable address differ (e.g. a loopback lab).
    /// </summary>
    public static string? TargetIpOverride { get; set; }

    /// <summary>
    /// The DC/target FQDN to use as the Kerberos SPN host (impacket's <c>-dc-host</c>), overriding the
    /// host argument. Needed when connecting by IP (e.g. a loopback lab) because the KDC only knows the
    /// service under its registered name (ldap/&lt;fqdn&gt;, cifs/&lt;fqdn&gt;), not ldap/&lt;ip&gt;.
    /// </summary>
    public static string? DcHostOverride { get; set; }

    /// <summary>
    /// The negotiated SMB session key from the last successful login (NTLM exported session key, or
    /// the Kerberos acceptor subkey under mutual auth). Needed by callers that encrypt a payload with
    /// it — e.g. the MS-SAMR SamrSetInformationUser password buffer (admin reset). Null before login.
    /// </summary>
    public byte[]? SessionKey { get; private set; }

    public void Connect(string host, int port = 445)
    {
        _host = host;
        _transport.Connect(TargetIpOverride ?? host, port);
    }

    public Smb2NegotiateResult Negotiate(Smb2NegotiateRequest? request = null)
    {
        request ??= new Smb2NegotiateRequest();

        // A real client advertises the server name it dialed in the NETNAME negotiate context
        // (MS-SMB2 2.2.3.1.4). Only set it when the caller hasn't already, and never override the
        // target-ip logical name (the SPN/host, not the socket address).
        if (request.ServerName.Length == 0 && _host.Length != 0)
        {
            request.ServerName = _host;
        }

        var header = new Smb2Header
        {
            Command = (ushort)Smb2Command.Negotiate,
            MessageId = _messageId,
            // NEGOTIATE carries CreditCharge 0 (MS-SMB2 3.2.4.1.1) but still requests the first credit.
            CreditRequest = 1,
        };

        byte[] requestBytes = Assemble(header, request.Pack());
        _transport.SendMessage(requestBytes);
        byte[] responseBytes = _transport.ReceiveMessage();
        _messageId++;

        // Seed the credit window with what the server granted, and remember its transfer-size caps.
        var negResponseHeader = new Smb2Header();
        negResponseHeader.Unpack(responseBytes);
        _creditWindow = negResponseHeader.CreditRequest;

        var response = new Smb2NegotiateResponse();
        response.Unpack(responseBytes);
        _dialect = response.DialectRevision;
        _cipher = response.Cipher;
        _signingAlgo = response.SigningAlgorithm;
        if (response.MaxReadSize > 0) _maxReadSize = response.MaxReadSize;
        if (response.MaxWriteSize > 0) _maxWriteSize = response.MaxWriteSize;

        // Begin the SMB 3.1.1 preauth-integrity chain over negotiate req + resp.
        _preauthHash = Smb2Crypto.PreauthUpdate(_preauthHash, requestBytes);
        _preauthHash = Smb2Crypto.PreauthUpdate(_preauthHash, responseBytes);

        return new Smb2NegotiateResult
        {
            Request = request,
            RequestBytes = requestBytes,
            ResponseBytes = responseBytes,
            Response = response,
        };
    }

    /// <summary>Performs the two-round NTLMv2 SESSION_SETUP and derives the SMB 3.1.1 signing key.</summary>
    public Smb2LoginResult Login(string domain, string user, string password)
    {
        if (UseKerberos)
        {
            return LoginKerberos(domain, user, password);
        }

        // KeyExchange: a real Windows SMB client (and impacket) sets NEGOTIATE_KEY_EXCH + NEGOTIATE_SEAL
        // and ships an RC4-wrapped random ExportedSessionKey in the Type 3; the SMB session key is then
        // that random key, not the raw NTLMv2 base key. Omitting it looked like neither Windows nor
        // impacket — a .NET-client tell. Because SEAL is negotiated, the SPNEGO mechListMIC must be a
        // *sealed* GSS signature (its 8-byte checksum RC4-encrypted), which we produce below.
        // IncludeChannelBindings: a real Windows SMB client's NTLM SSPI always emits an all-zero
        // MsvAvChannelBindings on this non-TLS channel; impacket sends none (see docs/WIRE_DIFF.md).
        var ntlm = new NtlmClient { KeyExchange = true, IncludeChannelBindings = true };

        // Round 1: SPNEGO(NegTokenInit) wrapping the NTLM NEGOTIATE (Type 1).
        byte[] spnegoInit = Spnego.WrapInitialToken(ntlm.CreateNegotiate());
        (byte[] request1, byte[] response1) = SendSessionSetup(spnegoInit, sessionId: 0);
        _preauthHash = Smb2Crypto.PreauthUpdate(_preauthHash, request1);
        _preauthHash = Smb2Crypto.PreauthUpdate(_preauthHash, response1);

        var header1 = new Smb2Header();
        header1.Unpack(response1);
        _sessionId = header1.SessionId;

        var setup1 = new Smb2SessionSetupResponse();
        setup1.Unpack(response1);
        byte[] challenge = Spnego.ExtractResponseToken(setup1.SecurityBuffer);

        // Round 2: SPNEGO(NegTokenResp) wrapping the NTLM AUTHENTICATE (Type 3) + mechListMIC.
        NtlmAuthResult auth = ntlm.CreateAuthenticate(challenge, domain, user, password);
        // The mechListMIC is a GSS per-message signature over the SPNEGO mechTypes at seq 0. With
        // NEGOTIATE_SEAL negotiated (the key-exchange path), its 8-byte checksum is RC4-sealed —
        // exactly what NtlmSecurityContext.Wrap(…, toSeal: null) produces for the first message;
        // without SEAL it is the plain extended-session-security MIC.
        byte[] mechListMic = ntlm.KeyExchange
            ? new NtlmSecurityContext(auth.SessionKey).Wrap(Spnego.NtlmMechListDer, toSeal: null).Signature
            : NtlmCrypto.GssMic(NtlmCrypto.ClientSigningKey(auth.SessionKey), 0, Spnego.NtlmMechListDer);
        byte[] spnegoResp = Spnego.WrapResponseToken(auth.Message, mechListMic);

        (byte[] request2, byte[] response2) = SendSessionSetup(spnegoResp, _sessionId);

        // The signing key derives from the preauth hash through the final request
        // (not the success response), per MS-SMB2 3.2.5.3.
        _preauthHash = Smb2Crypto.PreauthUpdate(_preauthHash, request2);
        // The application key (what higher layers, e.g. MS-SAMR password buffers, key their own crypto
        // with) is the raw session key on SMB 2.x but an SP800-108-derived key on SMB 3.x.
        SessionKey = _dialect == Smb2Dialect.Smb311
            ? Smb2Crypto.Smb311ApplicationKey(auth.SessionKey, _preauthHash)
            : auth.SessionKey;
        if (_dialect == Smb2Dialect.Smb311)
        {
            _signingKey = Smb2Crypto.Smb311SigningKey(auth.SessionKey, _preauthHash);
            TryEnableEncryption(auth.SessionKey);
        }

        var header2 = new Smb2Header();
        header2.Unpack(response2);

        return new Smb2LoginResult
        {
            SessionId = _sessionId,
            Round1Status = header1.Status,
            Round2Status = header2.Status,
            Signed = _signingKey is not null,
            Round1Request = request1,
            Round1Response = response1,
            Round2Request = request2,
            Round2Response = response2,
        };
    }

    /// <summary>
    /// Kerberos (-k) SESSION_SETUP: get a TGT (RC4; the NT hash via -hashes is overpass-the-hash),
    /// then a service ticket for <c>cifs/&lt;host&gt;</c>, and present a single GSS AP-REQ. One round;
    /// the SMB session key is the service session key, from which the 3.1.1 signing key derives.
    /// <paramref name="domain"/> is the Kerberos realm, <paramref name="user"/> the client principal.
    /// </summary>
    public Smb2LoginResult LoginKerberos(string domain, string user, string password)
    {
        string realm = domain.ToUpperInvariant();
        string kdc = KerberosKdc ?? _host;

        // Obtain a service ticket for cifs/<host>: from a loaded ccache if present, else by the chosen
        // client-key path — -aesKey (AES OtH), -hashes NT hash (RC4 OtH), or the password (probes AES).
        ServiceTicket st = KerberosClient.GetServiceTicketForSpn(
            kdc, realm, user, password, NtlmClient.NtHashOverride, KerberosAesKey, $"cifs/{_host}");
        KerberosApReq apReq = KerberosGss.BuildApReqToken(st);
        byte[] spnego = Spnego.WrapKerberosInitialToken(apReq.GssToken);

        (byte[] request1, byte[] response1) = SendSessionSetup(spnego, sessionId: 0);

        var header = new Smb2Header();
        header.Unpack(response1);
        _sessionId = header.SessionId;

        // We requested mutual auth, so the server returns an AP-REP. Per [MS-KILE] 3.1.1.2 the SMB
        // session key is the AP-REP acceptor subkey (for AES it differs from the ticket session key);
        // read it and key SMB signing on it. Fall back to the ticket session key if there is no subkey.
        byte[] smbSessionKey = apReq.SessionKey;
        if (header.Status == NtStatus.Success)
        {
            var setupResp = new Smb2SessionSetupResponse();
            setupResp.Unpack(response1);
            byte[] responseToken = Spnego.ExtractResponseToken(setupResp.SecurityBuffer);
            KerberosSubkey? subkey = KerberosApRep.ExtractSubkey(responseToken, st.SessionKey, st.SessionKeyEtype);
            if (subkey is not null)
            {
                smbSessionKey = subkey.Key;
            }
        }

        // Single round: the signing key derives from the preauth hash through this request.
        _preauthHash = Smb2Crypto.PreauthUpdate(_preauthHash, request1);
        SessionKey = _dialect == Smb2Dialect.Smb311
            ? Smb2Crypto.Smb311ApplicationKey(smbSessionKey, _preauthHash)
            : smbSessionKey;
        if (_dialect == Smb2Dialect.Smb311 && header.Status == NtStatus.Success)
        {
            _signingKey = Smb2Crypto.Smb311SigningKey(smbSessionKey, _preauthHash);
            TryEnableEncryption(smbSessionKey);
        }

        return new Smb2LoginResult
        {
            SessionId = _sessionId,
            Round1Status = NtStatus.Success,     // Kerberos is one-shot; no challenge round
            Round2Status = header.Status,
            Signed = _signingKey is not null,
            Round1Request = request1,
            Round1Response = response1,
            Round2Request = request1,
            Round2Response = response1,
        };
    }

    /// <summary>
    /// Relay client side (ntlmrelayx): sends the victim's NTLM NEGOTIATE (Type 1) to the target in a
    /// SESSION_SETUP and returns the target's CHALLENGE (Type 2) to hand back to the victim. Call after
    /// <see cref="Negotiate"/> on the target connection. The challenge is the target's, so the victim's
    /// AUTHENTICATE will be computed against it — the essence of the relay.
    /// </summary>
    public byte[] RelayChallenge(byte[] victimType1)
    {
        byte[] spnegoInit = Spnego.WrapInitialToken(victimType1);
        (_, byte[] response1) = SendSessionSetup(spnegoInit, sessionId: 0);

        var header1 = new Smb2Header();
        header1.Unpack(response1);
        _sessionId = header1.SessionId;

        var setup1 = new Smb2SessionSetupResponse();
        setup1.Unpack(response1);
        return Spnego.ExtractResponseToken(setup1.SecurityBuffer);
    }

    /// <summary>
    /// Relay client side (ntlmrelayx): forwards the victim's NTLM AUTHENTICATE (Type 3) and optional
    /// SPNEGO mechListMIC to the target in the second SESSION_SETUP, and returns the target's NT status
    /// (SUCCESS means the relay authenticated as the victim against the target).
    /// </summary>
    public uint RelayAuthenticate(byte[] victimType3, byte[]? victimMechListMic)
    {
        byte[] spnegoResp = Spnego.WrapResponseToken(victimType3, victimMechListMic);
        (_, byte[] response2) = SendSessionSetup(spnegoResp, _sessionId);

        var header2 = new Smb2Header();
        header2.Unpack(response2);
        return header2.Status;
    }

    /// <summary>The session id the target assigned during the relayed SESSION_SETUP.</summary>
    public ulong SessionId => _sessionId;

    /// <summary>
    /// Runs the credential-less NTLM-info probe (impacket <c>DumpNTLMInfo.py</c>): an
    /// anonymous SESSION_SETUP whose CHALLENGE discloses the host/domain/DNS names and OS
    /// build, followed by a blank-credential AUTHENTICATE to test whether a null session is
    /// allowed. Call after <see cref="Negotiate"/>. No signing key is derived (there is no
    /// authenticated session), so nothing here is signed — matching a pre-auth probe.
    /// </summary>
    public Smb2NtlmInfoResult ProbeNtlmInfo()
    {
        var ntlm = new NtlmClient();

        // Round 1: anonymous NTLM NEGOTIATE (Type 1), empty user/workstation, like the probe.
        byte[] spnegoInit = Spnego.WrapInitialToken(ntlm.CreateNegotiate());
        (byte[] request1, byte[] response1) = SendSessionSetup(spnegoInit, sessionId: 0);

        var header1 = new Smb2Header();
        header1.Unpack(response1);
        _sessionId = header1.SessionId;

        var setup1 = new Smb2SessionSetupResponse();
        setup1.Unpack(response1);
        byte[] challengeBytes = Spnego.ExtractResponseToken(setup1.SecurityBuffer);
        NtlmChallenge challenge = NtlmChallenge.Parse(challengeBytes);

        // Round 2: a true anonymous (null-session) AUTHENTICATE (Type 3) — empty NT response
        // + NEGOTIATE_ANONYMOUS. A DC that forbids null sessions answers LOGON_FAILURE; one
        // that allows it answers SUCCESS.
        byte[] nullAuth = ntlm.CreateNullSessionAuthenticate();
        byte[] spnegoResp = Spnego.WrapResponseToken(nullAuth);
        (byte[] request2, byte[] response2) = SendSessionSetup(spnegoResp, _sessionId);

        var header2 = new Smb2Header();
        header2.Unpack(response2);

        return new Smb2NtlmInfoResult
        {
            Challenge = challenge,
            NullSessionStatus = header2.Status,
            ChallengeRequest = request1,
            ChallengeResponse = response1,
            NullSessionRequest = request2,
            NullSessionResponse = response2,
        };
    }

    /// <summary>Connects to a share by UNC path (e.g. <c>\\host\share</c>), signed.</summary>
    public Smb2TreeConnectResult TreeConnect(string uncPath)
    {
        var body = new Smb2TreeConnectRequest { Path = uncPath };
        var header = new Smb2Header
        {
            Command = (ushort)Smb2Command.TreeConnect,
            MessageId = _messageId,
            SessionId = _sessionId,
        };
        ushort charge = ApplyCredits(header);

        byte[] request = SignIfKeyed(Assemble(header, body.Pack()));
        _transport.SendMessage(request);
        byte[] response = ReceiveFinal();

        var responseHeader = new Smb2Header();
        responseHeader.Unpack(response);
        AccountCredits(charge, responseHeader);

        var parsed = new Smb2TreeConnectResponse();
        if (responseHeader.Status == NtStatus.Success)
        {
            parsed.Unpack(response);
        }

        // An encrypted session authenticates each response via the TRANSFORM_HEADER's AEAD tag (already
        // verified on decrypt), so the inner PDU is not CMAC-signed — treat decryption as the proof.
        bool signatureValid = _transform is not null
            || (_signingKey is not null && Smb2Crypto.Verify(_signingKey, response, _signingAlgo));

        return new Smb2TreeConnectResult
        {
            Status = responseHeader.Status,
            TreeId = responseHeader.TreeId,
            Response = parsed,
            ServerSignatureValid = signatureValid,
            RequestBytes = request,
            ResponseBytes = response,
        };
    }

    /// <summary>Disconnects a tree previously connected with <see cref="TreeConnect"/>.</summary>
    public uint TreeDisconnect(uint treeId)
    {
        var header = new Smb2Header
        {
            Command = (ushort)Smb2Command.TreeDisconnect,
            MessageId = _messageId,
            SessionId = _sessionId,
            TreeId = treeId,
        };
        ushort charge = ApplyCredits(header);

        var body = new ByteWriter(ByteOrder.Little);
        body.WriteUInt16(4); // StructureSize
        body.WriteUInt16(0); // Reserved

        byte[] request = SignIfKeyed(Assemble(header, body.ToArray()));
        _transport.SendMessage(request);
        byte[] response = ReceiveFinal();

        var responseHeader = new Smb2Header();
        responseHeader.Unpack(response);
        AccountCredits(charge, responseHeader);
        return responseHeader.Status;
    }

    /// <summary>Opens (or creates) a file on a connected tree.</summary>
    public Smb2CreateResult Create(
        uint treeId,
        string path,
        Smb2AccessMask access = Smb2AccessMask.FileGenericRead,
        Smb2CreateDisposition disposition = Smb2CreateDisposition.Open,
        Smb2CreateOptions options = Smb2CreateOptions.NonDirectoryFile,
        bool fileCreateContexts = true)
    {
        var body = new Smb2CreateRequest
        {
            Path = path,
            DesiredAccess = access,
            CreateDisposition = disposition,
            CreateOptions = options,
            // A real client sends MxAc + QFid on a file/disk open. On a named-pipe open (DCERPC over
            // IPC$) those disk-oriented contexts don't belong, so the pipe transport opts out and its
            // bytes stay as before.
            RequestMaximalAccess = fileCreateContexts,
            RequestOnDiskId = fileCreateContexts,
            // A real client requests a lease on a file open (not on a named-pipe open).
            RequestLease = fileCreateContexts,
        };

        (byte[] response, Smb2Header header) = Exchange(Smb2Command.Create, treeId, body.Pack());
        var parsed = new Smb2CreateResponse();
        if (header.Status == NtStatus.Success)
        {
            parsed.Unpack(response);
        }

        return new Smb2CreateResult { Status = header.Status, Response = parsed };
    }

    /// <summary>Reads <paramref name="length"/> bytes at <paramref name="offset"/> from an open FileId.</summary>
    public Smb2ReadResult Read(uint treeId, byte[] fileId, long offset, int length)
    {
        var body = new Smb2ReadRequest
        {
            FileId = fileId,
            Offset = (ulong)offset,
            Length = (uint)length,
        };

        // READ charges credits on the expected receive size (the response payload), not the tiny request.
        (byte[] response, Smb2Header header) = Exchange(Smb2Command.Read, treeId, body.Pack(), length);
        var parsed = new Smb2ReadResponse();
        if (header.Status == NtStatus.Success)
        {
            parsed.Unpack(response);
        }

        return new Smb2ReadResult { Status = header.Status, Data = parsed.Data };
    }

    /// <summary>Opens a directory and enumerates its entries (the dir/ls behavior).</summary>
    public IReadOnlyList<Smb2DirectoryEntry> ListDirectory(uint treeId, string path = "", string pattern = "*")
    {
        Smb2CreateResult dir = Create(
            treeId,
            path,
            Smb2AccessMask.FileGenericRead,
            Smb2CreateDisposition.Open,
            Smb2CreateOptions.DirectoryFile);
        if (!dir.Succeeded)
        {
            throw new IOException($"Could not open directory '{path}': {NtStatus.Describe(dir.Status)}");
        }

        try
        {
            var all = new List<Smb2DirectoryEntry>();
            // The scan continues across calls on the same handle until NO_MORE_FILES.
            for (int round = 0; round < 1024; round++)
            {
                var body = new Smb2QueryDirectoryRequest { FileId = dir.Response.FileId, SearchPattern = pattern };
                (byte[] response, Smb2Header header) = Exchange(Smb2Command.QueryDirectory, treeId, body.Pack());
                if (header.Status == NtStatus.NoMoreFiles)
                {
                    break;
                }

                if (header.Status != NtStatus.Success)
                {
                    throw new IOException($"QUERY_DIRECTORY failed: {NtStatus.Describe(header.Status)}");
                }

                all.AddRange(Smb2QueryDirectoryResponse.Parse(response, body.FileInformationClass));
            }

            return all;
        }
        finally
        {
            Close(treeId, dir.Response.FileId);
        }
    }

    /// <summary>Queries file-system volume info (serial + label) and size info for a connected tree.</summary>
    public (Smb2VolumeInfo Volume, Smb2FsSizeInfo Size) QueryFileSystemInfo(uint treeId)
    {
        Smb2CreateResult root = Create(
            treeId, string.Empty, Smb2AccessMask.FileGenericRead, Smb2CreateDisposition.Open, Smb2CreateOptions.DirectoryFile);
        if (!root.Succeeded)
        {
            throw new IOException($"Could not open share root: {NtStatus.Describe(root.Status)}");
        }

        try
        {
            byte[] volume = QueryInfo(treeId, root.Response.FileId, Smb2InfoType.FileSystem, (byte)Smb2FsInfoType.VolumeInformation);
            byte[] size = QueryInfo(treeId, root.Response.FileId, Smb2InfoType.FileSystem, (byte)Smb2FsInfoType.SizeInformation);
            return (Smb2QueryInfoResponse.ParseVolumeInfo(volume), Smb2QueryInfoResponse.ParseFsSizeInfo(size));
        }
        finally
        {
            Close(treeId, root.Response.FileId);
        }
    }

    /// <summary>Issues a QUERY_INFO on an open handle and returns the output buffer.</summary>
    public byte[] QueryInfo(uint treeId, byte[] fileId, Smb2InfoType infoType, byte infoClass)
    {
        var body = new Smb2QueryInfoRequest { InfoType = infoType, FileInfoClass = infoClass, FileId = fileId };
        (byte[] response, Smb2Header header) = Exchange(Smb2Command.QueryInfo, treeId, body.Pack());
        if (header.Status != NtStatus.Success)
        {
            throw new IOException($"QUERY_INFO failed: {NtStatus.Describe(header.Status)}");
        }

        return Smb2QueryInfoResponse.ExtractOutput(response);
    }

    /// <summary>
    /// Issues a SET_INFO on an open handle, writing <paramref name="buffer"/> for the given info
    /// type/class (e.g. FileBasicInformation to change attributes). Returns the NT status.
    /// </summary>
    public uint SetInfo(uint treeId, byte[] fileId, Smb2InfoType infoType, byte infoClass, byte[] buffer)
    {
        var body = new Smb2SetInfoRequest { InfoType = infoType, FileInfoClass = infoClass, FileId = fileId, Buffer = buffer };
        (_, Smb2Header header) = Exchange(Smb2Command.SetInfo, treeId, body.Pack());
        return header.Status;
    }

    /// <summary>Writes <paramref name="data"/> at <paramref name="offset"/> to an open FileId; returns bytes written.</summary>
    public uint Write(uint treeId, byte[] fileId, long offset, byte[] data)
    {
        var body = new Smb2WriteRequest { FileId = fileId, Offset = (ulong)offset, Data = data };
        (byte[] response, Smb2Header header) = Exchange(Smb2Command.Write, treeId, body.Pack(), data.Length);
        if (header.Status != NtStatus.Success)
        {
            return 0;
        }

        var parsed = new Smb2WriteResponse();
        parsed.Unpack(response);
        return parsed.Count;
    }

    /// <summary>Closes an open FileId.</summary>
    public uint Close(uint treeId, byte[] fileId)
    {
        // POSTQUERY_ATTRIB: a real Windows client requests the final attributes on close (impacket sends
        // Flags = 0). We discard the returned attributes, but the flag itself matches Windows on the wire.
        var body = new Smb2CloseRequest { FileId = fileId, Flags = Smb2CloseRequest.PostQueryAttrib };
        (_, Smb2Header header) = Exchange(Smb2Command.Close, treeId, body.Pack());
        return header.Status;
    }

    /// <summary>Issues an FSCTL/IOCTL (e.g. FSCTL_PIPE_TRANSCEIVE for DCERPC) and returns the output buffer.</summary>
    public Smb2IoctlResult Ioctl(uint treeId, byte[] fileId, uint ctlCode, byte[] input, uint maxOutput = 65536)
    {
        var body = new Smb2IoctlRequest
        {
            CtlCode = ctlCode,
            FileId = fileId,
            Input = input,
            MaxOutputResponse = maxOutput,
        };

        // IOCTL charges on the larger of the input and the expected output (MS-SMB2 3.1.5.2).
        int ioctlPayload = Math.Max(input.Length, (int)maxOutput);
        (byte[] response, Smb2Header header) = Exchange(Smb2Command.Ioctl, treeId, body.Pack(), ioctlPayload);
        var parsed = new Smb2IoctlResponse();
        if (header.Status == NtStatus.Success || header.Status == NtStatus.BufferOverflow)
        {
            parsed.Unpack(response);
        }

        return new Smb2IoctlResult { Status = header.Status, Output = parsed.Output };
    }

    /// <summary>Opens a file, reads it in full (looping over READ), and closes it.</summary>
    public byte[] ReadFile(uint treeId, string path) => ReadFile(treeId, path, out _);

    /// <summary>
    /// Reads a whole file, also returning the CREATE result (so callers can observe the server's
    /// create-context responses — MxAc maximal access, QFid on-disk id).
    /// </summary>
    public byte[] ReadFile(uint treeId, string path, out Smb2CreateResult create)
    {
        create = Create(treeId, path);
        if (!create.Succeeded)
        {
            throw new IOException($"CREATE failed for '{path}': {NtStatus.Describe(create.Status)}");
        }

        try
        {
            var data = new List<byte>();
            ulong size = create.Response.EndOfFile;
            // Read in large chunks like a real client (up to 1 MiB, capped by the server's MaxReadSize),
            // which makes each READ charge multiple credits (MS-SMB2 3.1.5.2) — not 64 KiB at a time.
            int chunk = (int)Math.Min(1024 * 1024u, _maxReadSize == 0 ? 65536u : _maxReadSize);
            long offset = 0;
            while ((ulong)offset < size)
            {
                int want = (int)Math.Min((ulong)chunk, size - (ulong)offset);
                Smb2ReadResult read = Read(treeId, create.Response.FileId, offset, want);
                if (!read.Succeeded || read.Data.Length == 0)
                {
                    break;
                }

                data.AddRange(read.Data);
                offset += read.Data.Length;
            }

            return data.ToArray();
        }
        finally
        {
            Close(treeId, create.Response.FileId);
        }
    }

    /// <summary>
    /// Deletes <paramref name="path"/> on a connected tree by opening it with DELETE access and
    /// FILE_DELETE_ON_CLOSE, then closing the handle (the SMB2 delete pattern impacket's
    /// <c>deleteFile</c> uses). Returns the CREATE status (Success if the open+delete took).
    /// </summary>
    public uint DeleteFile(uint treeId, string path)
    {
        Smb2CreateResult create = Create(
            treeId,
            path,
            Smb2AccessMask.Delete,
            Smb2CreateDisposition.Open,
            Smb2CreateOptions.NonDirectoryFile | Smb2CreateOptions.DeleteOnClose);
        if (!create.Succeeded)
        {
            return create.Status;
        }

        Close(treeId, create.Response.FileId);
        return NtStatus.Success;
    }

    /// <summary>
    /// Uploads a whole file (the smbclient <c>put</c> path): CREATE with FILE_OVERWRITE_IF and
    /// FILE_GENERIC_WRITE, WRITE the content in MaxWriteSize-capped chunks (a real client writes
    /// large blocks, charging multiple credits), then CLOSE. Returns the CREATE status.
    /// </summary>
    public uint WriteFile(uint treeId, string path, byte[] data)
    {
        Smb2CreateResult create = Create(
            treeId,
            path,
            Smb2AccessMask.FileGenericWrite,
            Smb2CreateDisposition.OverwriteIf,
            Smb2CreateOptions.NonDirectoryFile);
        if (!create.Succeeded)
        {
            return create.Status;
        }

        try
        {
            int chunk = (int)Math.Min(1024 * 1024u, _maxWriteSize == 0 ? 65536u : _maxWriteSize);
            long offset = 0;
            while (offset < data.Length)
            {
                int want = (int)Math.Min(chunk, data.Length - offset);
                byte[] slice = data[(int)offset..((int)offset + want)];
                // Write returns the server's byte count (0 on failure), not an NT status.
                uint written = Write(treeId, create.Response.FileId, offset, slice);
                if (written == 0)
                {
                    return 0xC00000E9u; // STATUS_UNEXPECTED_IO_ERROR (Write collapsed the real status to a 0 count)
                }

                offset += written;
            }

            return NtStatus.Success;
        }
        finally
        {
            Close(treeId, create.Response.FileId);
        }
    }

    /// <summary>
    /// Creates a directory (the smbclient <c>mkdir</c> path): CREATE with FILE_CREATE disposition and
    /// FILE_DIRECTORY_FILE. Returns the CREATE status (Success if it was created).
    /// </summary>
    public uint MakeDirectory(uint treeId, string path)
    {
        Smb2CreateResult create = Create(
            treeId,
            path,
            Smb2AccessMask.FileGenericWrite | Smb2AccessMask.FileReadAttributes,
            Smb2CreateDisposition.Create,
            Smb2CreateOptions.DirectoryFile);
        if (!create.Succeeded)
        {
            return create.Status;
        }

        Close(treeId, create.Response.FileId);
        return NtStatus.Success;
    }

    /// <summary>
    /// Removes a directory (the smbclient <c>rmdir</c> path): open it with DELETE access,
    /// FILE_DIRECTORY_FILE and FILE_DELETE_ON_CLOSE, then CLOSE. Returns the CREATE status.
    /// </summary>
    public uint RemoveDirectory(uint treeId, string path)
    {
        Smb2CreateResult create = Create(
            treeId,
            path,
            Smb2AccessMask.Delete,
            Smb2CreateDisposition.Open,
            Smb2CreateOptions.DirectoryFile | Smb2CreateOptions.DeleteOnClose);
        if (!create.Succeeded)
        {
            return create.Status;
        }

        Close(treeId, create.Response.FileId);
        return NtStatus.Success;
    }

    /// <summary>
    /// Renames/moves a file (the smbclient <c>rename</c> path): open the source with DELETE access,
    /// SET_INFO FILE_RENAME_INFORMATION to the new path, then CLOSE. Returns the SET_INFO status
    /// (or the CREATE status if the open failed).
    /// </summary>
    public uint Rename(uint treeId, string path, string newPath, bool replaceIfExists = true)
    {
        Smb2CreateResult create = Create(
            treeId,
            path,
            Smb2AccessMask.Delete | Smb2AccessMask.Synchronize | Smb2AccessMask.FileReadAttributes,
            Smb2CreateDisposition.Open,
            Smb2CreateOptions.NonDirectoryFile);
        if (!create.Succeeded)
        {
            return create.Status;
        }

        try
        {
            byte[] buffer = FileRenameInformation.Build(newPath, replaceIfExists);
            return SetInfo(treeId, create.Response.FileId, Smb2InfoType.File, FileInformationClass.FileRenameInformation, buffer);
        }
        finally
        {
            Close(treeId, create.Response.FileId);
        }
    }

    private (byte[] Response, Smb2Header Header) Exchange(Smb2Command command, uint treeId, byte[] body, int dataPayload = 0)
    {
        var header = new Smb2Header
        {
            Command = (ushort)command,
            MessageId = _messageId,
            SessionId = _sessionId,
            TreeId = treeId,
        };
        ushort charge = ApplyCredits(header, dataPayload);

        byte[] request = SignIfKeyed(Assemble(header, body));
        _transport.SendMessage(request);
        byte[] response = ReceiveFinal();

        var responseHeader = new Smb2Header();
        responseHeader.Unpack(response);
        AccountCredits(charge, responseHeader);
        return (response, responseHeader);
    }

    /// <summary>
    /// Receives a response, skipping SMB2 async interim replies (STATUS_PENDING):
    /// the server sends those while it works and follows with the real response
    /// carrying the same MessageId.
    /// </summary>
    private byte[] ReceiveFinal()
    {
        while (true)
        {
            byte[] response = _transport.ReceiveMessage();
            if (_transform is not null && Smb2Transform.IsEncrypted(response))
            {
                response = _transform.Decrypt(response);
            }

            var header = new Smb2Header();
            header.Unpack(response);

            // Skip an unsolicited OPLOCK_BREAK / LEASE_BREAK notification (MS-SMB2 2.2.23): the server
            // sends it out of band (not a reply to our request) when another client contends for a lease
            // we hold. We request leases but don't cache, so there is nothing to flush; keep waiting for
            // the actual response rather than mistaking the notification for it. (Single-client lab opens
            // essentially never see one; this just keeps the receive loop from desyncing if they do.)
            if (header.Command == (ushort)Smb2Command.OplockBreak)
            {
                continue;
            }

            if (header.Status != NtStatus.Pending)
            {
                return response;
            }
        }
    }

    /// <summary>
    /// Enables SMB 3.x session encryption when the caller opted in (<see cref="EncryptionRequested"/>)
    /// and the server selected a cipher during NEGOTIATE. Derives the client→server / server→client
    /// cipher keys from the session key and the session's preauth hash (MS-SMB2 3.1.4.2).
    /// </summary>
    private void TryEnableEncryption(byte[] sessionKey)
    {
        if (!EncryptionRequested || _cipher == 0)
        {
            return;
        }

        int keyBits = Smb2Transform.KeyBits(_cipher);
        if (keyBits == 0)
        {
            return;
        }

        byte[] encryptKey = Smb2Crypto.Smb311EncryptionKey(sessionKey, _preauthHash, keyBits);
        byte[] decryptKey = Smb2Crypto.Smb311DecryptionKey(sessionKey, _preauthHash, keyBits);
        _transform = new Smb2Transform(encryptKey, decryptKey, _cipher, _sessionId);
    }

    private (byte[] Request, byte[] Response) SendSessionSetup(byte[] securityBuffer, ulong sessionId)
    {
        var header = new Smb2Header
        {
            Command = (ushort)Smb2Command.SessionSetup,
            MessageId = _messageId,
            SessionId = sessionId,
        };
        ushort charge = ApplyCredits(header);

        var body = new Smb2SessionSetupRequest { SecurityBuffer = securityBuffer };
        byte[] request = Assemble(header, body.Pack());
        _transport.SendMessage(request);
        byte[] response = _transport.ReceiveMessage();

        var responseHeader = new Smb2Header();
        responseHeader.Unpack(response);
        AccountCredits(charge, responseHeader);
        return (request, response);
    }

    // Prepares an operational PDU for the wire: when session encryption is active it is wrapped in a
    // TRANSFORM_HEADER (the AEAD tag provides integrity, so it is NOT also CMAC-signed); otherwise it is
    // signed when a signing key exists. The returned bytes are what actually goes on the wire.
    private byte[] SignIfKeyed(byte[] message)
    {
        if (_transform is not null)
        {
            return _transform.Encrypt(message);
        }

        return _signingKey is null ? message : Smb2Crypto.Sign(_signingKey, message, _signingAlgo);
    }

    private static byte[] Assemble(Smb2Header header, byte[] body)
    {
        var writer = new ByteWriter(ByteOrder.Little);
        writer.WriteBytes(header.Pack());
        writer.WriteBytes(body);
        return writer.ToArray();
    }

    public void Dispose() => _transport.Dispose();
}

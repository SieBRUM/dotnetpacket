namespace DotNetPacket.Protocols.Krb5;

/// <summary>
/// Kerberos v5 (RFC 4120) constants used by the AS exchange. Values mirror impacket's
/// <c>impacket.krb5.constants</c>.
/// </summary>
public static class Krb5Constants
{
    // Application tag numbers (the [APPLICATION n] wrapping each message).
    public const int AsReq = 10;
    public const int AsRep = 11;
    public const int ApReq = 14;
    public const int TgsReq = 12;
    public const int TgsRep = 13;
    public const int Authenticator = 2;
    public const int KrbError = 30;

    public const int Pvno = 5;

    // PrincipalName name-types: NT_PRINCIPAL = 1, NT_SRV_INST = 2 (SPN components).
    public const int NtPrincipal = 1;
    public const int NtSrvInst = 2;

    // PA-DATA types.
    public const int PaTgsReq = 1;
    public const int PaEncTimestamp = 2;
    public const int PaPacRequest = 128;

    /// <summary>
    /// KDC-Options for a TGS-REQ as impacket sends: forwardable (1) + renewable (8) + canonicalize
    /// (15) + renewable-ok (27) = 0x40810010.
    /// </summary>
    public static readonly byte[] KdcOptionsTgs = { 0x40, 0x81, 0x00, 0x10 };

    // Encryption types (RFC 3961 / 4120).
    public const int Rc4Hmac = 23;

    /// <summary>RC4-HMAC-EXP (exportable, 40-bit) — etype 24. A real Windows client still advertises
    /// it in its AS-REQ etype list even though it is never selected; included only so our advertised
    /// list matches a modern Windows logon rather than a single-etype tool request.</summary>
    public const int Rc4HmacExp = 24;

    /// <summary>RC4-HMAC keyed checksum type (KERB_CHECKSUM_HMAC_MD5, -138).</summary>
    public const int Rc4HmacChecksumType = -138;
    public const int Aes128CtsHmacSha1 = 17;
    public const int Aes256CtsHmacSha1 = 18;

    /// <summary>HMAC-SHA1-96-AES128 keyed checksum type (RFC 3962), paired with etype 17.</summary>
    public const int HmacSha1Aes128ChecksumType = 15;

    /// <summary>HMAC-SHA1-96-AES256 keyed checksum type (RFC 3962), paired with etype 18.</summary>
    public const int HmacSha1Aes256ChecksumType = 16;

    // PA-DATA type carrying the KDC's supported etypes + salts (the authoritative AES salt source).
    public const int PaEtypeInfo2 = 19;

    // S4U (MS-SFU) pa-data types.
    public const int PaForUser = 129;      // S4U2self: PA-FOR-USER
    public const int PaPacOptions = 167;   // S4U2proxy: PA-PAC-OPTIONS

    // PrincipalName name-type NT-UNKNOWN (0) — the S4U2self sname (the requesting service's own name).
    public const int NtUnknown = 0;

    /// <summary>S4U2self KDC-Options: forwardable (1) + renewable (8) + canonicalize (15) = 0x40810000.</summary>
    public static readonly byte[] KdcOptionsS4u2Self = { 0x40, 0x81, 0x00, 0x00 };

    /// <summary>S4U2proxy KDC-Options: + cname-in-addl-tkt (14) = 0x40830000.</summary>
    public static readonly byte[] KdcOptionsS4u2Proxy = { 0x40, 0x83, 0x00, 0x00 };

    /// <summary>PA-PAC-OPTIONS flags with resource-based-constrained-delegation (bit 3) set = 0x10000000.</summary>
    public static readonly byte[] PacOptionsRbcd = { 0x10, 0x00, 0x00, 0x00 };

    /// <summary>
    /// The etypes a client offers, in impacket's preference order: AES-256, AES-128, RC4. The KDC
    /// picks one and (for AES) returns the matching salt in PA-ETYPE-INFO2.
    /// </summary>
    public static readonly int[] DefaultEtypes = { Aes256CtsHmacSha1, Aes128CtsHmacSha1, Rc4Hmac };

    /// <summary>
    /// The etype list a modern Windows client advertises in the req-body of a password AS-REQ, in
    /// preference order: AES-256, AES-128, RC4-HMAC, RC4-HMAC-EXP. We send this (not a single etype)
    /// on the password getTGT path so the AS-REQ looks like a real logon; impacket advertises only the
    /// one cipher it is using, which is a tool tell (see docs/WIRE_DIFF.md). We still PRE-AUTH with the
    /// single strongest etype the KDC offered in PA-ETYPE-INFO2, so the KDC selects that same etype for
    /// the reply (nothing stronger exists for the account) and the enc-part stays decryptable. A real
    /// Windows client additionally advertises Microsoft-specific negative etypes (e.g. -135); we keep to
    /// the standard RFC etypes to avoid lab edge-cases. Overpass-the-hash (-hashes / -aesKey) keeps the
    /// single etype it holds a key for, since it could not decrypt a reply in a stronger etype.
    /// </summary>
    public static readonly int[] WindowsPreauthEtypes = { Aes256CtsHmacSha1, Aes128CtsHmacSha1, Rc4Hmac, Rc4HmacExp };

    // A handful of KDC error codes we care about for AS-REP roasting.
    public const int KdcErrPreauthFailed = 24;
    public const int KdcErrPreauthRequired = 25;
    public const int KdcErrCPrincipalUnknown = 6;
    public const int KdcErrEtypeNoSupp = 14;
    public const int KdcErrClientRevoked = 18;

    /// <summary>
    /// KDC-Options for the AS-REQ, matching a modern Windows logon: forwardable (1) + renewable (8) +
    /// canonicalize (15) + renewable-ok (27) = 0x40810010 (the same value our TGS-REQ already uses).
    /// impacket's getKerberosTGT sends forwardable + renewable + proxiable (0x50800000) instead — no
    /// canonicalize, no renewable-ok — so the AS-REQ option bits are an impacket tell (docs/WIRE_DIFF.md).
    /// </summary>
    public static readonly byte[] KdcOptionsAsReq = { 0x40, 0x81, 0x00, 0x10 };

    public static string DescribeError(int code) => code switch
    {
        KdcErrCPrincipalUnknown => "KDC_ERR_C_PRINCIPAL_UNKNOWN (no such user)",
        KdcErrPreauthFailed => "KDC_ERR_PREAUTH_FAILED (wrong password / bad pre-auth)",
        KdcErrEtypeNoSupp => "KDC_ERR_ETYPE_NOSUPP (no supported etype)",
        KdcErrPreauthRequired => "KDC_ERR_PREAUTH_REQUIRED (pre-auth required — not roastable)",
        KdcErrClientRevoked => "KDC_ERR_CLIENT_REVOKED (account disabled/locked)",
        _ => $"KDC error {code}",
    };
}

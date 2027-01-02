namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>DCERPC PDU types (DCE 1.1 / MS-RPCE 2.2.2.3).</summary>
public enum DcerpcPduType : byte
{
    Request = 0,
    Response = 2,
    Fault = 3,
    Bind = 11,
    BindAck = 12,
    BindNak = 13,
    AlterContext = 14,
    AlterContextResp = 15,
    Auth3 = 16,
}

/// <summary>DCERPC PFC (fragment) flags (DCE 1.1).</summary>
[Flags]
public enum DcerpcPfcFlags : byte
{
    FirstFragment = 0x01,
    LastFragment = 0x02,
    PendingCancel = 0x04,
    SupportHeaderSign = 0x04,
    Concurrent = 0x08,
    DidNotExecute = 0x20,
    Maybe = 0x40,
    ObjectUuid = 0x80,
}

/// <summary>Well-known DCERPC identifiers and defaults.</summary>
public static class Dcerpc
{
    /// <summary>Little-endian / ASCII / IEEE data representation (MS-RPCE 2.2.2.3).</summary>
    public static readonly byte[] LittleEndianDataRepresentation = { 0x10, 0x00, 0x00, 0x00 };

    public const ushort DefaultMaxFrag = 4280;

    /// <summary>The NDR (version 2.0) transfer syntax UUID.</summary>
    public static readonly Guid NdrTransferSyntax = new("8a885d04-1ceb-11c9-9fe8-08002b104860");
    public const ushort NdrVersionMajor = 2;
    public const ushort NdrVersionMinor = 0;

    /// <summary>
    /// The NDR64 transfer syntax UUID (version 1.0). Offered as a second presentation
    /// context to probe for a 64-bit RPC runtime (impacket's getarch): a modern x64
    /// Windows host accepts it; a 32-bit host or a non-Windows stack (e.g. Samba) rejects
    /// that context with provider_rejection / transfer-syntaxes-not-supported.
    /// </summary>
    public static readonly Guid Ndr64TransferSyntax = new("71710533-beba-4937-8319-b5dbef9ccc36");
    public const ushort Ndr64VersionMajor = 1;
    public const ushort Ndr64VersionMinor = 0;

    /// <summary>
    /// The bind-time feature negotiation (BTFN) "transfer syntax" a modern Windows RPC runtime offers
    /// as an extra presentation context (MS-RPCE 3.3.1.5.3 / 2.2.2.14). It is not a real syntax: the
    /// low bytes carry the requested feature bits — <c>0x0300</c> asks for both
    /// SEC_CTX_MULTIPLEXING (0x01) and KEEP_CONNECTION_ON_ORPHAN (0x02) — and the server answers in the
    /// bind-ack with a negotiate_ack carrying the features it supports. impacket never offers it, so a
    /// bind with no BTFN context is a tool tell (see docs/WIRE_DIFF.md).
    /// </summary>
    public static readonly Guid BtfnTransferSyntax = new("6cb71c2c-9812-4540-0300-000000000000");
    public const ushort BtfnVersionMajor = 1;
    public const ushort BtfnVersionMinor = 0;

    /// <summary>Authentication service id: NTLMSSP (MS-RPCE 2.2.1.1.7, RPC_C_AUTHN_WINNT).</summary>
    public const byte AuthTypeNtlm = 0x0A;

    /// <summary>Authentication service id: SPNEGO/Kerberos (MS-RPCE 2.2.1.1.7, RPC_C_AUTHN_GSS_NEGOTIATE).</summary>
    public const byte AuthTypeGssNegotiate = 0x09;
}

/// <summary>DCERPC authentication level (MS-RPCE 2.2.1.1.8 / RPC_C_AUTHN_LEVEL_*).</summary>
public enum DcerpcAuthLevel : byte
{
    /// <summary>No per-PDU protection (the default for the unauthenticated bind path).</summary>
    None = 0,

    /// <summary>Connect: authenticate at bind only.</summary>
    Connect = 2,

    /// <summary>Packet integrity: every PDU carries a signature (RPC_C_AUTHN_LEVEL_PKT_INTEGRITY).</summary>
    PacketIntegrity = 5,

    /// <summary>Packet privacy: every PDU stub is sealed and signed (RPC_C_AUTHN_LEVEL_PKT_PRIVACY).</summary>
    PacketPrivacy = 6,
}

/// <summary>A DCERPC interface: its abstract-syntax UUID, version, and default named pipe.</summary>
public sealed record DcerpcInterface(string Name, Guid Uuid, ushort VersionMajor, ushort VersionMinor, string Pipe)
{
    // A few read-only / enumeration interfaces available on a typical server.
    public static readonly DcerpcInterface Srvsvc =
        new("srvsvc", new Guid("4b324fc8-1670-01d3-1278-5a47bf6ee188"), 3, 0, "srvsvc");

    public static readonly DcerpcInterface Wkssvc =
        new("wkssvc", new Guid("6bffd098-a112-3610-9833-46c3f87e345a"), 1, 0, "wkssvc");

    public static readonly DcerpcInterface Lsarpc =
        new("lsarpc", new Guid("12345778-1234-abcd-ef00-0123456789ab"), 0, 0, "lsarpc");

    public static readonly DcerpcInterface Samr =
        new("samr", new Guid("12345778-1234-abcd-ef00-0123456789ac"), 1, 0, "samr");

    public static readonly DcerpcInterface Svcctl =
        new("svcctl", new Guid("367abb81-9844-35f1-ad32-98f038001003"), 2, 0, "svcctl");

    public static readonly DcerpcInterface Winreg =
        new("winreg", new Guid("338cd001-2244-31f1-aaaa-900038001003"), 1, 0, "winreg");

    /// <summary>
    /// The Netlogon remote protocol (MS-NRPC), reached over the <c>\netlogon</c> named pipe. Here only
    /// the unauthenticated DC-locator opnums (DsrGetDcNameEx) are used — nltest-style domain recon.
    /// </summary>
    public static readonly DcerpcInterface Netlogon =
        new("netlogon", new Guid("12345678-1234-abcd-ef00-01234567cffb"), 1, 0, "netlogon");

    /// <summary>
    /// The Task Scheduler service (ITaskSchedulerService, MS-TSCH), reached over the
    /// <c>\atsvc</c> named pipe. Used by atexec for remote command execution. Windows-only —
    /// Samba does not implement it.
    /// </summary>
    public static readonly DcerpcInterface Tsch =
        new("tsch", new Guid("86d35949-83c9-4044-b424-db363231fd0c"), 1, 0, "atsvc");

    /// <summary>
    /// The DCE remote-management interface (rpc_mgmt). It has no pipe of its own —
    /// it is bound over an existing endpoint (here the srvsvc pipe) — so it is not in
    /// <see cref="WellKnown"/>; its <c>Pipe</c> names the transport pipe to reach it.
    /// </summary>
    public static readonly DcerpcInterface Mgmt =
        new("mgmt", new Guid("afa8bd80-7d8a-11c9-bef4-08002b102989"), 1, 0, "srvsvc");

    /// <summary>
    /// The endpoint mapper (EPM / MS-RPCE). Reached over ncacn_ip_tcp on port 135; it
    /// maps interface UUIDs to the dynamic ports their services listen on.
    /// </summary>
    public static readonly DcerpcInterface Epm =
        new("epm", new Guid("e1af8308-5d1f-11c9-91a4-08002b14a0fa"), 3, 0, "epmapper");

    /// <summary>
    /// The directory replication service (DRSUAPI / MS-DRSR). Reached over ncacn_ip_tcp on a
    /// dynamic port (resolved via the endpoint mapper); its replication opnums are what DCSync
    /// (secretsdump's -use-vss alternative) drives to extract account secrets from a DC.
    /// </summary>
    public static readonly DcerpcInterface Drsuapi =
        new("drsuapi", new Guid("e3514235-4b06-11d1-ab04-00c04fc2dcd2"), 4, 0, "drsuapi");

    public static readonly IReadOnlyList<DcerpcInterface> WellKnown =
        new[] { Srvsvc, Wkssvc, Lsarpc, Samr, Svcctl, Winreg };

    public static DcerpcInterface? ByName(string name)
    {
        foreach (DcerpcInterface iface in WellKnown)
        {
            if (string.Equals(iface.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                return iface;
            }
        }

        return null;
    }

    /// <summary>Resolves a known interface name from its abstract-syntax UUID, or null if unknown.</summary>
    public static string? NameOf(Guid uuid)
    {
        foreach (DcerpcInterface iface in WellKnown)
        {
            if (iface.Uuid == uuid)
            {
                return iface.Name;
            }
        }

        if (uuid == Mgmt.Uuid)
        {
            return Mgmt.Name;
        }

        return uuid == Epm.Uuid ? Epm.Name : null;
    }
}

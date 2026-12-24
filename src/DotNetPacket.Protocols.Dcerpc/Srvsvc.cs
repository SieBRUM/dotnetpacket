namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>SMB share types (MS-SRVS 2.2.2.4, STYPE_*). The high byte carries special/temporary flags.</summary>
public enum ShareType : uint
{
    DiskTree = 0x00000000,
    PrintQueue = 0x00000001,
    Device = 0x00000002,
    Ipc = 0x00000003,
}

/// <summary>A SHARE_INFO_1 entry (MS-SRVS 2.2.4.23): name, type, and remark.</summary>
public sealed record ShareInfo1(string Name, uint RawType, string Remark)
{
    public ShareType Type => (ShareType)(RawType & 0x0FFFFFFF);

    public bool IsSpecial => (RawType & 0x80000000) != 0;
}

/// <summary>
/// A SHARE_INFO_2 record (MS-SRVS 2.2.4.23): the level-1 fields (name, type, remark) plus the
/// share's local filesystem <see cref="Path"/>, access permissions, and current/max connection
/// counts — the view that reveals where a share maps on disk.
/// </summary>
public sealed record ShareInfo2(
    string Name, uint RawType, string Remark, uint Permissions, uint MaxUses, uint CurrentUses, string Path, string Passwd)
{
    public ShareType Type => (ShareType)(RawType & 0x0FFFFFFF);

    public bool IsSpecial => (RawType & 0x80000000) != 0;
}

/// <summary>
/// A SHARE_INFO_502_I record (MS-SRVS 2.2.4.26): the level-2 fields plus the share's self-relative
/// security descriptor — the share-level ACL that governs who may connect. Exposes a compact
/// read-only summary (control flags, DACL presence, ACE count) without a full ACE walk.
/// </summary>
public sealed record ShareInfo502(
    string Name, uint RawType, string Remark, uint Permissions, uint MaxUses, uint CurrentUses,
    string Path, string Passwd, byte[] SecurityDescriptor)
{
    public ShareType Type => (ShareType)(RawType & 0x0FFFFFFF);

    public bool IsSpecial => (RawType & 0x80000000) != 0;

    /// <summary>SECURITY_DESCRIPTOR control flags (little-endian at offset 2), 0 if the SD is absent.</summary>
    public ushort Control => SecurityDescriptor.Length >= 4
        ? (ushort)(SecurityDescriptor[2] | (SecurityDescriptor[3] << 8)) : (ushort)0;

    /// <summary>SE_DACL_PRESENT (0x0004) with a non-zero OffsetDacl.</summary>
    public bool HasDacl => (Control & 0x0004) != 0 && OffsetDacl != 0;

    private uint OffsetDacl => SecurityDescriptor.Length >= 20
        ? BitConverter.ToUInt32(SecurityDescriptor, 16) : 0;

    /// <summary>The DACL's AceCount (self-relative SD -> ACL header), or 0 when no DACL is present.</summary>
    public int DaclAceCount
    {
        get
        {
            uint off = OffsetDacl;
            // ACL header: AclRevision(1) Sbz1(1) AclSize(2) AceCount(2) Sbz2(2); AceCount at +4.
            return HasDacl && off + 6 <= (uint)SecurityDescriptor.Length
                ? BitConverter.ToUInt16(SecurityDescriptor, (int)off + 4) : 0;
        }
    }
}

/// <summary>
/// A SESSION_INFO_1 record (MS-SRVS 2.2.4.12): an established SMB session to the server — the client
/// host, the user, how many files it has open, how long it has been up / idle (seconds), and the
/// user flags. This is the "who is connected to this server" view that <c>net session</c> / netview
/// enumerate. (Windows also offers levels 2/10/502; this uses level 1, which Samba supports — see
/// docs/WIRE_DIFF.md.)
/// </summary>
public sealed record SessionInfo1(
    string ClientName, string UserName, uint NumOpens, uint SecondsActive, uint SecondsIdle, uint UserFlags);

/// <summary>A SERVER_INFO_100 record (MS-SRVS 2.2.4.40): the platform id and server name only.</summary>
public sealed record ServerInfo100(uint PlatformId, string Name);

/// <summary>A SERVER_INFO_101 record (MS-SRVS 2.2.4.41): platform, name, OS version, server type.</summary>
public sealed record ServerInfo101(
    uint PlatformId,
    string Name,
    uint VersionMajor,
    uint VersionMinor,
    uint Type,
    string Comment);

/// <summary>
/// SERVER_INFO_102 (MS-SRVS 2.2.4.41) — the level-101 fields plus the server's tunable
/// announce/session settings: concurrent user limit, auto-disconnect timeout, hidden flag,
/// announce interval + delta, client-license count, and the user directory path.
/// </summary>
public sealed record ServerInfo102(
    uint PlatformId,
    string Name,
    uint VersionMajor,
    uint VersionMinor,
    uint Type,
    string Comment,
    uint Users,
    uint Disc,
    uint Hidden,
    uint Announce,
    uint AnnDelta,
    uint Licenses,
    string UserPath);

/// <summary>
/// Minimal srvsvc client (MS-SRVS). Port of the parts of impacket's
/// <c>dcerpc.v5.srvs</c> needed for recon — share enumeration and server info.
/// The pipe must already be bound to the srvsvc interface.
/// </summary>
/// <summary>
/// A TIME_OF_DAY_INFO record (MS-SRVS 2.2.4.95): the server's current clock, as returned by
/// NetrRemoteTOD. The timezone is minutes west of UTC; ElapsedSeconds is seconds since 1970-01-01 UTC.
/// </summary>
public sealed record RemoteTimeOfDay(
    uint ElapsedSeconds,
    uint Hours,
    uint Minutes,
    uint Seconds,
    int TimezoneMinutes,
    uint Day,
    uint Month,
    uint Year,
    uint Weekday);

public static class Srvsvc
{
    private const ushort OpnumNetrShareEnum = 15;
    private const ushort OpnumNetrServerGetInfo = 21;
    private const ushort OpnumNetrSessionEnum = 12;
    private const ushort OpnumNetrRemoteTOD = 28;

    /// <summary>
    /// NetrRemoteTOD (opnum 28): the server's current time of day (MS-SRVS 3.1.4.21). A real client
    /// (and Kerberos tooling) uses it to detect clock skew before an AS/TGS exchange. Port of impacket's
    /// <c>hNetrRemoteTOD</c>. ServerName is sent NULL.
    /// </summary>
    public static (RemoteTimeOfDay? Tod, uint Status) NetrRemoteTOD(DcerpcPipe pipe)
    {
        var ndr = new NdrWriter();
        ndr.WriteUInt32(0);   // ServerName (unique ptr, NULL)
        return ParseRemoteTod(pipe.Call(OpnumNetrRemoteTOD, ndr.ToArray()));
    }

    /// <summary>
    /// Parses a NetrRemoteTOD response: a unique pointer to TIME_OF_DAY_INFO (12 DWORDs) + NTSTATUS.
    /// Exposed for tests / offline analysis.
    /// </summary>
    public static (RemoteTimeOfDay? Tod, uint Status) ParseRemoteTod(byte[] stub)
    {
        var reader = new NdrReader(stub);
        if (reader.ReadReferent() == 0)   // BufferPtr
        {
            return (null, reader.ReadUInt32());
        }

        uint elapsed = reader.ReadUInt32();  // tod_elapsedt
        reader.ReadUInt32();                 // tod_msecs
        uint hours = reader.ReadUInt32();    // tod_hours
        uint mins = reader.ReadUInt32();     // tod_mins
        uint secs = reader.ReadUInt32();     // tod_secs
        reader.ReadUInt32();                 // tod_hunds
        int tz = (int)reader.ReadUInt32();   // tod_timezone (minutes west of UTC)
        reader.ReadUInt32();                 // tod_tinterval
        uint day = reader.ReadUInt32();      // tod_day
        uint month = reader.ReadUInt32();    // tod_month
        uint year = reader.ReadUInt32();     // tod_year
        uint weekday = reader.ReadUInt32();  // tod_weekday
        uint status = reader.ReadUInt32();   // return (NTSTATUS)

        return (new RemoteTimeOfDay(elapsed, hours, mins, secs, tz, day, month, year, weekday), status);
    }

    /// <summary>NetrServerGetInfo level 100 (MS-SRVS 3.1.4.17): the platform id and server name only.</summary>
    public static ServerInfo100 NetrServerGetInfo100(DcerpcPipe pipe)
    {
        var ndr = new NdrWriter();
        ndr.WriteUniqueString(null); // ServerName [in,string,unique]
        ndr.WriteUInt32(100);        // Level
        return ParseServerInfo100(pipe.Call(OpnumNetrServerGetInfo, ndr.ToArray()));
    }

    /// <summary>Parses a NetrServerGetInfo level-100 response stub (exposed for tests and offline analysis).</summary>
    public static ServerInfo100 ParseServerInfo100(byte[] stub)
    {
        var reader = new NdrReader(stub);
        reader.ReadUInt32();                 // union discriminant (Level == 100)
        if (reader.ReadReferent() == 0)
        {
            return new ServerInfo100(0, string.Empty);
        }

        uint platformId = reader.ReadUInt32();
        uint nameReferent = reader.ReadReferent();
        string name = nameReferent != 0 ? reader.ReadConformantVaryingString() : string.Empty;
        return new ServerInfo100(platformId, name);
    }

    /// <summary>NetrServerGetInfo level 101 (MS-SRVS 3.1.4.17): server name, OS version, and type.</summary>
    public static ServerInfo101 NetrServerGetInfo(DcerpcPipe pipe)
    {
        var ndr = new NdrWriter();
        ndr.WriteUniqueString(null); // ServerName [in,string,unique]
        ndr.WriteUInt32(101);        // Level
        byte[] stub = pipe.Call(OpnumNetrServerGetInfo, ndr.ToArray());
        return ParseServerInfo101(stub);
    }

    /// <summary>Parses a NetrServerGetInfo level-101 response stub (exposed for tests and offline analysis).</summary>
    public static ServerInfo101 ParseServerInfo101(byte[] stub)
    {
        var reader = new NdrReader(stub);
        reader.ReadUInt32();                 // union discriminant (Level == 101)
        uint infoReferent = reader.ReadReferent();
        if (infoReferent == 0)
        {
            return new ServerInfo101(0, string.Empty, 0, 0, 0, string.Empty);
        }

        uint platformId = reader.ReadUInt32();
        uint nameReferent = reader.ReadReferent();
        uint versionMajor = reader.ReadUInt32();
        uint versionMinor = reader.ReadUInt32();
        uint type = reader.ReadUInt32();
        uint commentReferent = reader.ReadReferent();

        string name = nameReferent != 0 ? reader.ReadConformantVaryingString() : string.Empty;
        string comment = commentReferent != 0 ? reader.ReadConformantVaryingString() : string.Empty;

        return new ServerInfo101(platformId, name, versionMajor, versionMinor, type, comment);
    }

    /// <summary>
    /// NetrServerGetInfo level 102 (MS-SRVS 3.1.4.17): the level-101 fields plus the server's
    /// announce/session tunables (user limit, auto-disconnect, hidden flag, announce interval,
    /// license count, user path). Port of impacket's <c>hNetrServerGetInfo</c> at level 102.
    /// </summary>
    public static ServerInfo102 NetrServerGetInfo102(DcerpcPipe pipe)
    {
        var ndr = new NdrWriter();
        ndr.WriteUniqueString(null); // ServerName [in,string,unique]
        ndr.WriteUInt32(102);        // Level
        byte[] stub = pipe.Call(OpnumNetrServerGetInfo, ndr.ToArray());
        return ParseServerInfo102(stub);
    }

    /// <summary>
    /// Parses a NetrServerGetInfo level-102 response stub: union tag (102) + a SERVER_INFO_102
    /// referent (platform id; name referent; version major/minor; type; comment referent; the six
    /// ULONG tunables; userpath referent), then the deferred name/comment/userpath buffers in
    /// field order. Exposed for tests / offline analysis.
    /// </summary>
    public static ServerInfo102 ParseServerInfo102(byte[] stub)
    {
        var reader = new NdrReader(stub);
        reader.ReadUInt32();                 // union discriminant (Level == 102)
        uint infoReferent = reader.ReadReferent();
        if (infoReferent == 0)
        {
            return new ServerInfo102(0, string.Empty, 0, 0, 0, string.Empty, 0, 0, 0, 0, 0, 0, string.Empty);
        }

        uint platformId = reader.ReadUInt32();
        uint nameReferent = reader.ReadReferent();
        uint versionMajor = reader.ReadUInt32();
        uint versionMinor = reader.ReadUInt32();
        uint type = reader.ReadUInt32();
        uint commentReferent = reader.ReadReferent();
        uint users = reader.ReadUInt32();
        uint disc = reader.ReadUInt32();
        uint hidden = reader.ReadUInt32();
        uint announce = reader.ReadUInt32();
        uint annDelta = reader.ReadUInt32();
        uint licenses = reader.ReadUInt32();
        uint userPathReferent = reader.ReadReferent();

        // Deferred conformant-varying buffers, in field order.
        string name = nameReferent != 0 ? reader.ReadConformantVaryingString() : string.Empty;
        string comment = commentReferent != 0 ? reader.ReadConformantVaryingString() : string.Empty;
        string userPath = userPathReferent != 0 ? reader.ReadConformantVaryingString() : string.Empty;

        return new ServerInfo102(
            platformId, name, versionMajor, versionMinor, type, comment,
            users, disc, hidden, announce, annDelta, licenses, userPath);
    }

    /// <summary>
    /// NetrShareEnum level 1 (MS-SRVS 3.1.4.8): enumerate the server's shares with
    /// name, type, and remark.
    /// </summary>
    public static IReadOnlyList<ShareInfo1> NetrShareEnum(DcerpcPipe pipe)
    {
        byte[] responseStub = pipe.Call(OpnumNetrShareEnum, BuildRequest());
        return ParseResponse(responseStub);
    }

    private static byte[] BuildRequest()
    {
        var ndr = new NdrWriter();
        ndr.WriteReferent(present: false);                 // ServerName (NULL => local)
        ndr.WriteUInt32(1);                                // InfoStruct.Level
        ndr.WriteUInt32(1);                                // SHARE_ENUM_UNION switch
        ndr.WriteReferent(present: true);                  // Level1 container pointer
        ndr.WriteUInt32(0);                                // container.EntriesRead
        ndr.WriteReferent(present: false);                 // container.Buffer (NULL)
        ndr.WriteUInt32(0xFFFFFFFF);                       // PreferedMaximumLength
        ndr.WriteReferent(present: false);                 // ResumeHandle (NULL)
        return ndr.ToArray();
    }

    /// <summary>Parses a NetrShareEnum level-1 response stub (exposed for tests and offline analysis).</summary>
    public static IReadOnlyList<ShareInfo1> ParseResponse(byte[] stub)
    {
        var reader = new NdrReader(stub);

        reader.ReadUInt32();                 // InfoStruct.Level
        reader.ReadUInt32();                 // SHARE_ENUM_UNION switch
        reader.ReadReferent();               // Level1 container pointer
        uint entriesRead = reader.ReadUInt32();
        uint bufferReferent = reader.ReadReferent();

        var shares = new List<ShareInfo1>();
        if (bufferReferent == 0 || entriesRead == 0)
        {
            return shares;
        }

        reader.ReadUInt32(); // conformant array MaxCount

        // First pass: the array elements (embedded pointers are referents only here).
        var nameRefs = new uint[entriesRead];
        var types = new uint[entriesRead];
        var remarkRefs = new uint[entriesRead];
        for (int i = 0; i < entriesRead; i++)
        {
            nameRefs[i] = reader.ReadReferent();
            types[i] = reader.ReadUInt32();
            remarkRefs[i] = reader.ReadReferent();
        }

        // Second pass: the deferred strings, in element order (name then remark).
        for (int i = 0; i < entriesRead; i++)
        {
            string name = nameRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            string remark = remarkRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            shares.Add(new ShareInfo1(name, types[i], remark));
        }

        return shares;
    }

    /// <summary>
    /// NetrShareEnum level 2 (MS-SRVS 3.1.4.8): enumerate shares with the level-1 fields plus each
    /// share's local path, permissions, and connection counts. Port of impacket's
    /// <c>hNetrShareEnum</c> at level 2.
    /// </summary>
    public static IReadOnlyList<ShareInfo2> NetrShareEnum2(DcerpcPipe pipe)
    {
        var ndr = new NdrWriter();
        ndr.WriteReferent(present: false);                 // ServerName (NULL => local)
        ndr.WriteUInt32(2);                                // InfoStruct.Level
        ndr.WriteUInt32(2);                                // SHARE_ENUM_UNION switch
        ndr.WriteReferent(present: true);                  // Level2 container pointer
        ndr.WriteUInt32(0);                                // container.EntriesRead
        ndr.WriteReferent(present: false);                 // container.Buffer (NULL)
        ndr.WriteUInt32(0xFFFFFFFF);                       // PreferedMaximumLength
        ndr.WriteReferent(present: false);                 // ResumeHandle (NULL)
        return ParseShareEnum2(pipe.Call(OpnumNetrShareEnum, ndr.ToArray()));
    }

    /// <summary>Parses a NetrShareEnum level-2 response stub (exposed for tests and offline analysis).</summary>
    public static IReadOnlyList<ShareInfo2> ParseShareEnum2(byte[] stub)
    {
        var reader = new NdrReader(stub);

        reader.ReadUInt32();                 // InfoStruct.Level
        reader.ReadUInt32();                 // SHARE_ENUM_UNION switch
        reader.ReadReferent();               // Level2 container pointer
        uint entriesRead = reader.ReadUInt32();
        uint bufferReferent = reader.ReadReferent();

        var shares = new List<ShareInfo2>();
        if (bufferReferent == 0 || entriesRead == 0)
        {
            return shares;
        }

        reader.ReadUInt32(); // conformant array MaxCount

        // First pass: fixed part of each SHARE_INFO_2 (embedded pointers are referents only here).
        var nameRefs = new uint[entriesRead];
        var types = new uint[entriesRead];
        var remarkRefs = new uint[entriesRead];
        var perms = new uint[entriesRead];
        var maxUses = new uint[entriesRead];
        var curUses = new uint[entriesRead];
        var pathRefs = new uint[entriesRead];
        var passwdRefs = new uint[entriesRead];
        for (int i = 0; i < entriesRead; i++)
        {
            nameRefs[i] = reader.ReadReferent();
            types[i] = reader.ReadUInt32();
            remarkRefs[i] = reader.ReadReferent();
            perms[i] = reader.ReadUInt32();
            maxUses[i] = reader.ReadUInt32();
            curUses[i] = reader.ReadUInt32();
            pathRefs[i] = reader.ReadReferent();
            passwdRefs[i] = reader.ReadReferent();
        }

        // Second pass: deferred strings, in field order per element (name, remark, path, passwd).
        for (int i = 0; i < entriesRead; i++)
        {
            string name = nameRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            string remark = remarkRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            string path = pathRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            string passwd = passwdRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            shares.Add(new ShareInfo2(name, types[i], remark, perms[i], maxUses[i], curUses[i], path, passwd));
        }

        return shares;
    }

    /// <summary>
    /// NetrShareEnum level 502 (MS-SRVS 3.1.4.8): the level-2 fields plus each share's self-relative
    /// security descriptor (the share-level ACL). Port of impacket's <c>hNetrShareEnum</c> at level 502.
    /// </summary>
    public static IReadOnlyList<ShareInfo502> NetrShareEnum502(DcerpcPipe pipe)
    {
        var ndr = new NdrWriter();
        ndr.WriteReferent(present: false);                 // ServerName (NULL => local)
        ndr.WriteUInt32(502);                              // InfoStruct.Level
        ndr.WriteUInt32(502);                              // SHARE_ENUM_UNION switch
        ndr.WriteReferent(present: true);                  // Level502 container pointer
        ndr.WriteUInt32(0);                                // container.EntriesRead
        ndr.WriteReferent(present: false);                 // container.Buffer (NULL)
        ndr.WriteUInt32(0xFFFFFFFF);                       // PreferedMaximumLength
        ndr.WriteReferent(present: false);                 // ResumeHandle (NULL)
        return ParseShareEnum502(pipe.Call(OpnumNetrShareEnum, ndr.ToArray()));
    }

    /// <summary>Parses a NetrShareEnum level-502 response stub (exposed for tests and offline analysis).</summary>
    public static IReadOnlyList<ShareInfo502> ParseShareEnum502(byte[] stub)
    {
        var reader = new NdrReader(stub);

        reader.ReadUInt32();                 // InfoStruct.Level
        reader.ReadUInt32();                 // SHARE_ENUM_UNION switch
        reader.ReadReferent();               // Level502 container pointer
        uint entriesRead = reader.ReadUInt32();
        uint bufferReferent = reader.ReadReferent();

        var shares = new List<ShareInfo502>();
        if (bufferReferent == 0 || entriesRead == 0)
        {
            return shares;
        }

        reader.ReadUInt32(); // conformant array MaxCount

        // First pass: fixed part of each SHARE_INFO_502_I (5 pointers + 5 DWORDs).
        var nameRefs = new uint[entriesRead];
        var types = new uint[entriesRead];
        var remarkRefs = new uint[entriesRead];
        var perms = new uint[entriesRead];
        var maxUses = new uint[entriesRead];
        var curUses = new uint[entriesRead];
        var pathRefs = new uint[entriesRead];
        var passwdRefs = new uint[entriesRead];
        var sdLengths = new uint[entriesRead];
        var sdRefs = new uint[entriesRead];
        for (int i = 0; i < entriesRead; i++)
        {
            nameRefs[i] = reader.ReadReferent();
            types[i] = reader.ReadUInt32();
            remarkRefs[i] = reader.ReadReferent();
            perms[i] = reader.ReadUInt32();
            maxUses[i] = reader.ReadUInt32();
            curUses[i] = reader.ReadUInt32();
            pathRefs[i] = reader.ReadReferent();
            passwdRefs[i] = reader.ReadReferent();
            sdLengths[i] = reader.ReadUInt32();  // shi502_reserved (SD byte length)
            sdRefs[i] = reader.ReadReferent();   // shi502_security_descriptor pointer
        }

        // Second pass: deferred fields per element (name, remark, path, passwd, then the SD blob).
        for (int i = 0; i < entriesRead; i++)
        {
            string name = nameRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            string remark = remarkRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            string path = pathRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            string passwd = passwdRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;

            byte[] sd = Array.Empty<byte>();
            if (sdRefs[i] != 0)
            {
                uint maxCount = reader.ReadUInt32();     // conformant byte array MaxCount (== reserved)
                sd = reader.ReadBytes((int)maxCount);
                reader.Align(4);
            }

            shares.Add(new ShareInfo502(
                name, types[i], remark, perms[i], maxUses[i], curUses[i], path, passwd, sd));
        }

        return shares;
    }

    /// <summary>
    /// NetrSessionEnum level 1 (MS-SRVS 3.1.4.8, opnum 12): enumerate the SMB sessions established to
    /// the server — client host, user, open-file count, and active/idle seconds. Port of impacket's
    /// <c>hNetrSessionEnum</c> at level 1. The pipe must be bound to srvsvc. Throws when the server
    /// returns a non-zero Win32 status (e.g. WERR_INVALID_LEVEL 0x7C, which this Samba build returns
    /// for levels 2/10/502 — see docs/WIRE_DIFF.md).
    /// </summary>
    public static IReadOnlyList<SessionInfo1> NetrSessionEnum(DcerpcPipe pipe)
    {
        byte[] responseStub = pipe.Call(OpnumNetrSessionEnum, BuildSessionEnumRequest());
        return ParseSessionEnumResponse(responseStub);
    }

    private static byte[] BuildSessionEnumRequest()
    {
        var ndr = new NdrWriter();
        ndr.WriteReferent(present: false);                 // ServerName [in,string,unique] (NULL)
        ndr.WriteReferent(present: false);                 // ClientName (NULL => all clients)
        ndr.WriteReferent(present: false);                 // UserName (NULL => all users)
        ndr.WriteUInt32(1);                                // InfoStruct.Level
        ndr.WriteUInt32(1);                                // SESSION_ENUM_UNION switch
        ndr.WriteReferent(present: true);                  // Level1 container pointer
        ndr.WriteUInt32(0);                                // container.EntriesRead
        ndr.WriteReferent(present: false);                 // container.Buffer (NULL)
        ndr.WriteUInt32(0xFFFFFFFF);                       // PreferedMaximumLength
        ndr.WriteReferent(present: false);                 // ResumeHandle (NULL)
        return ndr.ToArray();
    }

    /// <summary>Parses a NetrSessionEnum level-1 response stub (exposed for tests and offline analysis).</summary>
    public static IReadOnlyList<SessionInfo1> ParseSessionEnumResponse(byte[] stub)
    {
        // The call's Win32 return value is the last 4 bytes of the stub (after InfoStruct,
        // TotalEntries, ResumeHandle). Surface a server-side error rather than silently showing 0.
        if (stub.Length >= 4)
        {
            uint rc = BitConverter.ToUInt32(stub, stub.Length - 4);
            if (rc != 0 && rc != 234 /* ERROR_MORE_DATA */)
            {
                throw new IOException($"NetrSessionEnum failed: Win32 error 0x{rc:X8}" +
                    (rc == 0x7C ? " (ERROR_INVALID_LEVEL — the server does not support this info level)" : string.Empty));
            }
        }

        var reader = new NdrReader(stub);

        reader.ReadUInt32();                 // InfoStruct.Level
        reader.ReadUInt32();                 // SESSION_ENUM_UNION switch
        reader.ReadReferent();               // Level1 container pointer
        uint entriesRead = reader.ReadUInt32();
        uint bufferReferent = reader.ReadReferent();

        var sessions = new List<SessionInfo1>();
        if (bufferReferent == 0 || entriesRead == 0)
        {
            return sessions;
        }

        reader.ReadUInt32(); // conformant array MaxCount

        // First pass: the fixed part of each SESSION_INFO_1 (embedded strings are referents here).
        var cnameRefs = new uint[entriesRead];
        var userRefs = new uint[entriesRead];
        var numOpens = new uint[entriesRead];
        var active = new uint[entriesRead];
        var idle = new uint[entriesRead];
        var flags = new uint[entriesRead];
        for (int i = 0; i < entriesRead; i++)
        {
            cnameRefs[i] = reader.ReadReferent();
            userRefs[i] = reader.ReadReferent();
            numOpens[i] = reader.ReadUInt32();
            active[i] = reader.ReadUInt32();
            idle[i] = reader.ReadUInt32();
            flags[i] = reader.ReadUInt32();
        }

        // Second pass: the deferred strings, in element order (client name then user name).
        for (int i = 0; i < entriesRead; i++)
        {
            string cname = cnameRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            string user = userRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            sessions.Add(new SessionInfo1(cname, user, numOpens[i], active[i], idle[i], flags[i]));
        }

        return sessions;
    }
}

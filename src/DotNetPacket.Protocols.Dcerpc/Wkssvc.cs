namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>A WKSTA_INFO_100 record (MS-WKST 2.2.5.1): platform, names, and OS version.</summary>
public sealed record WkstaInfo100(
    uint PlatformId,
    string ComputerName,
    string LanGroup,
    uint VersionMajor,
    uint VersionMinor);

/// <summary>A WKSTA_USER_INFO_1 record (MS-WKST 2.2.5.10): an interactively logged-on user.</summary>
public sealed record WkstaUserInfo1(
    string UserName,
    string LogonDomain,
    string OtherDomains,
    string LogonServer);

/// <summary>
/// Minimal wkssvc client (MS-WKST). Port of the share of impacket's
/// <c>dcerpc.v5.wkst</c> used for workstation enumeration — a common "who is this
/// host" recon call (computer name, domain/workgroup, OS version). The pipe must
/// already be bound to the wkssvc interface.
/// </summary>
public static class Wkssvc
{
    private const ushort OpnumNetrWkstaGetInfo = 0;
    private const ushort OpnumNetrWkstaUserEnum = 2;

    /// <summary>NetrWkstaGetInfo level 100 (MS-WKST 3.2.4.1): host, domain, and OS version.</summary>
    public static WkstaInfo100 NetrWkstaGetInfo(DcerpcPipe pipe)
    {
        var ndr = new NdrWriter();
        ndr.WriteUniqueString(null); // ServerName [in,string,unique]
        ndr.WriteUInt32(100);        // Level
        byte[] stub = pipe.Call(OpnumNetrWkstaGetInfo, ndr.ToArray());
        return ParseWkstaInfo100(stub);
    }

    /// <summary>Parses a NetrWkstaGetInfo level-100 response stub (exposed for tests and offline analysis).</summary>
    public static WkstaInfo100 ParseWkstaInfo100(byte[] stub)
    {
        var reader = new NdrReader(stub);
        reader.ReadUInt32();                 // union discriminant (Level == 100)
        uint infoReferent = reader.ReadReferent();
        if (infoReferent == 0)
        {
            return new WkstaInfo100(0, string.Empty, string.Empty, 0, 0);
        }

        uint platformId = reader.ReadUInt32();
        uint nameReferent = reader.ReadReferent();
        uint groupReferent = reader.ReadReferent();
        uint versionMajor = reader.ReadUInt32();
        uint versionMinor = reader.ReadUInt32();

        string computerName = nameReferent != 0 ? reader.ReadConformantVaryingString() : string.Empty;
        string lanGroup = groupReferent != 0 ? reader.ReadConformantVaryingString() : string.Empty;

        return new WkstaInfo100(platformId, computerName, lanGroup, versionMajor, versionMinor);
    }

    /// <summary>
    /// NetrWkstaUserEnum level 1 (MS-WKST 3.2.4.3, opnum 2): enumerate the users currently logged on
    /// to the workstation — username, logon domain, other domains, and logon server. Port of impacket's
    /// <c>hNetrWkstaUserEnum</c> at level 1 (the "who is logged on" recon used by netview/enum4linux).
    /// The pipe must be bound to wkssvc. Throws on a non-zero Win32 status in the reply trailer.
    /// </summary>
    public static IReadOnlyList<WkstaUserInfo1> NetrWkstaUserEnum(DcerpcPipe pipe)
    {
        var ndr = new NdrWriter();
        ndr.WriteReferent(present: false);  // ServerName [in,unique] (NULL)
        ndr.WriteUInt32(1);                 // UserInfo.Level
        ndr.WriteUInt32(1);                 // WKSTA_USER_ENUM_UNION switch (tag)
        ndr.WriteReferent(present: true);   // Level1 container pointer
        ndr.WriteUInt32(0);                 // container.EntriesRead
        ndr.WriteReferent(present: false);  // container.Buffer (NULL)
        ndr.WriteUInt32(0xFFFFFFFF);        // PreferredMaximumLength
        ndr.WriteReferent(present: false);  // ResumeHandle [in,out,unique] (NULL)

        byte[] stub = pipe.Call(OpnumNetrWkstaUserEnum, ndr.ToArray());
        return ParseWkstaUserEnumResponse(stub);
    }

    /// <summary>Parses a NetrWkstaUserEnum level-1 response stub (exposed for tests and offline analysis).</summary>
    public static IReadOnlyList<WkstaUserInfo1> ParseWkstaUserEnumResponse(byte[] stub)
    {
        // Trailing ErrorCode (last 4 bytes) after UserInfo, TotalEntries, ResumeHandle.
        if (stub.Length >= 4)
        {
            uint rc = BitConverter.ToUInt32(stub, stub.Length - 4);
            if (rc != 0 && rc != 234 /* ERROR_MORE_DATA */)
            {
                throw new IOException($"NetrWkstaUserEnum failed: Win32 error 0x{rc:X8}");
            }
        }

        var reader = new NdrReader(stub);
        reader.ReadUInt32();                 // UserInfo.Level
        reader.ReadUInt32();                 // union switch (tag)
        reader.ReadReferent();               // Level1 container pointer
        uint entriesRead = reader.ReadUInt32();
        uint bufferReferent = reader.ReadReferent();

        var users = new List<WkstaUserInfo1>();
        if (bufferReferent == 0 || entriesRead == 0)
        {
            return users;
        }

        reader.ReadUInt32(); // conformant array MaxCount

        // First pass: each element's four embedded LPWSTR pointers are referents only here.
        var userRefs = new uint[entriesRead];
        var logonDomainRefs = new uint[entriesRead];
        var otherDomainRefs = new uint[entriesRead];
        var logonServerRefs = new uint[entriesRead];
        for (int i = 0; i < entriesRead; i++)
        {
            userRefs[i] = reader.ReadReferent();
            logonDomainRefs[i] = reader.ReadReferent();
            otherDomainRefs[i] = reader.ReadReferent();
            logonServerRefs[i] = reader.ReadReferent();
        }

        // Second pass: the deferred strings, in element order (the four fields each).
        for (int i = 0; i < entriesRead; i++)
        {
            string user = userRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            string logonDomain = logonDomainRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            string otherDomains = otherDomainRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            string logonServer = logonServerRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            users.Add(new WkstaUserInfo1(user, logonDomain, otherDomains, logonServer));
        }

        return users;
    }
}

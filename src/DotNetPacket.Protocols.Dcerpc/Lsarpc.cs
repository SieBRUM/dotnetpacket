using System.Text;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>Result of the account-domain policy query: the domain name and SID.</summary>
public sealed record LsaAccountDomain(string Name, string Sid, uint Status)
{
    public bool Success => Status == 0;
}

/// <summary>An LSA privilege definition (MS-LSAD LSAPR_POLICY_PRIVILEGE_DEF): name + LUID.</summary>
public sealed record LsaPrivilege(string Name, uint LuidLow, int LuidHigh);

/// <summary>
/// The system-access rights and privileges the LSA has assigned to one account SID
/// (MS-LSAD LsarEnumerateAccountRights). <see cref="Rights"/> holds the right names
/// (e.g. <c>SeBackupPrivilege</c>, <c>SeInteractiveLogonRight</c>).
/// </summary>
public sealed record LsaAccountRights(string Sid, IReadOnlyList<string> Rights, uint Status)
{
    public bool Success => Status == 0;

    /// <summary>STATUS_OBJECT_NAME_NOT_FOUND — the SID has no LSA account object (no rights assigned).</summary>
    public bool NotFound => Status == 0xC0000034;
}

/// <summary>
/// LSAPR_POLICY_DNS_DOMAIN_INFO (MS-LSAD 2.2.4.4): the DNS/forest identity of a domain
/// — NetBIOS name, DNS domain, DNS forest, domain GUID, and domain SID.
/// </summary>
public sealed record LsaDnsDomain(
    string NetbiosName,
    string DnsDomainName,
    string DnsForestName,
    string DomainGuid,
    string Sid,
    uint Status)
{
    public bool Success => Status == 0;
}

/// <summary>
/// A parsed MS-LSAD POLICY_AUDIT_EVENTS_INFO (the system audit policy): whether auditing is
/// enabled, the per-category auditing options (empty when the server returns none), and the
/// MaximumAuditEventCount (the category-array length).
/// </summary>
public sealed record LsaAuditPolicy(
    bool AuditingEnabled,
    IReadOnlyList<uint> CategoryOptions,
    uint MaximumAuditEventCount,
    uint Status)
{
    public bool Success => Status == 0;
}

/// <summary>
/// Minimal lsarpc client (MS-LSAD). Port of the parts of impacket's
/// <c>dcerpc.v5.lsad</c> used for domain recon: open the LSA policy and read the
/// account-domain name + SID (the precursor to SID lookups). The pipe must already
/// be bound to the lsarpc interface. Byte layout verified against impacket.
/// </summary>
public static class Lsarpc
{
    private const ushort OpnumLsarClose = 0;
    private const ushort OpnumLsarEnumeratePrivileges = 2;
    private const ushort OpnumLsarQueryInformationPolicy = 7;
    private const ushort OpnumLsarLookupPrivilegeValue = 31;
    private const ushort OpnumLsarLookupPrivilegeName = 32;
    private const ushort OpnumLsarLookupPrivilegeDisplayName = 33;

    // LANGID en-US. The call takes a client language and a system-default language; a real client
    // sends its actual locale, so this is a discretionary value (see WIRE_DIFF.md).
    private const ushort LangIdEnUs = 0x0409;
    private const ushort OpnumLsarEnumerateAccountsWithUserRight = 35;
    private const ushort OpnumLsarEnumerateAccountRights = 36;
    private const ushort OpnumLsarGetUserName = 45;
    private const ushort OpnumLsarOpenPolicy2 = 44;
    private const ushort OpnumLsarQueryInformationPolicy2 = 46;

    private const uint MaximumAllowed = 0x02000000;
    private const ushort PolicyAuditEventsInformation = 2;
    private const ushort PolicyPrimaryDomainInformation = 3;
    private const ushort PolicyAccountDomainInformation = 5;
    private const ushort PolicyLsaServerRoleInformation = 6;
    private const ushort PolicyDnsDomainInformation = 12;

    /// <summary>LsarOpenPolicy2 (opnum 44): open a handle to the local LSA policy object.</summary>
    public static ScHandleResult OpenPolicy2(DcerpcPipe pipe, uint desiredAccess = MaximumAllowed)
    {
        var ndr = new NdrWriter();
        ndr.WriteUniqueString(null);        // SystemName [in,unique,string]
        // LSAPR_OBJECT_ATTRIBUTES: Length + 5 NULL/zero fields (24 bytes).
        ndr.WriteUInt32(0);                 // Length
        ndr.WriteReferent(false);           // RootDirectory
        ndr.WriteReferent(false);           // ObjectName
        ndr.WriteUInt32(0);                 // Attributes
        ndr.WriteReferent(false);           // SecurityDescriptor
        ndr.WriteReferent(false);           // SecurityQualityOfService
        ndr.WriteUInt32(desiredAccess);     // DesiredAccess
        byte[] stub = pipe.Call(OpnumLsarOpenPolicy2, ndr.ToArray());

        var reader = new NdrReader(stub);
        byte[] handle = reader.ReadContextHandle();
        uint status = reader.ReadUInt32();
        return new ScHandleResult(handle, status);
    }

    /// <summary>LsarQueryInformationPolicy (opnum 7), class PolicyAccountDomainInformation.</summary>
    public static LsaAccountDomain QueryAccountDomain(DcerpcPipe pipe, byte[] policyHandle)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(policyHandle);          // PolicyHandle [in]
        ndr.WriteUInt16(PolicyAccountDomainInformation); // InformationClass (enum16)
        byte[] stub = pipe.Call(OpnumLsarQueryInformationPolicy, ndr.ToArray());
        return ParseAccountDomain(stub);
    }

    /// <summary>
    /// LsarQueryInformationPolicy (opnum 7), class PolicyPrimaryDomainInformation (3): the primary
    /// domain the host is a member of — its name and SID (LSAPR_POLICY_PRIMARY_DOM_INFO). Same
    /// Name+Sid wire shape as the account-domain class, so it reuses <see cref="ParseAccountDomain"/>.
    /// On a member/standalone host this is the joined domain (vs the local account domain); on a DC
    /// both name the domain itself. Port of impacket's hLsarQueryInformationPolicy at this class.
    /// </summary>
    public static LsaAccountDomain QueryPrimaryDomain(DcerpcPipe pipe, byte[] policyHandle)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(policyHandle);            // PolicyHandle [in]
        ndr.WriteUInt16(PolicyPrimaryDomainInformation); // InformationClass (enum16)
        byte[] stub = pipe.Call(OpnumLsarQueryInformationPolicy, ndr.ToArray());
        return ParseAccountDomain(stub);
    }

    /// <summary>
    /// LsarEnumeratePrivileges (opnum 2): list the privileges the LSA knows about.
    /// Request is PolicyHandle + an in/out EnumerationContext + PreferedMaximumLength;
    /// a single call with a large maximum returns them all here. The enum4linux
    /// privilege-enumeration recon behavior.
    /// </summary>
    public static IReadOnlyList<LsaPrivilege> EnumeratePrivileges(DcerpcPipe pipe, byte[] policyHandle)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(policyHandle); // PolicyHandle [in]
        ndr.WriteUInt32(0);                   // EnumerationContext [in,out] — start at 0
        ndr.WriteUInt32(0xFFFFFFFF);          // PreferedMaximumLength — "give me everything"
        return ParsePrivileges(pipe.Call(OpnumLsarEnumeratePrivileges, ndr.ToArray()));
    }

    /// <summary>
    /// Parses an LsarEnumeratePrivileges response: EnumerationContext, then an
    /// LSAPR_PRIVILEGE_ENUM_BUFFER (count + a conformant array of
    /// LSAPR_POLICY_PRIVILEGE_DEF, each an RPC_UNICODE_STRING name header + LUID, with
    /// the name buffers deferred). Exposed for tests / offline analysis.
    /// </summary>
    public static IReadOnlyList<LsaPrivilege> ParsePrivileges(byte[] stub)
    {
        var reader = new NdrReader(stub);
        reader.ReadUInt32();                  // EnumerationContext (out)
        uint entries = reader.ReadUInt32();   // Entries
        if (reader.ReadReferent() == 0)       // Privileges array pointer
        {
            return Array.Empty<LsaPrivilege>();
        }

        reader.ReadUInt32();                  // conformant max_count

        // Inline struct headers first: Name {Length, MaxLength, Buffer referent} + LUID.
        var lengths = new ushort[entries];
        var bufRefs = new uint[entries];
        var luidLow = new uint[entries];
        var luidHigh = new int[entries];
        for (uint i = 0; i < entries; i++)
        {
            lengths[i] = reader.ReadUInt16();         // Name.Length (bytes)
            reader.ReadUInt16();                      // Name.MaximumLength
            bufRefs[i] = reader.ReadReferent();       // Name.Buffer pointer
            luidLow[i] = reader.ReadUInt32();         // LUID.LowPart
            luidHigh[i] = (int)reader.ReadUInt32();   // LUID.HighPart
        }

        // Then the deferred conformant-varying name buffers, in order.
        var result = new List<LsaPrivilege>((int)entries);
        for (uint i = 0; i < entries; i++)
        {
            string name = bufRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty;
            result.Add(new LsaPrivilege(name, luidLow[i], luidHigh[i]));
        }

        return result;
    }

    /// <summary>
    /// LsarLookupPrivilegeValue (opnum 31): resolve a privilege name (e.g.
    /// <c>SeDebugPrivilege</c>) to its local LUID. Port of impacket's
    /// <c>hLsarLookupPrivilegeValue</c>. The Name goes out as an RPC_UNICODE_STRING
    /// (exact-count buffer, no NUL — same marshalling as the lsat name lookups).
    /// </summary>
    public static (uint LuidLow, int LuidHigh, uint Status) LookupPrivilegeValue(DcerpcPipe pipe, byte[] policyHandle, string name)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(policyHandle);   // PolicyHandle [in]
        ndr.WriteUnicodeStringHeader(name);      // Name header (Length/MaxLength + buffer referent)
        ndr.WriteUnicodeStringBuffer(name);      // Name buffer (conformant-varying, no NUL)
        return ParsePrivilegeValue(pipe.Call(OpnumLsarLookupPrivilegeValue, ndr.ToArray()));
    }

    /// <summary>Parses an LsarLookupPrivilegeValue response: a LUID (LowPart, HighPart) + NTSTATUS.</summary>
    public static (uint LuidLow, int LuidHigh, uint Status) ParsePrivilegeValue(byte[] stub)
    {
        var reader = new NdrReader(stub);
        uint low = reader.ReadUInt32();     // Value.LowPart
        int high = (int)reader.ReadUInt32(); // Value.HighPart
        uint status = reader.ReadUInt32();  // ErrorCode
        return (low, high, status);
    }

    /// <summary>
    /// LsarLookupPrivilegeName (opnum 32): resolve a privilege LUID back to its name — the
    /// reverse of <see cref="LookupPrivilegeValue"/>. Port of impacket's
    /// <c>hLsarLookupPrivilegeName</c>. The response Name is a referenced RPC_UNICODE_STRING.
    /// </summary>
    public static (string Name, uint Status) LookupPrivilegeName(DcerpcPipe pipe, byte[] policyHandle, uint luidLow, int luidHigh)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(policyHandle); // PolicyHandle [in]
        ndr.WriteUInt32(luidLow);             // Value.LowPart
        ndr.WriteUInt32((uint)luidHigh);      // Value.HighPart
        return ParsePrivilegeName(pipe.Call(OpnumLsarLookupPrivilegeName, ndr.ToArray()));
    }

    /// <summary>Parses an LsarLookupPrivilegeName response: a referenced RPC_UNICODE_STRING name + NTSTATUS.</summary>
    public static (string Name, uint Status) ParsePrivilegeName(byte[] stub)
    {
        var reader = new NdrReader(stub);
        if (reader.ReadReferent() == 0)        // Name pointer
        {
            return (string.Empty, reader.ReadUInt32());
        }

        reader.ReadUInt16();                   // Name.Length (bytes)
        reader.ReadUInt16();                   // Name.MaximumLength
        uint bufRef = reader.ReadReferent();   // Name.Buffer pointer
        string name = bufRef != 0 ? reader.ReadConformantVaryingString() : string.Empty;
        uint status = reader.ReadUInt32();     // ErrorCode
        return (name, status);
    }

    /// <summary>
    /// LsarLookupPrivilegeDisplayName (opnum 33): resolve a privilege name to its localized,
    /// human-readable display name (e.g. <c>SeDebugPrivilege</c> -> "Debug processes"). Port of
    /// impacket's <c>LsarLookupPrivilegeDisplayName</c>. The Name goes out as an RPC_UNICODE_STRING
    /// plus the client's preferred and system-default language ids.
    /// </summary>
    public static (string DisplayName, byte Language, uint Status) LookupPrivilegeDisplayName(
        DcerpcPipe pipe, byte[] policyHandle, string name)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(policyHandle);   // PolicyHandle [in]
        ndr.WriteUnicodeStringHeader(name);      // Name header
        ndr.WriteUnicodeStringBuffer(name);      // Name buffer (conformant-varying, no NUL)
        ndr.WriteUInt16(LangIdEnUs);             // ClientLanguage
        ndr.WriteUInt16(LangIdEnUs);             // ClientSystemDefaultLanguage
        return ParsePrivilegeDisplayName(pipe.Call(OpnumLsarLookupPrivilegeDisplayName, ndr.ToArray()));
    }

    /// <summary>
    /// Parses an LsarLookupPrivilegeDisplayName response: a referenced RPC_UNICODE_STRING display
    /// name, a UCHAR LanguageReturned, then the NTSTATUS. Exposed for tests / offline analysis.
    /// </summary>
    public static (string DisplayName, byte Language, uint Status) ParsePrivilegeDisplayName(byte[] stub)
    {
        var reader = new NdrReader(stub);
        if (reader.ReadReferent() == 0)        // Name pointer
        {
            // No display name: LanguageReturned (UCHAR) then NTSTATUS.
            byte lang0 = reader.ReadByte();
            return (string.Empty, lang0, reader.ReadUInt32());
        }

        reader.ReadUInt16();                   // Name.Length (bytes)
        reader.ReadUInt16();                   // Name.MaximumLength
        uint bufRef = reader.ReadReferent();   // Name.Buffer pointer
        string display = bufRef != 0 ? reader.ReadConformantVaryingString() : string.Empty;
        byte language = reader.ReadByte();     // LanguageReturned (UCHAR)
        uint status = reader.ReadUInt32();     // ErrorCode (ReadUInt32 realigns past the UCHAR pad)
        return (display, language, status);
    }

    /// <summary>
    /// LsarEnumerateAccountRights (opnum 36): list the system-access rights and privileges
    /// the LSA has granted to one account SID. Port of impacket's
    /// <c>hLsarEnumerateAccountRights</c>. The request is just the policy handle plus the
    /// account SID embedded as a conformant RPC_SID (no referent) — there are no
    /// discretionary request fields, so nothing here fingerprints the runtime.
    /// </summary>
    public static LsaAccountRights EnumerateAccountRights(DcerpcPipe pipe, byte[] policyHandle, string sid)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(policyHandle);              // PolicyHandle [in]
        (byte revision, byte[] authority, uint[] subs) = ParseSid(sid);
        ndr.WriteSid(revision, authority, subs);           // AccountSid [in] (embedded RPC_SID)
        return ParseAccountRights(pipe.Call(OpnumLsarEnumerateAccountRights, ndr.ToArray()), sid);
    }

    /// <summary>
    /// Parses an LsarEnumerateAccountRights response: an LSAPR_USER_RIGHT_SET
    /// (EntriesRead + a referent to a conformant RPC_UNICODE_STRING array — Length/
    /// MaxLength/Buffer-referent headers, then deferred conformant-varying name buffers),
    /// then the NTSTATUS. Exposed for tests / offline analysis.
    /// </summary>
    public static LsaAccountRights ParseAccountRights(byte[] stub, string sid)
    {
        var reader = new NdrReader(stub);
        uint entries = reader.ReadUInt32();   // EntriesRead
        if (reader.ReadReferent() == 0)       // UserRights array pointer
        {
            return new LsaAccountRights(sid, Array.Empty<string>(), reader.ReadUInt32());
        }

        reader.ReadUInt32();                  // conformant max_count

        // Inline RPC_UNICODE_STRING headers first: {Length, MaxLength, Buffer referent}.
        var bufRefs = new uint[entries];
        for (uint i = 0; i < entries; i++)
        {
            reader.ReadUInt16();              // Length (bytes)
            reader.ReadUInt16();              // MaximumLength
            bufRefs[i] = reader.ReadReferent(); // Buffer pointer
        }

        // Then the deferred conformant-varying name buffers, in order.
        var rights = new List<string>((int)entries);
        for (uint i = 0; i < entries; i++)
        {
            rights.Add(bufRefs[i] != 0 ? reader.ReadConformantVaryingString() : string.Empty);
        }

        uint status = reader.ReadUInt32();    // ErrorCode (NTSTATUS)
        return new LsaAccountRights(sid, rights, status);
    }

    /// <summary>
    /// LsarEnumerateAccountsWithUserRight (opnum 35): the accounts (SIDs) that hold a given privilege
    /// or system-access right (e.g. <c>SeDebugPrivilege</c>) — the reverse of
    /// <see cref="EnumerateAccountRights"/>. Port of impacket's <c>hLsarEnumerateAccountsWithUserRight</c>.
    /// Request is the policy handle + the right name as an RPC_UNICODE_STRING; response is an
    /// LSAPR_ACCOUNT_ENUM_BUFFER (EntriesRead + a referent to an array of SID pointers) + NTSTATUS.
    /// </summary>
    public static (IReadOnlyList<string> Sids, uint Status) EnumerateAccountsWithUserRight(
        DcerpcPipe pipe, byte[] policyHandle, string userRight)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(policyHandle);   // PolicyHandle [in]
        // UserRight is an [in,unique] pointer to an RPC_UNICODE_STRING.
        ndr.WriteReferent(present: true);        // UserRight pointer
        ndr.WriteUnicodeStringHeader(userRight); // Length/MaxLength + buffer referent
        ndr.WriteUnicodeStringBuffer(userRight); // conformant-varying buffer (no NUL)
        return ParseAccountsWithUserRight(pipe.Call(OpnumLsarEnumerateAccountsWithUserRight, ndr.ToArray()));
    }

    /// <summary>
    /// Parses an LsarEnumerateAccountsWithUserRight response: EntriesRead + a referent to a conformant
    /// array of LSAPR_ACCOUNT_INFORMATION (inline SID-pointer referents, then the deferred RPC_SIDs),
    /// then the NTSTATUS. Exposed for tests / offline analysis.
    /// </summary>
    public static (IReadOnlyList<string> Sids, uint Status) ParseAccountsWithUserRight(byte[] stub)
    {
        var reader = new NdrReader(stub);
        uint entries = reader.ReadUInt32();   // EntriesRead
        if (reader.ReadReferent() == 0)       // Information array pointer
        {
            return (Array.Empty<string>(), reader.ReadUInt32());
        }

        reader.ReadUInt32();                  // conformant max_count

        // Inline LSAPR_ACCOUNT_INFORMATION.Sid referents first.
        var sidRefs = new uint[entries];
        for (uint i = 0; i < entries; i++)
        {
            sidRefs[i] = reader.ReadReferent();
        }

        // Then the deferred RPC_SIDs, in order.
        var sids = new List<string>((int)entries);
        for (uint i = 0; i < entries; i++)
        {
            if (sidRefs[i] != 0)
            {
                sids.Add(ReadSidString(reader));
            }
        }

        uint status = reader.ReadUInt32();    // ErrorCode (NTSTATUS)
        return (sids, status);
    }

    /// <summary>Reads one conformant RPC_SID and formats it canonically (S-1-...).</summary>
    private static string ReadSidString(NdrReader reader)
    {
        reader.ReadUInt32();                 // conformant MaxCount (== SubAuthorityCount)
        byte revision = reader.ReadByte();
        byte count = reader.ReadByte();
        byte[] authority = reader.ReadBytes(6);
        var subs = new uint[count];
        for (int i = 0; i < count; i++)
        {
            subs[i] = reader.ReadUInt32();
        }

        return FormatSid(revision, authority, subs);
    }

    /// <summary>
    /// LsarGetUserName (opnum 45): the security principal the caller is authenticated as on the target —
    /// an LSA "whoami". Port of impacket's <c>hLsarGetUserName</c>. The request is three NULL unique
    /// pointers (SystemName + the [in,out] UserName/DomainName inners); the response returns two
    /// referenced RPC_UNICODE_STRINGs (user, domain) + NTSTATUS.
    /// </summary>
    public static (string User, string Domain, uint Status) GetUserName(DcerpcPipe pipe)
    {
        var ndr = new NdrWriter();
        ndr.WriteUInt32(0);   // SystemName (unique ptr, NULL — this server)
        ndr.WriteUInt32(0);   // *UserName   (unique ptr, NULL — no input name)
        ndr.WriteUInt32(0);   // *DomainName (unique ptr, NULL — no input name)
        return ParseGetUserName(pipe.Call(OpnumLsarGetUserName, ndr.ToArray()));
    }

    /// <summary>
    /// Parses an LsarGetUserName response: UserName + DomainName as referenced RPC_UNICODE_STRINGs,
    /// then the NTSTATUS. Exposed for tests / offline analysis.
    /// </summary>
    public static (string User, string Domain, uint Status) ParseGetUserName(byte[] stub)
    {
        var reader = new NdrReader(stub);
        string user = ReadReferencedUnicodeString(reader);
        string domain = ReadReferencedUnicodeString(reader);
        uint status = reader.ReadUInt32();   // ErrorCode (NTSTATUS)
        return (user, domain, status);
    }

    /// <summary>Reads a unique pointer to an RPC_UNICODE_STRING (header + conformant-varying buffer), or "" if NULL.</summary>
    private static string ReadReferencedUnicodeString(NdrReader reader)
    {
        if (reader.ReadReferent() == 0)
        {
            return string.Empty;
        }

        reader.ReadUInt16();                  // Length (bytes)
        reader.ReadUInt16();                  // MaximumLength
        uint bufRef = reader.ReadReferent();  // Buffer pointer
        return bufRef != 0 ? reader.ReadConformantVaryingString() : string.Empty;
    }

    /// <summary>LsarClose (opnum 0): release a policy handle.</summary>
    public static uint Close(DcerpcPipe pipe, byte[] handle)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(handle);
        byte[] stub = pipe.Call(OpnumLsarClose, ndr.ToArray());

        var reader = new NdrReader(stub);
        reader.ReadContextHandle(); // echoed (nulled) handle
        return reader.ReadUInt32();
    }

    /// <summary>
    /// Parses a PolicyAccountDomainInformation response stub (LSAPR_POLICY_INFORMATION
    /// union -> LSAPR_POLICY_ACCOUNT_DOM_INFO). Exposed for tests / offline analysis.
    /// </summary>
    public static LsaAccountDomain ParseAccountDomain(byte[] stub)
    {
        var reader = new NdrReader(stub);

        uint unionReferent = reader.ReadReferent();
        if (unionReferent == 0)
        {
            return new LsaAccountDomain(string.Empty, string.Empty, reader.ReadUInt32());
        }

        reader.ReadUInt32(); // union discriminant (ULONG tag == 5)

        // DomainName RPC_UNICODE_STRING header.
        reader.ReadUInt16(); // Length (bytes)
        reader.ReadUInt16(); // MaximumLength (bytes)
        uint nameBufferReferent = reader.ReadReferent();

        uint sidReferent = reader.ReadReferent();

        string name = string.Empty;
        if (nameBufferReferent != 0)
        {
            reader.ReadUInt32();               // MaxCount
            reader.ReadUInt32();               // Offset
            uint actualCount = reader.ReadUInt32();
            name = reader.ReadWideChars((int)actualCount);
        }

        string sid = string.Empty;
        if (sidReferent != 0)
        {
            reader.ReadUInt32();               // conformant MaxCount (== SubAuthorityCount)
            byte revision = reader.ReadByte();
            byte subAuthorityCount = reader.ReadByte();
            byte[] identifierAuthority = reader.ReadBytes(6);
            var subAuthorities = new uint[subAuthorityCount];
            for (int i = 0; i < subAuthorityCount; i++)
            {
                subAuthorities[i] = reader.ReadUInt32();
            }

            sid = FormatSid(revision, identifierAuthority, subAuthorities);
        }

        uint status = reader.ReadUInt32();
        return new LsaAccountDomain(name, sid, status);
    }

    /// <summary>
    /// LsarQueryInformationPolicy2 (opnum 46), class PolicyDnsDomainInformation — the
    /// DNS/forest identity of the domain. Only meaningful on a domain controller.
    /// </summary>
    public static LsaDnsDomain QueryDnsDomain(DcerpcPipe pipe, byte[] policyHandle)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(policyHandle);            // PolicyHandle [in]
        ndr.WriteUInt16(PolicyDnsDomainInformation);     // InformationClass (enum16)
        byte[] stub = pipe.Call(OpnumLsarQueryInformationPolicy2, ndr.ToArray());
        return ParseDnsDomain(stub);
    }

    /// <summary>
    /// Parses a PolicyDnsDomainInformation response (union referent + tag 12, three
    /// RPC_UNICODE_STRING headers, a 16-byte DomainGuid, and an RPC_SID pointer, then the
    /// deferred string buffers and SID). Exposed for tests / offline analysis.
    /// </summary>
    public static LsaDnsDomain ParseDnsDomain(byte[] stub)
    {
        var reader = new NdrReader(stub);
        if (reader.ReadReferent() == 0)
        {
            return new LsaDnsDomain(string.Empty, string.Empty, string.Empty, string.Empty, string.Empty, reader.ReadUInt32());
        }

        reader.ReadUInt32(); // union discriminant (ULONG tag == 12)

        uint nameRef = ReadUnicodeStringHeader(reader);
        uint dnsRef = ReadUnicodeStringHeader(reader);
        uint forestRef = ReadUnicodeStringHeader(reader);
        var guid = new Guid(reader.ReadBytes(16));
        uint sidRef = reader.ReadReferent();

        string netbios = nameRef != 0 ? reader.ReadConformantVaryingString() : string.Empty;
        string dns = dnsRef != 0 ? reader.ReadConformantVaryingString() : string.Empty;
        string forest = forestRef != 0 ? reader.ReadConformantVaryingString() : string.Empty;
        string sid = sidRef != 0 ? ReadSid(reader) : string.Empty;

        uint status = reader.ReadUInt32();
        return new LsaDnsDomain(netbios, dns, forest, guid.ToString(), sid, status);
    }

    /// <summary>
    /// LsarQueryInformationPolicy2 (opnum 46), class PolicyAuditEventsInformation — the system
    /// audit policy (is auditing on, and the per-category options). Port of impacket's
    /// <c>hLsarQueryInformationPolicy2</c> with <c>PolicyAuditEventsInformation</c>.
    /// </summary>
    public static LsaAuditPolicy QueryAuditEvents(DcerpcPipe pipe, byte[] policyHandle)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(policyHandle);            // PolicyHandle [in]
        ndr.WriteUInt16(PolicyAuditEventsInformation);   // InformationClass (enum16)
        return ParseAuditEvents(pipe.Call(OpnumLsarQueryInformationPolicy2, ndr.ToArray()));
    }

    /// <summary>
    /// Parses a PolicyAuditEventsInformation response: union referent + tag 2, then
    /// POLICY_AUDIT_EVENTS_INFO { AuditingMode (UCHAR, 4-byte aligned), EventAuditingOptions
    /// (pointer to a conformant DWORD array), MaximumAuditEventCount (DWORD) }, the deferred
    /// options array if present, then the ErrorCode. Exposed for tests / offline analysis.
    /// </summary>
    public static LsaAuditPolicy ParseAuditEvents(byte[] stub)
    {
        var reader = new NdrReader(stub);
        if (reader.ReadReferent() == 0)
        {
            return new LsaAuditPolicy(false, Array.Empty<uint>(), 0, reader.ReadUInt32());
        }

        reader.ReadUInt32();                 // union discriminant (ULONG tag == 2, + pad)
        byte auditingMode = reader.ReadByte();
        reader.Align(4);                     // UCHAR is 1 byte; realign to the next DWORD
        uint optionsRef = reader.ReadReferent();
        uint maximumAuditEventCount = reader.ReadUInt32();

        var options = new List<uint>();
        if (optionsRef != 0)
        {
            uint count = reader.ReadUInt32(); // conformant MaxCount (== MaximumAuditEventCount)
            for (uint i = 0; i < count; i++)
            {
                options.Add(reader.ReadUInt32());
            }
        }

        uint status = reader.ReadUInt32();   // ErrorCode
        return new LsaAuditPolicy(auditingMode != 0, options, maximumAuditEventCount, status);
    }

    /// <summary>
    /// LsarQueryInformationPolicy2 (opnum 46), class PolicyLsaServerRoleInformation — whether the LSA
    /// is a primary (3) or backup (2) server. Port of impacket's <c>hLsarQueryInformationPolicy2</c>
    /// with <c>PolicyLsaServerRoleInformation</c>. Returns (role value, readable name, NTSTATUS).
    /// </summary>
    public static (uint Role, string RoleName, uint Status) QueryServerRole(DcerpcPipe pipe, byte[] policyHandle)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(policyHandle);               // PolicyHandle [in]
        ndr.WriteUInt16(PolicyLsaServerRoleInformation);    // InformationClass (enum16)
        return ParseServerRole(pipe.Call(OpnumLsarQueryInformationPolicy2, ndr.ToArray()));
    }

    /// <summary>
    /// Parses a PolicyLsaServerRoleInformation response: union referent + tag 6, the LsaServerRole
    /// value, then the NTSTATUS. Exposed for tests / offline analysis.
    /// </summary>
    public static (uint Role, string RoleName, uint Status) ParseServerRole(byte[] stub)
    {
        var reader = new NdrReader(stub);
        if (reader.ReadReferent() == 0)
        {
            return (0, "(none)", reader.ReadUInt32());
        }

        reader.ReadUInt32();                 // union discriminant (ULONG tag == 6, + pad)
        uint role = reader.ReadUInt32();     // LsaServerRole
        uint status = reader.ReadUInt32();   // ErrorCode
        string name = role switch
        {
            2 => "Backup",
            3 => "Primary",
            _ => $"Unknown ({role})",
        };
        return (role, name, status);
    }

    private static uint ReadUnicodeStringHeader(NdrReader reader)
    {
        reader.ReadUInt16(); // Length (bytes)
        reader.ReadUInt16(); // MaximumLength (bytes)
        return reader.ReadReferent();
    }

    private static string ReadSid(NdrReader reader)
    {
        reader.ReadUInt32();               // conformant MaxCount (== SubAuthorityCount)
        byte revision = reader.ReadByte();
        byte subAuthorityCount = reader.ReadByte();
        byte[] identifierAuthority = reader.ReadBytes(6);
        var subAuthorities = new uint[subAuthorityCount];
        for (int i = 0; i < subAuthorityCount; i++)
        {
            subAuthorities[i] = reader.ReadUInt32();
        }

        return FormatSid(revision, identifierAuthority, subAuthorities);
    }

    /// <summary>Formats an RPC_SID as the canonical S-R-IA-SA... string.</summary>
    public static string FormatSid(byte revision, byte[] identifierAuthority, uint[] subAuthorities)
    {
        ulong authority = 0;
        foreach (byte b in identifierAuthority)
        {
            authority = (authority << 8) | b;
        }

        var sb = new StringBuilder($"S-{revision}-{authority}");
        foreach (uint sub in subAuthorities)
        {
            sb.Append('-').Append(sub);
        }

        return sb.ToString();
    }

    /// <summary>Parses a canonical S-R-IA-SA... SID into (revision, 6-byte authority, sub-authorities).</summary>
    private static (byte Revision, byte[] Authority, uint[] SubAuthorities) ParseSid(string sid)
    {
        string[] parts = sid.Split('-');
        byte revision = byte.Parse(parts[1]);
        ulong authority = ulong.Parse(parts[2]);
        var authorityBytes = new byte[6];
        for (int i = 5; i >= 0; i--)
        {
            authorityBytes[i] = (byte)(authority & 0xFF);
            authority >>= 8;
        }

        var subs = new uint[parts.Length - 3];
        for (int i = 0; i < subs.Length; i++)
        {
            subs[i] = uint.Parse(parts[i + 3]);
        }

        return (revision, authorityBytes, subs);
    }
}

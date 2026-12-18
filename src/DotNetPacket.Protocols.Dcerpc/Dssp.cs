namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>A host's role and primary-domain details (MS-DSSP DSROLER_PRIMARY_DOMAIN_INFO_BASIC).</summary>
public sealed record MachineRoleInfo(
    uint MachineRole, string MachineRoleName, uint Flags,
    string DomainNameFlat, string DomainNameDns, string DomainForestName, Guid DomainGuid);

/// <summary>
/// The Directory Services Setup Remote Protocol (MS-DSSP), reached over the <c>\pipe\lsarpc</c>
/// named pipe. Port of the slice of impacket's <c>dcerpc.v5.dssp</c> used by <c>machine_role.py</c>:
/// <c>DsRolerGetPrimaryDomainInformation</c> (opnum 0), which returns the host's machine role
/// (standalone/member workstation or server, backup or primary DC) and its primary domain's flat /
/// DNS / forest names and GUID. The pipe must already be bound to the DSSP interface.
/// </summary>
public static class Dssp
{
    /// <summary>DSSP abstract-syntax interface (UUID 3919286A-B10C-11D0-9BA8-00C04FD92EF5 v0.0).</summary>
    public static readonly DcerpcInterface Interface =
        new("dssp", new Guid("3919286a-b10c-11d0-9ba8-00c04fd92ef5"), 0, 0, "lsarpc");

    private const ushort OpnumGetPrimaryDomainInformation = 0;

    /// <summary>DSROLE_PRIMARY_DOMAIN_INFO_LEVEL.DsRolePrimaryDomainInfoBasic.</summary>
    public const ushort DsRolePrimaryDomainInfoBasic = 1;

    /// <summary>
    /// Calls DsRolerGetPrimaryDomainInformation at InfoLevel 1 (DsRolePrimaryDomainInfoBasic) and
    /// parses the returned DSROLER_PRIMARY_DOMAIN_INFO_BASIC. Response NDR: a unique pointer to a
    /// union (discriminant = the info level) whose basic arm is MachineRole (enum) + Flags (uint) +
    /// three LPWSTR referents (flat / DNS / forest names) + a 16-byte GUID, followed by the deferred
    /// conformant-varying string data in that order.
    /// </summary>
    public static MachineRoleInfo GetPrimaryDomainInformation(DcerpcPipe pipe)
    {
        var w = new NdrWriter();
        w.WriteUInt16(DsRolePrimaryDomainInfoBasic); // InfoLevel (DSROLE_PRIMARY_DOMAIN_INFO_LEVEL enum)

        byte[] resp = pipe.Call(OpnumGetPrimaryDomainInformation, w.ToArray());
        return ParsePrimaryDomainInfoBasic(resp);
    }

    /// <summary>
    /// Parses a DsRolerGetPrimaryDomainInformation (InfoLevel 1) response stub into a
    /// <see cref="MachineRoleInfo"/>. Exposed so it can be asserted against captured wire bytes.
    /// </summary>
    public static MachineRoleInfo ParsePrimaryDomainInfoBasic(byte[] stub)
    {
        var r = new NdrReader(stub);

        if (r.ReadReferent() == 0)
        {
            throw new InvalidDataException("DSSP returned a NULL DomainInfo pointer.");
        }

        r.ReadUInt32();                  // union discriminant (DsRolePrimaryDomainInfoBasic), 4-aligned
        uint machineRole = r.ReadUInt32(); // MachineRole enum (value in the low 2 bytes)
        uint flags = r.ReadUInt32();       // Flags
        uint refFlat = r.ReadReferent();
        uint refDns = r.ReadReferent();
        uint refForest = r.ReadReferent();
        byte[] guid = r.ReadBytes(16);

        string flat = refFlat != 0 ? r.ReadConformantVaryingString() : string.Empty;
        string dns = refDns != 0 ? r.ReadConformantVaryingString() : string.Empty;
        string forest = refForest != 0 ? r.ReadConformantVaryingString() : string.Empty;

        return new MachineRoleInfo(machineRole, RoleName(machineRole), flags, flat, dns, forest, new Guid(guid));
    }

    /// <summary>MS-DSSP 2.2.2 DSROLE_MACHINE_ROLE value -> display name.</summary>
    public static string RoleName(uint role) => role switch
    {
        0 => "Standalone Workstation",
        1 => "Domain-joined Workstation",
        2 => "Standalone Server",
        3 => "Domain-joined Server",
        4 => "Backup Domain Controller",
        5 => "Primary Domain Controller",
        _ => "unknown",
    };
}

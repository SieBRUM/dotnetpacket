namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>A parsed MS-NRPC DOMAIN_CONTROLLER_INFOW (the DC-locator result).</summary>
public sealed record DomainControllerInfo(
    string DomainControllerName,
    string DomainControllerAddress,
    uint DomainControllerAddressType,
    byte[] DomainGuid,
    string DomainName,
    string DnsForestName,
    uint Flags,
    string DcSiteName,
    string ClientSiteName);

/// <summary>
/// MS-NRPC (Netlogon) DC-locator calls — the nltest / <c>DsrGetDcName</c> family that resolves a domain
/// to its domain controller, addresses, site and forest. Port of impacket's <c>nrpc.hDsrGetDcNameEx</c>.
/// Read-only recon; the call is identical in Windows and impacket, so there is no wire divergence here.
/// </summary>
public static class Nrpc
{
    private const ushort OpnumDsrGetDcNameEx = 27;
    private const ushort OpnumDsrGetDcNameEx2 = 34;

    /// <summary>
    /// DsrGetDcNameEx (opnum 27): locate the DC for <paramref name="domainName"/> (e.g. a FQDN like
    /// <c>lab.local</c>). ComputerName/DomainGuid/SiteName are sent NULL and Flags 0, matching nltest's
    /// default locate. Returns the parsed DOMAIN_CONTROLLER_INFOW and the NET_API_STATUS.
    /// </summary>
    public static (DomainControllerInfo? Info, uint Status) GetDcNameEx(
        DcerpcPipe pipe, string domainName, uint flags = 0)
    {
        var ndr = new NdrWriter();
        ndr.WriteUInt32(0);                  // ComputerName (unique ptr, NULL)
        ndr.WriteUniqueString(domainName);   // DomainName (conformant-varying, NUL-terminated)
        ndr.WriteUInt32(0);                  // DomainGuid (unique ptr, NULL)
        ndr.WriteUInt32(0);                  // SiteName (unique ptr, NULL)
        ndr.WriteUInt32(flags);              // Flags
        return ParseGetDcNameEx(pipe.Call(OpnumDsrGetDcNameEx, ndr.ToArray()));
    }

    /// <summary>
    /// DsrGetDcNameEx2 (opnum 34): the account-aware DC locator — finds a DC that can service
    /// <paramref name="accountName"/> (filtered by <paramref name="allowableAccountControlBits"/>) in
    /// <paramref name="domainName"/>. Port of impacket's <c>hDsrGetDcNameEx2</c>; the form nltest uses
    /// with an account. Response is the same DOMAIN_CONTROLLER_INFOW as DsrGetDcNameEx.
    /// </summary>
    public static (DomainControllerInfo? Info, uint Status) GetDcNameEx2(
        DcerpcPipe pipe, string domainName, string? accountName = null, uint allowableAccountControlBits = 0, uint flags = 0)
    {
        var ndr = new NdrWriter();
        ndr.WriteUInt32(0);                         // ComputerName (unique ptr, NULL)
        ndr.WriteUniqueString(accountName);          // AccountName (NULL -> no referent)
        ndr.WriteUInt32(allowableAccountControlBits);// AllowableAccountControlBits
        ndr.WriteUniqueString(domainName);           // DomainName
        ndr.WriteUInt32(0);                         // DomainGuid (unique ptr, NULL)
        ndr.WriteUInt32(0);                         // SiteName (unique ptr, NULL)
        ndr.WriteUInt32(flags);                     // Flags
        return ParseGetDcNameEx(pipe.Call(OpnumDsrGetDcNameEx2, ndr.ToArray()));
    }

    /// <summary>
    /// Parses a DsrGetDcNameEx response: a unique pointer to DOMAIN_CONTROLLER_INFOW (inline referent ids
    /// + address type + 16-byte GUID + flags, then the deferred strings in field order), then the
    /// NET_API_STATUS. Exposed for tests / offline analysis.
    /// </summary>
    public static (DomainControllerInfo? Info, uint Status) ParseGetDcNameEx(byte[] stub)
    {
        var reader = new NdrReader(stub);
        if (reader.ReadReferent() == 0)   // DomainControllerInfo pointer
        {
            return (null, reader.ReadUInt32());
        }

        // Inline part of DOMAIN_CONTROLLER_INFOW: embedded pointer referents + scalars, in field order.
        uint nameRef = reader.ReadReferent();          // DomainControllerName
        uint addrRef = reader.ReadReferent();          // DomainControllerAddress
        uint addrType = reader.ReadUInt32();           // DomainControllerAddressType
        byte[] guid = reader.ReadBytes(16);            // DomainGuid
        uint domRef = reader.ReadReferent();           // DomainName
        uint forestRef = reader.ReadReferent();        // DnsForestName
        uint flags = reader.ReadUInt32();              // Flags
        uint siteRef = reader.ReadReferent();          // DcSiteName
        uint clientSiteRef = reader.ReadReferent();    // ClientSiteName

        // Deferred conformant-varying strings, in field order (only those with a non-NULL referent).
        string name = nameRef != 0 ? reader.ReadConformantVaryingString() : string.Empty;
        string addr = addrRef != 0 ? reader.ReadConformantVaryingString() : string.Empty;
        string dom = domRef != 0 ? reader.ReadConformantVaryingString() : string.Empty;
        string forest = forestRef != 0 ? reader.ReadConformantVaryingString() : string.Empty;
        string site = siteRef != 0 ? reader.ReadConformantVaryingString() : string.Empty;
        string clientSite = clientSiteRef != 0 ? reader.ReadConformantVaryingString() : string.Empty;

        uint status = reader.ReadUInt32();             // NET_API_STATUS

        var info = new DomainControllerInfo(name, addr, addrType, guid, dom, forest, flags, site, clientSite);
        return (info, status);
    }
}

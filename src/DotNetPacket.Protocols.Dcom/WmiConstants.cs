namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// MS-WMI / MS-WMIO interface identifiers and ORPC opnums for the WMI stack reached over DCOM
/// (wmiexec / wmiquery / dcomexec). Values from impacket <c>dcerpc.v5.dcom.wmi</c>.
/// </summary>
public static class WmiConstants
{
    /// <summary>The object to activate to log in to WMI (CLSID_WbemLevel1Login).</summary>
    public static readonly Guid ClsidWbemLevel1Login = new("8bc3f05e-d86b-11d0-a075-00c04fb68820");

    public static readonly Guid IidIWbemLevel1Login = new("f309ad18-d86a-11d0-a075-00c04fb68820");
    public static readonly Guid IidIWbemServices = new("9556dc99-828c-11cf-a37e-00aa003240c7");
    public static readonly Guid IidIEnumWbemClassObject = new("027947e1-d731-11ce-a357-000000000001");
    public static readonly Guid IidIWbemClassObject = new("dc12a681-737f-11cf-884d-00aa004b2e24");
    public static readonly Guid IidIWbemLoginClientId = new("d4781cd6-e5d3-44df-ad94-930efe48a887");

    // IWbemLevel1Login
    public const ushort OpnumNtlmLogin = 6;

    // IWbemServices
    public const ushort OpnumGetObject = 6;
    public const ushort OpnumExecQuery = 20;
    public const ushort OpnumExecMethod = 24;

    // IEnumWbemClassObject
    public const ushort OpnumNext = 4;

    /// <summary>The namespace wmiexec/wmiquery log in to.</summary>
    public const string RootCimV2 = "//./root/cimv2";

    /// <summary>The WQL query language moniker.</summary>
    public const string Wql = "WQL";
}

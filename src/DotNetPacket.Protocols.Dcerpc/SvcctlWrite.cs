namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// MS-SCMR (svcctl) service <b>write</b> request-body builders: the NDR request stubs for
/// the service-install / start / delete path that drives the services.py and psexec
/// techniques. Faithful port of the request side of impacket's
/// <c>dcerpc.v5.scmr</c> <c>hRCreateServiceW</c> / <c>hRStartServiceW</c> / <c>hRDeleteService</c>
/// helpers — same NDR field population, pointer wrapping, and dwDesiredAccess /
/// dwServiceType / dwStartType / dwErrorControl defaults. These produce only the NDR
/// request body; a caller drives it with <see cref="DcerpcPipe"/> at the opnum named on
/// each method. Lab use only — same class as the existing svcctl control path in
/// <see cref="Svcctl"/>; no invented divergence beyond the repo-wide
/// <see cref="NdrWriter"/> referent-id scheme.
/// </summary>
public static class SvcctlWrite
{
    /// <summary>RDeleteService opnum (MS-SCMR 3.1.4.2).</summary>
    public const ushort OpnumDeleteService = 2;

    /// <summary>RCreateServiceW opnum (MS-SCMR 3.1.4.12).</summary>
    public const ushort OpnumCreateServiceW = 12;

    /// <summary>RStartServiceW opnum (MS-SCMR 3.1.4.19).</summary>
    public const ushort OpnumStartServiceW = 19;

    /// <summary>
    /// Builds the RCreateServiceW request body (opnum 12). Port of impacket
    /// <c>scmr.hRCreateServiceW</c> (and the <c>RCreateServiceW</c> NDRCALL): an SCM handle,
    /// the service name (<c>WSTR</c>, ref), the display name (<c>LPWSTR</c>, unique), the four
    /// access/type/start/error DWORDs, the binary path (<c>WSTR</c>, ref), then the five
    /// optional pointers (load-order group, tag id, dependencies, start name, password) and
    /// their size DWORDs — all null here, matching services.py/psexec.
    /// <para>Defaults mirror impacket's <c>hRCreateServiceW</c> signature: SERVICE_ALL_ACCESS,
    /// SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_IGNORE.</para>
    /// </summary>
    public static byte[] BuildCreateServiceW(
        byte[] scmHandle,
        string serviceName,
        string displayName,
        string binaryPath,
        ServiceAccess access = ServiceAccess.AllAccess,
        uint serviceType = ServiceConstants.Win32OwnProcess,
        uint startType = ServiceConstants.StartAuto,
        uint errorControl = ServiceConstants.ErrorIgnore)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(scmHandle);      // hSCManager [in] SC_RPC_HANDLE
        ndr.WriteReferencedString(serviceName); // lpServiceName [in,string] WSTR (ref)
        ndr.WriteUniqueString(displayName);     // lpDisplayName [in,string,unique] LPWSTR
        ndr.WriteUInt32((uint)access);          // dwDesiredAccess
        ndr.WriteUInt32(serviceType);           // dwServiceType
        ndr.WriteUInt32(startType);             // dwStartType
        ndr.WriteUInt32(errorControl);          // dwErrorControl
        ndr.WriteReferencedString(binaryPath);  // lpBinaryPathName [in,string] WSTR (ref)
        ndr.WriteUniqueString(null);            // lpLoadOrderGroup [unique] (NULL)
        ndr.WriteReferent(false);               // lpdwTagId [in,out,unique] LPDWORD (NULL)
        ndr.WriteReferent(false);               // lpDependencies [unique] LPBYTE (NULL)
        ndr.WriteUInt32(0);                     // dwDependSize
        ndr.WriteUniqueString(null);            // lpServiceStartName [unique] (NULL)
        ndr.WriteReferent(false);               // lpPassword [unique] LPBYTE (NULL)
        ndr.WriteUInt32(0);                     // dwPwSize
        return ndr.ToArray();
    }

    /// <summary>
    /// Builds the RDeleteService request body (opnum 2). Port of impacket
    /// <c>scmr.hRDeleteService</c> (the <c>RDeleteService</c> NDRCALL): a single service
    /// context handle. This is the lab-teardown / service-removal step.
    /// </summary>
    public static byte[] BuildDeleteService(byte[] serviceHandle)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(serviceHandle); // hService [in] SC_RPC_HANDLE
        return ndr.ToArray();
    }

    /// <summary>
    /// Builds the RStartServiceW request body (opnum 19). Port of impacket
    /// <c>scmr.hRStartServiceW</c> (the <c>RStartServiceW</c> NDRCALL): the service handle,
    /// <c>argc</c>, and <c>argv</c> — a unique pointer to a conformant array of unique
    /// <c>LPWSTR</c> argument strings. With no arguments (the services.py/psexec case),
    /// impacket sets argv to NULL (argc = 0, a null referent). With arguments, the array's
    /// MaxCount precedes the per-element referents, then the conformant-varying strings
    /// (each NUL-terminated) follow in order.
    /// </summary>
    public static byte[] BuildStartServiceW(byte[] serviceHandle, params string[] args)
    {
        args ??= Array.Empty<string>();
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(serviceHandle); // hService [in] SC_RPC_HANDLE
        ndr.WriteUInt32((uint)args.Length);    // argc

        if (args.Length == 0)
        {
            ndr.WriteReferent(false);          // argv NULL (impacket: argc==0 -> argv = NULL)
            return ndr.ToArray();
        }

        ndr.WriteReferent(true);               // argv [unique] pointer to the array
        ndr.WriteUInt32((uint)args.Length);    // conformant array MaxCount

        // Array of unique LPWSTR pointers: all referent ids first, then the pointees in order.
        foreach (var _ in args)
        {
            ndr.WriteReferent(true);
        }

        foreach (var arg in args)
        {
            ndr.WriteConformantVaryingString(arg); // NUL-terminated wide string
        }

        return ndr.ToArray();
    }
}

using DotNetPacket.Protocols.Dcerpc;
using DotNetPacket.Protocols.Dcom;

namespace DotNetPacket.Examples;

/// <summary>
/// Drives the wmiexec / wmiquery / dcomexec example flow over DCOM: NTLM-sealed activate of
/// CLSID_WbemLevel1Login on the activator (TCP/135), resolve the returned OXID to its dynamic RPC
/// endpoint, sealed-bind IWbemLevel1Login there and NTLMLogin to obtain IWbemServices, then run a WQL
/// query (wmiquery) or look up Win32_Process (wmiexec). Mirrors impacket examples/wmiexec.py /
/// wmiquery.py (via dcomrt.DCOMConnection + dcom.wmi).
///
/// Lab note: a non-Windows target (the lab Samba DC) serves no DCOM activator, so the activator bind
/// is rejected and the flow stops there — the authenticated activation traffic is still emitted for
/// detection research. Full exec is Windows-target-pending.
/// </summary>
public static class DcomWmi
{
    /// <summary>Activates WbemLevel1Login, resolves its endpoint and NTLM-logs in, returning the
    /// sealed pipe to IWbemServices and that interface's IPID for ORPC calls.</summary>
    public static (DcerpcPipe Pipe, Guid ServicesIpid) Login(
        string host, string domain, string user, string password, int epmPort)
    {
        // 1) NTLM-sealed bind to IRemoteSCMActivator and RemoteCreateInstance(WbemLevel1Login).
        DcerpcPipe activator = DcerpcPipe.OverTcp(host, epmPort);
        DcerpcBindAck ack = activator.BindAuthenticated(
            DcomClient.ScmActivatorInterface, domain, user, password, DcerpcAuthLevel.PacketPrivacy);
        if (!ack.Accepted)
        {
            activator.Close();
            throw new DcomNotSupportedException(
                $"IRemoteSCMActivator bind rejected (result {ack.Result}, reason {ack.Reason}); " +
                "the target does not serve DCOM activation (not a Windows host?).");
        }

        ActivationResult activation = DcomClient.CreateInstance(
            activator, WmiConstants.ClsidWbemLevel1Login, WmiConstants.IidIWbemLevel1Login);
        activator.Close();

        Guid loginIpid = activation.InterfaceIpid
            ?? throw new InvalidDataException("activation returned no interface IPID.");

        // 2) Resolve the OXID to its dynamic endpoint (anonymous IObjectExporter on 135).
        DcerpcPipe exporter = DcerpcPipe.OverTcp(host, epmPort);
        if (!exporter.Bind(DcomClient.ObjectExporterInterface).Accepted)
        {
            exporter.Close();
            throw new DcomNotSupportedException("IObjectExporter bind rejected while resolving the OXID.");
        }

        ResolveOxid2Result resolved = DcomClient.ResolveOxid2(exporter, activation.Oxid);
        exporter.Close();

        string? binding = resolved.Bindings.SelectTcpBinding(host) ??
            activation.OxidBindings.SelectTcpBinding(host);
        int port = ParsePort(binding) ?? epmPort;

        // 3) Sealed-bind IWbemLevel1Login at the resolved endpoint and NTLMLogin to root/cimv2.
        DcerpcPipe login = DcerpcPipe.OverTcp(host, port);
        if (!login.BindAuthenticated(
                new DcerpcInterface("IWbemLevel1Login", WmiConstants.IidIWbemLevel1Login, 0, 0, string.Empty),
                domain, user, password, DcerpcAuthLevel.PacketPrivacy).Accepted)
        {
            login.Close();
            throw new DcomNotSupportedException("IWbemLevel1Login bind rejected at the resolved endpoint.");
        }

        byte[] loginResp = login.Call(
            WmiConstants.OpnumNtlmLogin, WmiRequests.BuildNtlmLogin(WmiConstants.RootCimV2), loginIpid);
        ObjRef services = WmiRequests.ParseReturnedInterface(loginResp)
            ?? throw new InvalidDataException("NTLMLogin returned no IWbemServices pointer.");

        Guid servicesIpid = services.Ipid
            ?? throw new InvalidDataException("IWbemServices OBJREF carried no IPID.");
        return (login, servicesIpid);
    }

    private static int? ParsePort(string? binding)
    {
        if (binding is null)
        {
            return null;
        }

        int lb = binding.IndexOf('[');
        int rb = binding.IndexOf(']');
        if (lb >= 0 && rb > lb && int.TryParse(binding[(lb + 1)..rb], out int port))
        {
            return port;
        }

        return null;
    }
}

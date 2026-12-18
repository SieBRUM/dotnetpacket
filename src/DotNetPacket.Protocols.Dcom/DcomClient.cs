using DotNetPacket.Protocols.Dcerpc;

namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// Drives the DCOM activation sequence over ncacn_ip_tcp (TCP/135): bind IObjectExporter /
/// IRemoteSCMActivator, probe liveness (ServerAlive2), activate a CLSID (RemoteCreateInstance),
/// resolve the returned OXID to its dynamic RPC endpoint (ResolveOxid2), and expose the activated
/// interface's IPID + bindings for subsequent ORPC calls. Port of the orchestration in impacket
/// <c>dcomrt.DCOMConnection</c> / <c>IRemoteSCMActivator</c>.
///
/// Lab note: a non-Windows target (e.g. the lab Samba DC) serves no IObjectExporter/activator, so the
/// activator bind is rejected there — the exchange is still emitted on the wire for detection research.
/// </summary>
public sealed class DcomClient
{
    /// <summary>IObjectExporter / IOXIDResolver as a bindable DCERPC interface (ncacn_ip_tcp, v0.0).</summary>
    public static readonly DcerpcInterface ObjectExporterInterface =
        new("IObjectExporter", DcomConstants.IID_IObjectExporter, 0, 0, string.Empty);

    /// <summary>IRemoteSCMActivator as a bindable DCERPC interface (ncacn_ip_tcp, v0.0).</summary>
    public static readonly DcerpcInterface ScmActivatorInterface =
        new("IRemoteSCMActivator", DcomConstants.IID_IRemoteSCMActivator, 0, 0, string.Empty);

    private readonly string _host;
    private readonly int _port;

    public DcomClient(string host, int port = 135)
    {
        _host = host;
        _port = port;
    }

    /// <summary>Binds IObjectExporter and calls ServerAlive2 (opnum 5) — a liveness probe needing no
    /// authentication, returning the server COMVERSION and its OR bindings.</summary>
    public ServerAlive2Result ServerAlive2()
    {
        DcerpcPipe pipe = DcerpcPipe.OverTcp(_host, _port);
        try
        {
            DcerpcBindAck ack = pipe.Bind(ObjectExporterInterface);
            if (!ack.Accepted)
            {
                throw new DcomNotSupportedException(
                    $"IObjectExporter bind rejected (result {ack.Result}, reason {ack.Reason}); " +
                    "the target does not serve DCOM (not a Windows host?).");
            }

            byte[] response = pipe.Call(ObjectExporter.OpnumServerAlive2, ObjectExporter.BuildServerAlive2Request());
            return ObjectExporter.ParseServerAlive2Response(response);
        }
        finally
        {
            pipe.Close();
        }
    }

    /// <summary>Binds IRemoteSCMActivator and issues RemoteCreateInstance (opnum 4) for
    /// <paramref name="classId"/> / <paramref name="iid"/>, returning the parsed activation result.
    /// The caller then uses <see cref="ActivationResult.OxidBindings"/> + ResolveOxid2 to reach the
    /// object's endpoint and the interface IPID to make ORPC calls. The pipe must already be
    /// authenticated as required by the server.</summary>
    public static ActivationResult CreateInstance(DcerpcPipe activatorPipe, Guid classId, Guid iid)
    {
        byte[] request = DcomActivator.BuildRemoteCreateInstanceRequest(classId, iid);
        // RemoteCreateInstance response = ORPCTHAT(8) + ppActProperties{ptr + MaxCount + ulCntData +
        // abData} + ErrorCode. Lift the abData (the response OBJREF_CUSTOM) and parse it.
        byte[] response = activatorPipe.Call(DcomActivator.OpnumRemoteCreateInstance, request);
        byte[] objref = ExtractActPropertiesObjRef(response);
        return ActivationProperties.ParseResponse(objref);
    }

    /// <summary>Resolves an OXID to its endpoint bindings via IObjectExporter ResolveOxid2 (opnum 4)
    /// on a bound IObjectExporter pipe.</summary>
    public static ResolveOxid2Result ResolveOxid2(DcerpcPipe exporterPipe, ulong oxid)
    {
        byte[] response = exporterPipe.Call(
            ObjectExporter.OpnumResolveOxid2, ObjectExporter.BuildResolveOxid2Request(oxid));
        return ObjectExporter.ParseResolveOxid2Response(response);
    }

    private static byte[] ExtractActPropertiesObjRef(byte[] response)
    {
        var r = new DotNetPacket.Core.ByteReader(response, DotNetPacket.Core.ByteOrder.Little);
        OrpcThat.Parse(r);        // ORPCTHAT (flags + extensions ptr)
        uint referent = r.ReadUInt32();
        if (referent == 0)
        {
            throw new InvalidDataException("RemoteCreateInstance returned a NULL ppActProperties.");
        }

        r.ReadUInt32();           // conformant MaxCount
        uint ulCntData = r.ReadUInt32();
        return r.ReadBytes((int)ulCntData);
    }
}

/// <summary>Raised when a target does not serve the DCOM activation/exporter interfaces.</summary>
public sealed class DcomNotSupportedException : Exception
{
    public DcomNotSupportedException(string message)
        : base(message)
    {
    }
}

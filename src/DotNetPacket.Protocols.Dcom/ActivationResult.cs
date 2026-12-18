using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// The result of a successful DCOM activation (RemoteCreateInstance / RemoteGetClassObject response):
/// the OXID and IPID of the server's IRemUnknown, the string/security bindings to reach that OXID's
/// RPC endpoint, the negotiated authentication hint and server COMVERSION, and the marshalled OBJREF
/// of the activated interface. Mirrors the fields impacket lifts from
/// <c>ScmReplyInfoData</c> + <c>PropsOutInfo</c>.
/// </summary>
public sealed class ActivationResult
{
    public ulong Oxid { get; init; }

    public Guid IpidRemUnknown { get; init; }

    public uint AuthnHint { get; init; }

    public ComVersion ServerVersion { get; init; } = new();

    public DualStringArray OxidBindings { get; init; } = new();

    /// <summary>The OBJREF of the activated interface (PropsOutInfo.ppIntfData[0].abData).</summary>
    public ObjRef InterfaceObjRef { get; init; } = new();

    /// <summary>The IPID to address ORPC calls on the activated interface.</summary>
    public Guid? InterfaceIpid => InterfaceObjRef.Ipid;
}

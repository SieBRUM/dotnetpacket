using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// IObjectExporter / IOXIDResolver (MS-DCOM 3.1.2.5.1, IID 99fcfec4-5260-101b-bbcb-00aa0021347a):
/// the well-known interface on TCP/135 that resolves an OXID to its RPC endpoint bindings and reports
/// server liveness. This port implements ResolveOxid2 (opnum 4) and ServerAlive2 (opnum 5). Port of
/// impacket <c>dcomrt.ResolveOxid2</c> / <c>ServerAlive2</c>.
///
/// The ResolveOxid2 request's NDR alignment pad before the protseq array is emitted as 0x0000
/// (Windows-style) where impacket emits an uninitialized 0xCECE filler — the same NDR-pad divergence
/// documented for the rest of the surface. See docs/WIRE_DIFF.md.
/// </summary>
public static class ObjectExporter
{
    public static readonly Guid Iid = DcomConstants.IID_IObjectExporter;

    public const ushort OpnumResolveOxid2 = 4;
    public const ushort OpnumServerAlive2 = 5;

    /// <summary>Builds the ResolveOxid2 (opnum 4) request stub: pOxid + cRequestedProtseqs + the
    /// requested protocol-sequence id array (default ncacn_ip_tcp = 7).</summary>
    public static byte[] BuildResolveOxid2Request(ulong oxid, ushort[]? protseqs = null)
    {
        protseqs ??= new ushort[] { DcomConstants.TowerIdDodTcp };
        var w = new ByteWriter(ByteOrder.Little);
        w.WriteUInt64(oxid);
        w.WriteUInt16((ushort)protseqs.Length);
        w.WriteUInt16(0x0000); // NDR alignment pad to 4 (Windows-style; impacket emits 0xCECE)
        w.WriteUInt32((uint)protseqs.Length); // conformant MaxCount
        foreach (ushort p in protseqs)
        {
            w.WriteUInt16(p);
        }

        return w.ToArray();
    }

    /// <summary>ServerAlive2 (opnum 5) takes no parameters.</summary>
    public static byte[] BuildServerAlive2Request() => Array.Empty<byte>();

    /// <summary>Parses a ResolveOxid2 response stub: ppdsaOxidBindings, pipidRemUnknown, pAuthnHint,
    /// pComVersion, ErrorCode.</summary>
    public static ResolveOxid2Result ParseResolveOxid2Response(byte[] stub)
    {
        var r = new ByteReader(stub, ByteOrder.Little);
        DualStringArray bindings = ReadReferencedDualStringArray(r);
        var ipid = new Guid(r.ReadBytes(16));
        uint authnHint = r.ReadUInt32();
        var ver = ComVersion.Parse(r);
        uint error = r.Remaining >= 4 ? r.ReadUInt32() : 0;
        return new ResolveOxid2Result(bindings, ipid, authnHint, ver, error);
    }

    /// <summary>Parses a ServerAlive2 response stub: pComVersion, ppdsaOrBindings, pReserved, ErrorCode.</summary>
    public static ServerAlive2Result ParseServerAlive2Response(byte[] stub)
    {
        var r = new ByteReader(stub, ByteOrder.Little);
        var ver = ComVersion.Parse(r);
        r.ReadUInt16(); // pad to 4-byte alignment after COMVERSION before the pointer
        DualStringArray bindings = ReadReferencedDualStringArray(r);
        return new ServerAlive2Result(ver, bindings);
    }

    private static DualStringArray ReadReferencedDualStringArray(ByteReader r)
    {
        uint referent = r.ReadUInt32();
        if (referent == 0)
        {
            return new DualStringArray();
        }

        r.ReadUInt32(); // conformant MaxCount
        return DualStringArray.Parse(r);
    }
}

/// <summary>ResolveOxid2 response: the resolved endpoint bindings plus the RemUnknown IPID and the
/// negotiated authn hint / server version.</summary>
public sealed record ResolveOxid2Result(
    DualStringArray Bindings, Guid IpidRemUnknown, uint AuthnHint, ComVersion ServerVersion, uint ErrorCode);

/// <summary>ServerAlive2 response: the server COMVERSION and its OR bindings (liveness probe).</summary>
public sealed record ServerAlive2Result(ComVersion ServerVersion, DualStringArray OrBindings);

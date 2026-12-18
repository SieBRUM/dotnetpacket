using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// STDOBJREF (MS-DCOM 2.2.18.1): the standard object reference body — the OXID/OID/IPID triple (plus
/// ref count and flags) that identifies a remote object and the per-OXID connection used to reach it.
/// The IPID becomes the object UUID on the wire for subsequent ORPC calls. Port of impacket
/// <c>dcomrt.STDOBJREF</c>.
/// </summary>
public sealed class StdObjRef
{
    public uint Flags { get; set; }

    public uint PublicRefs { get; set; }

    public ulong Oxid { get; set; }

    public ulong Oid { get; set; }

    public Guid Ipid { get; set; }

    public void PackInto(ByteWriter w)
    {
        w.WriteUInt32(Flags);
        w.WriteUInt32(PublicRefs);
        w.WriteUInt64(Oxid);
        w.WriteUInt64(Oid);
        w.WriteBytes(Ipid.ToByteArray());
    }

    public static StdObjRef Parse(ByteReader r) => new()
    {
        Flags = r.ReadUInt32(),
        PublicRefs = r.ReadUInt32(),
        Oxid = r.ReadUInt64(),
        Oid = r.ReadUInt64(),
        Ipid = new Guid(r.ReadBytes(16)),
    };
}

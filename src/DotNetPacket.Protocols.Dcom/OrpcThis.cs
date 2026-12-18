using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// ORPCTHIS (MS-DCOM 2.2.13.2): the implicit first parameter of every ORPC call. Carries the
/// COMVERSION, a flags word (1 on the activation call, 0 on ordinary ORPC calls), a causality id
/// (a per-call GUID), and an extensions pointer. A client with no ORPC extensions sends the
/// extensions pointer as NULL (referent 0) — the realistic modern-Windows value. Port of impacket
/// <c>dcomrt.ORPCTHIS</c>.
/// </summary>
public sealed class OrpcThis
{
    public ComVersion Version { get; set; } = new();

    public uint Flags { get; set; }

    public uint Reserved1 { get; set; }

    /// <summary>Causality id (CID): a fresh GUID per call.</summary>
    public Guid Cid { get; set; } = Guid.NewGuid();

    public void PackInto(ByteWriter w)
    {
        Version.PackInto(w);
        w.WriteUInt32(Flags);
        w.WriteUInt32(Reserved1);
        w.WriteBytes(Cid.ToByteArray());
        w.WriteUInt32(0); // extensions pointer: NULL (no ORPC extensions)
    }

    public byte[] Pack()
    {
        var w = new ByteWriter(ByteOrder.Little);
        PackInto(w);
        return w.ToArray();
    }

    public static OrpcThis Parse(ByteReader r)
    {
        var o = new OrpcThis { Version = ComVersion.Parse(r), Flags = r.ReadUInt32(), Reserved1 = r.ReadUInt32() };
        o.Cid = new Guid(r.ReadBytes(16));
        r.ReadUInt32(); // extensions pointer
        return o;
    }
}

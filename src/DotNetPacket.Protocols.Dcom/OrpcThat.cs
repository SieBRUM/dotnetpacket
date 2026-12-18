using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// ORPCTHAT (MS-DCOM 2.2.13.3): the implicit first out-parameter of every ORPC response — a flags
/// word and an extensions pointer (NULL when there are none). Port of impacket <c>dcomrt.ORPCTHAT</c>.
/// </summary>
public sealed class OrpcThat
{
    public uint Flags { get; set; }

    public void PackInto(ByteWriter w)
    {
        w.WriteUInt32(Flags);
        w.WriteUInt32(0); // extensions pointer: NULL
    }

    public byte[] Pack()
    {
        var w = new ByteWriter(ByteOrder.Little);
        PackInto(w);
        return w.ToArray();
    }

    public static OrpcThat Parse(ByteReader r)
    {
        var o = new OrpcThat { Flags = r.ReadUInt32() };
        r.ReadUInt32(); // extensions pointer
        return o;
    }
}

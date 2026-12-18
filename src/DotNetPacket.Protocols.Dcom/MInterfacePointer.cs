using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// MInterfacePointer (MS-DCOM 2.2.14): the self-describing wrapper that carries a marshalled
/// interface pointer (an OBJREF) across an ORPC boundary — a <c>ulCntData</c> length prefix followed
/// by that many bytes of <c>abData</c> (the OBJREF). Port of impacket <c>dcomrt.MInterfacePointer</c>.
/// </summary>
public sealed class MInterfacePointer
{
    public byte[] Data { get; set; } = Array.Empty<byte>();

    public void PackInto(ByteWriter w)
    {
        w.WriteUInt32((uint)Data.Length);
        w.WriteBytes(Data);
    }

    public byte[] Pack()
    {
        var w = new ByteWriter(ByteOrder.Little);
        PackInto(w);
        return w.ToArray();
    }

    public static MInterfacePointer Parse(ByteReader r)
    {
        uint count = r.ReadUInt32();
        return new MInterfacePointer { Data = r.ReadBytes((int)count) };
    }

    /// <summary>Unwraps the carried OBJREF.</summary>
    public ObjRef AsObjRef() => ObjRef.Parse(new ByteReader(Data, ByteOrder.Little));
}

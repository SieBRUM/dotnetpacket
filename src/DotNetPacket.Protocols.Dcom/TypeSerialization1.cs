using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// TypeSerialization1 (MS-DCOM 2.2.18.5 / the NDR "type serialization version 1" wrapper): the
/// 16-byte prefix every activation-property structure carries — an 8-byte CommonTypeHeader
/// (Version=1, Endianness=0x10, CommonHeaderLength=8, Filler=0xCCCCCCCC) and an 8-byte PrivateHeader
/// (ObjectBufferLength, Filler=0xCCCCCCCC) — followed by the NDR-marshalled body (fixed part plus
/// deferred referents). Port of impacket <c>ndr.TypeSerialization1</c> as used by
/// <c>dcomrt</c>'s activation blobs.
/// </summary>
public static class TypeSerialization1
{
    public const byte Version = 0x01;
    public const byte Endianness = 0x10;
    public const ushort CommonHeaderLength = 0x0008;
    public const uint Filler = 0xCCCCCCCC;

    /// <summary>The 16-byte prefix length (CommonTypeHeader + PrivateHeader).</summary>
    public const int PrefixLength = 16;

    /// <summary>Wraps a marshalled body (fixed fields + deferred referents) with the 16-byte
    /// TypeSerialization1 prefix. <c>ObjectBufferLength</c> is the body length.</summary>
    public static byte[] Wrap(byte[] body)
    {
        var w = new ByteWriter(ByteOrder.Little);
        WritePrefix(w, (uint)body.Length);
        w.WriteBytes(body);
        return w.ToArray();
    }

    public static void WritePrefix(ByteWriter w, uint objectBufferLength)
    {
        w.WriteByte(Version);
        w.WriteByte(Endianness);
        w.WriteUInt16(CommonHeaderLength);
        w.WriteUInt32(Filler);
        w.WriteUInt32(objectBufferLength);
        w.WriteUInt32(Filler);
    }

    /// <summary>Reads past the 16-byte prefix, returning the declared ObjectBufferLength.</summary>
    public static uint ReadPrefix(ByteReader r)
    {
        r.ReadByte();   // Version
        r.ReadByte();   // Endianness
        r.ReadUInt16(); // CommonHeaderLength
        r.ReadUInt32(); // Filler
        uint objectBufferLength = r.ReadUInt32();
        r.ReadUInt32(); // Filler
        return objectBufferLength;
    }
}

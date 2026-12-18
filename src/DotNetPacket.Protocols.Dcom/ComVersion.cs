using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// COMVERSION (MS-DCOM 2.2.11): the DCOM protocol version carried in ORPCTHIS/ORPCTHAT and the SCM
/// reply. A modern client advertises 5.7. Port of impacket <c>dcomrt.COMVERSION</c>.
/// </summary>
public sealed class ComVersion
{
    public ushort MajorVersion { get; set; } = DcomConstants.ComVersionMajor;

    public ushort MinorVersion { get; set; } = DcomConstants.ComVersionMinor;

    public void PackInto(ByteWriter w)
    {
        w.WriteUInt16(MajorVersion);
        w.WriteUInt16(MinorVersion);
    }

    public byte[] Pack()
    {
        var w = new ByteWriter(ByteOrder.Little);
        PackInto(w);
        return w.ToArray();
    }

    public static ComVersion Parse(ByteReader r) =>
        new() { MajorVersion = r.ReadUInt16(), MinorVersion = r.ReadUInt16() };
}

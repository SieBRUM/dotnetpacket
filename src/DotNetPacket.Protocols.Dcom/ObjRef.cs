using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// OBJREF (MS-DCOM 2.2.18): the marshalled form of a DCOM interface pointer. A common prefix
/// (signature "MEOW", a flags word selecting the variant, and the interface IID) is followed by one
/// of four bodies — STANDARD, HANDLER, CUSTOM or EXTENDED. Port of impacket <c>dcomrt.OBJREF</c> and
/// its <c>OBJREF_STANDARD</c> / <c>OBJREF_HANDLER</c> / <c>OBJREF_CUSTOM</c> / <c>OBJREF_EXTENDED</c>
/// variants. This is the payload a <see cref="MInterfacePointer"/> carries.
/// </summary>
public sealed class ObjRef
{
    public uint Flags { get; set; } = DcomConstants.FlagsObjRefStandard;

    public Guid Iid { get; set; }

    // STANDARD / HANDLER
    public StdObjRef? Std { get; set; }

    public DualStringArray? Resolver { get; set; }

    // HANDLER / CUSTOM
    public Guid Clsid { get; set; }

    // CUSTOM
    public uint CustomCbExtension { get; set; }

    public byte[] CustomObjectData { get; set; } = Array.Empty<byte>();

    // EXTENDED / fallback: anything we do not model is retained verbatim.
    public byte[] ExtendedData { get; set; } = Array.Empty<byte>();

    public void PackInto(ByteWriter w)
    {
        w.WriteUInt32(DcomConstants.ObjRefSignature);
        w.WriteUInt32(Flags);
        w.WriteBytes(Iid.ToByteArray());

        switch (Flags)
        {
            case DcomConstants.FlagsObjRefStandard:
                (Std ?? new StdObjRef()).PackInto(w);
                w.WriteBytes((Resolver ?? new DualStringArray()).Pack());
                break;

            case DcomConstants.FlagsObjRefHandler:
                (Std ?? new StdObjRef()).PackInto(w);
                w.WriteBytes(Clsid.ToByteArray());
                w.WriteBytes((Resolver ?? new DualStringArray()).Pack());
                break;

            case DcomConstants.FlagsObjRefCustom:
                w.WriteBytes(Clsid.ToByteArray());
                w.WriteUInt32(CustomCbExtension);
                w.WriteUInt32((uint)CustomObjectData.Length);
                w.WriteBytes(CustomObjectData);
                break;

            default:
                w.WriteBytes(ExtendedData);
                break;
        }
    }

    public byte[] Pack()
    {
        var w = new ByteWriter(ByteOrder.Little);
        PackInto(w);
        return w.ToArray();
    }

    public static ObjRef Parse(ByteReader r)
    {
        uint signature = r.ReadUInt32();
        if (signature != DcomConstants.ObjRefSignature)
        {
            throw new InvalidDataException(
                $"OBJREF signature mismatch: expected MEOW (0x{DcomConstants.ObjRefSignature:X8}), got 0x{signature:X8}");
        }

        var objRef = new ObjRef
        {
            Flags = r.ReadUInt32(),
            Iid = new Guid(r.ReadBytes(16)),
        };

        switch (objRef.Flags)
        {
            case DcomConstants.FlagsObjRefStandard:
                objRef.Std = StdObjRef.Parse(r);
                objRef.Resolver = DualStringArray.Parse(r);
                break;

            case DcomConstants.FlagsObjRefHandler:
                objRef.Std = StdObjRef.Parse(r);
                objRef.Clsid = new Guid(r.ReadBytes(16));
                objRef.Resolver = DualStringArray.Parse(r);
                break;

            case DcomConstants.FlagsObjRefCustom:
                objRef.Clsid = new Guid(r.ReadBytes(16));
                objRef.CustomCbExtension = r.ReadUInt32();
                uint size = r.ReadUInt32();
                objRef.CustomObjectData = r.ReadBytes((int)Math.Min(size, (uint)r.Remaining));
                break;

            default:
                objRef.ExtendedData = r.ReadBytes(r.Remaining);
                break;
        }

        return objRef;
    }

    /// <summary>The IPID to address subsequent ORPC calls to (STANDARD/HANDLER only).</summary>
    public Guid? Ipid => Std?.Ipid;
}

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
        uint extPtr = r.ReadUInt32(); // pExtensions referent pointer

        // When pExtensions is non-NULL, the deferred ORPC_EXTENT_ARRAY follows in the
        // NDR stream. Windows activation responses often include extension data (e.g.
        // error information). We must consume it so the reader advances past it to the
        // next field. Layout: Size (DWORD) + Reserved (DWORD) + Extent[] referent pointer
        // -> then deferred conformant array of ORPC_EXTENT pointers + bodies.
        if (extPtr != 0)
        {
            uint size = r.ReadUInt32();     // ORPC_EXTENT_ARRAY.Size
            r.ReadUInt32();                  // ORPC_EXTENT_ARRAY.Reserved
            uint arrRef = r.ReadUInt32();    // Extent[] conformant pointer
            if (arrRef != 0)
            {
                uint maxCount = r.ReadUInt32(); // conformant MaxCount
                // Read the referent pointers for each extent
                var extRefs = new uint[maxCount];
                for (int i = 0; i < (int)maxCount; i++)
                    extRefs[i] = r.ReadUInt32();
                // Consume each deferred ORPC_EXTENT body
                for (int i = 0; i < (int)maxCount; i++)
                {
                    if (extRefs[i] == 0) continue;
                    r.ReadBytes(16);             // ORPC_EXTENT.id (GUID)
                    uint dataSize = r.ReadUInt32(); // ORPC_EXTENT.size (bytes)
                    // data is a conformant byte array: MaxCount then data, padded to 8
                    uint arrMax = r.ReadUInt32();
                    int toRead = (int)((dataSize + 7) & ~7u); // 8-byte aligned
                    if (toRead > 0 && r.Remaining >= toRead)
                        r.ReadBytes(toRead);
                    else if (r.Remaining >= (int)dataSize)
                        r.ReadBytes((int)dataSize);
                    _ = arrMax;
                }
            }
            _ = size;
        }

        return o;
    }
}

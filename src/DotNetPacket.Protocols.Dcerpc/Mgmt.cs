using System.Buffers.Binary;
using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>One entry of an RPC interface-id vector: an interface's abstract-syntax UUID and version.</summary>
public sealed record DcerpcInterfaceId(Guid Uuid, ushort VersionMajor, ushort VersionMinor)
{
    /// <summary>The well-known interface name for this UUID, or null if not recognised.</summary>
    public string? Name => DcerpcInterface.NameOf(Uuid);

    public override string ToString() =>
        $"{Uuid} v{VersionMajor}.{VersionMinor}{(Name is null ? string.Empty : $"  ({Name})")}";
}

/// <summary>
/// The DCE remote-management interface (rpc_mgmt). Port of the slice of impacket's
/// <c>dcerpc.v5.mgmt</c> used by <c>rpcdump.py</c>: enumerate the interface ids
/// registered on an endpoint (<c>rpc_mgmt_inq_if_ids</c>, opnum 0). The pipe must
/// already be bound to the mgmt interface.
/// </summary>
public static class Mgmt
{
    private const ushort OpnumInqIfIds = 0;

    /// <summary>
    /// Calls rpc_mgmt_inq_if_ids and returns the registered interface ids. Response NDR:
    /// a unique pointer to a conformant <c>rpc_if_id_vector_t</c> (max_count, count, then
    /// a unique pointer per entry), the deferred <c>rpc_if_id_t</c> structs (uuid + major +
    /// minor), and a trailing error_status. When the negotiated transfer syntax is NDR64,
    /// pointers and conformant counts are 8 bytes wide (MS-RPCE 2.2.5).
    /// </summary>
    public static IReadOnlyList<DcerpcInterfaceId> InquireInterfaceIds(DcerpcPipe pipe)
    {
        byte[] stub = pipe.Call(OpnumInqIfIds, Array.Empty<byte>());

        return pipe.IsNdr64 ? ParseNdr64(stub) : ParseNdr32(stub);
    }

    private static IReadOnlyList<DcerpcInterfaceId> ParseNdr32(byte[] stub)
    {
        var reader = new NdrReader(stub);

        if (reader.ReadReferent() == 0)
        {
            return Array.Empty<DcerpcInterfaceId>();
        }

        reader.ReadUInt32();              // conformant max_count
        uint count = reader.ReadUInt32(); // count

        var present = new bool[count];
        for (uint i = 0; i < count; i++)
        {
            present[i] = reader.ReadReferent() != 0;
        }

        var result = new List<DcerpcInterfaceId>((int)count);
        for (uint i = 0; i < count; i++)
        {
            if (!present[i])
            {
                continue;
            }

            byte[] uuid = reader.ReadBytes(16);
            ushort major = reader.ReadUInt16();
            ushort minor = reader.ReadUInt16();
            result.Add(new DcerpcInterfaceId(new Guid(uuid), major, minor));
        }

        return result;
    }

    private static IReadOnlyList<DcerpcInterfaceId> ParseNdr64(byte[] stub)
    {
        var r = new ByteReader(stub, ByteOrder.Little);

        ulong referent = r.ReadUInt64();
        if (referent == 0)
        {
            return Array.Empty<DcerpcInterfaceId>();
        }

        ulong maxCount = r.ReadUInt64(); // conformant max_count (8 bytes in NDR64)
        uint count = r.ReadUInt32();      // count (uint32, 4 bytes)

        // Align to 8 for the pointer array
        int pad = (8 - (r.Position % 8)) % 8;
        r.Position += pad;

        var present = new bool[count];
        for (uint i = 0; i < count; i++)
        {
            present[i] = r.ReadUInt64() != 0;
        }

        var result = new List<DcerpcInterfaceId>((int)count);
        for (uint i = 0; i < count; i++)
        {
            if (!present[i])
            {
                continue;
            }

            byte[] uuid = r.ReadBytes(16);
            ushort major = r.ReadUInt16();
            ushort minor = r.ReadUInt16();
            // NDR64: rpc_if_id_t is 20 bytes (16+2+2), next struct aligns to its largest
            // member (the UUID at 4-byte alignment in NDR64 struct rules).
            int structPad = (4 - (r.Position % 4)) % 4;
            r.Position += structPad;
            result.Add(new DcerpcInterfaceId(new Guid(uuid), major, minor));
        }

        return result;
    }
}

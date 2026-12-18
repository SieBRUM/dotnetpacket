using System.Text;
using DotNetPacket.Core;
using DotNetPacket.Protocols.Smb;
using Xunit;

namespace DotNetPacket.Core.Tests;

public class Smb2CreateRequestTests
{
    [Fact]
    public void HasExpectedShapeAndName()
    {
        var request = new Smb2CreateRequest { Path = "readme.txt" };
        byte[] body = request.Pack();

        Assert.Equal((ushort)57, BitConverter.ToUInt16(body, 0));                 // StructureSize
        Assert.Equal((uint)Smb2AccessMask.FileGenericRead, BitConverter.ToUInt32(body, 24));
        Assert.Equal((ushort)(64 + 56), BitConverter.ToUInt16(body, 44));         // NameOffset
        ushort nameLength = BitConverter.ToUInt16(body, 46);
        Assert.Equal((ushort)("readme.txt".Length * 2), nameLength);
        Assert.Equal("readme.txt", Encoding.Unicode.GetString(body, 56, nameLength));
    }
}

public class Smb2CreateContextTests
{
    // Walk the create-context chain out of a packed CREATE *body* (no SMB2 header prepended).
    // Returns each context's (tag, data); asserts each starts 8-byte aligned from the header start.
    private static List<(uint Tag, byte[] Data)> WalkContexts(byte[] body)
    {
        uint offset = BitConverter.ToUInt32(body, 48);  // CreateContextsOffset (from header start)
        uint length = BitConverter.ToUInt32(body, 52);  // CreateContextsLength
        var result = new List<(uint, byte[])>();
        if (offset == 0 || length == 0)
        {
            return result;
        }

        int pos = (int)offset - Smb2Header.Size;         // into the header-less body
        while (true)
        {
            Assert.Equal(0, (Smb2Header.Size + pos) % 8); // 8-byte aligned from the header
            uint next = BitConverter.ToUInt32(body, pos);
            ushort nameOffset = BitConverter.ToUInt16(body, pos + 4);
            ushort nameLength = BitConverter.ToUInt16(body, pos + 6);
            // pos + 8 is the 2-byte Reserved field.
            ushort dataOffset = BitConverter.ToUInt16(body, pos + 10);
            uint dataLength = BitConverter.ToUInt32(body, pos + 12);
            Assert.Equal(4, nameLength);
            // Tag is 4 ASCII bytes, big-endian value.
            uint tag = (uint)((body[pos + nameOffset] << 24) | (body[pos + nameOffset + 1] << 16) |
                              (body[pos + nameOffset + 2] << 8) | body[pos + nameOffset + 3]);
            byte[] data = dataLength == 0
                ? Array.Empty<byte>()
                : body[(pos + dataOffset)..(pos + dataOffset + (int)dataLength)];
            result.Add((tag, data));
            if (next == 0)
            {
                break;
            }

            pos += (int)next;
        }

        return result;
    }

    [Fact]
    public void Default_SendsMxAcThenQFid_NoData()
    {
        byte[] body = new Smb2CreateRequest { Path = "readme.txt" }.Pack();

        uint offset = BitConverter.ToUInt32(body, 48);
        Assert.NotEqual(0u, offset);
        Assert.Equal(0u, offset % 8); // context list is 8-byte aligned

        List<(uint Tag, byte[] Data)> ctx = WalkContexts(body);
        Assert.Equal(
            new[] { Smb2CreateContextTag.QueryMaximalAccessRequest, Smb2CreateContextTag.QueryOnDiskId },
            ctx.Select(c => c.Tag).ToArray());
        Assert.All(ctx, c => Assert.Empty(c.Data)); // MxAc + QFid carry no request data
    }

    [Fact]
    public void DurableHandleV2_WhenEnabled_LeadsWith32ByteData_AndCreateGuid()
    {
        var guid = new byte[16];
        guid[0] = 0xAB;
        guid[15] = 0xCD;
        byte[] body = new Smb2CreateRequest
        {
            Path = "f",
            RequestDurableHandleV2 = true,
            DurableCreateGuid = guid,
        }.Pack();

        List<(uint Tag, byte[] Data)> ctx = WalkContexts(body);
        Assert.Equal(
            new[]
            {
                Smb2CreateContextTag.DurableHandleRequestV2,
                Smb2CreateContextTag.QueryMaximalAccessRequest,
                Smb2CreateContextTag.QueryOnDiskId,
            },
            ctx.Select(c => c.Tag).ToArray());

        byte[] dh2q = ctx[0].Data;
        Assert.Equal(32, dh2q.Length);
        Assert.Equal(0u, BitConverter.ToUInt32(dh2q, 0));  // Timeout
        Assert.Equal(0u, BitConverter.ToUInt32(dh2q, 4));  // Flags
        Assert.Equal(guid, dh2q[16..32]);                  // CreateGuid echoes back
    }

    [Fact]
    public void Lease_WhenRequested_LeadsWithRqLsV2_AndSetsOplockLease()
    {
        var key = new byte[16];
        key[0] = 0x5A;
        key[15] = 0xA5;
        byte[] body = new Smb2CreateRequest
        {
            Path = "f",
            RequestLease = true,
            LeaseKey = key,
        }.Pack();

        // RequestedOplockLevel (body offset 3) must be SMB2_OPLOCK_LEVEL_LEASE (0xFF).
        Assert.Equal((byte)Smb2OplockLevel.Lease, body[3]);

        List<(uint Tag, byte[] Data)> ctx = WalkContexts(body);
        Assert.Equal(
            new[]
            {
                Smb2CreateContextTag.RequestLease,
                Smb2CreateContextTag.QueryMaximalAccessRequest,
                Smb2CreateContextTag.QueryOnDiskId,
            },
            ctx.Select(c => c.Tag).ToArray());

        byte[] lease = ctx[0].Data;
        Assert.Equal(52, lease.Length);                               // SMB2_CREATE_REQUEST_LEASE_V2
        Assert.Equal(key, lease[0..16]);                              // LeaseKey echoes back
        Assert.Equal((uint)Smb2LeaseState.ReadWriteHandle, BitConverter.ToUInt32(lease, 16)); // RWH
    }

    [Fact]
    public void Response_ParsesGrantedLease()
    {
        var w = new ByteWriter(ByteOrder.Little);
        w.WriteBytes(new byte[Smb2Header.Size]);
        w.WriteUInt16(89); w.WriteByte(0); w.WriteByte(0);
        w.WriteUInt32(1);
        for (int i = 0; i < 5; i++) w.WriteUInt64(0);
        w.WriteUInt64(0); w.WriteUInt32(0x80); w.WriteUInt32(0);
        w.WriteBytes(new byte[16]); // FileId
        int contextsStart = Smb2Header.Size + 88;
        w.WriteUInt32((uint)contextsStart);
        // One RqLs response context: header(16) + name(4)+pad(4) + data(32) = 56.
        var cw = new ByteWriter(ByteOrder.Little);
        cw.WriteUInt32(0); cw.WriteUInt16(16); cw.WriteUInt16(4); cw.WriteUInt16(0); cw.WriteUInt16(24); cw.WriteUInt32(32);
        cw.WriteUInt32(Smb2CreateContextTag.RequestLease, ByteOrder.Big);
        cw.WriteBytes(new byte[4]);                 // name pad
        cw.WriteBytes(new byte[16]);                // LeaseKey
        cw.WriteUInt32((uint)Smb2LeaseState.ReadWriteHandle); // granted LeaseState
        cw.WriteBytes(new byte[12]);                // rest of the v2 response (pad to 32)
        byte[] contexts = cw.ToArray();
        w.WriteUInt32((uint)contexts.Length);
        w.WriteBytes(contexts);

        var response = new Smb2CreateResponse();
        response.Unpack(w.ToArray());
        Assert.Equal(Smb2LeaseState.ReadWriteHandle, response.GrantedLeaseState);
    }

    [Fact]
    public void ContextsDisabled_EmitsNone()
    {
        byte[] body = new Smb2CreateRequest
        {
            Path = "readme.txt",
            RequestMaximalAccess = false,
            RequestOnDiskId = false,
        }.Pack();

        Assert.Equal(0u, BitConverter.ToUInt32(body, 48)); // CreateContextsOffset
        Assert.Equal(0u, BitConverter.ToUInt32(body, 52)); // CreateContextsLength
    }

    [Fact]
    public void Response_ParsesMaximalAccessAndOnDiskId()
    {
        // Build a CREATE response carrying MxAc + QFid response contexts and confirm both are lifted.
        var w = new ByteWriter(ByteOrder.Little);
        w.WriteBytes(new byte[Smb2Header.Size]);
        w.WriteUInt16(89); w.WriteByte(0); w.WriteByte(0);
        w.WriteUInt32(1);                       // CreateAction
        for (int i = 0; i < 5; i++) w.WriteUInt64(0); // 4 filetimes + AllocationSize
        w.WriteUInt64(123);                     // EndOfFile
        w.WriteUInt32(0x80);                    // FileAttributes
        w.WriteUInt32(0);                       // Reserved2
        w.WriteBytes(new byte[16]);             // FileId

        // Contexts start right after the CREATE response fixed part (header 64 + 88 = 152, 8-aligned).
        int contextsStart = Smb2Header.Size + 88;
        w.WriteUInt32((uint)contextsStart);     // CreateContextsOffset
        // Two contexts: MxAc (Next=40) then QFid (Next=0).
        var cw = new ByteWriter(ByteOrder.Little);
        // MxAc: header(16) + name(4)+pad(4) + data(8) = 32, padded to 40.
        cw.WriteUInt32(40); cw.WriteUInt16(16); cw.WriteUInt16(4); cw.WriteUInt16(0); cw.WriteUInt16(24); cw.WriteUInt32(8);
        cw.WriteUInt32(Smb2CreateContextTag.QueryMaximalAccessRequest, ByteOrder.Big);
        cw.WriteBytes(new byte[4]);             // name pad
        cw.WriteUInt32(0);                      // QueryStatus
        cw.WriteUInt32(0x001F01FF);             // MaximalAccess
        cw.WriteBytes(new byte[8]);             // pad 32 -> 40
        // QFid: header(16) + name(4)+pad(4) + data(32) = 56.
        cw.WriteUInt32(0); cw.WriteUInt16(16); cw.WriteUInt16(4); cw.WriteUInt16(0); cw.WriteUInt16(24); cw.WriteUInt32(32);
        cw.WriteUInt32(Smb2CreateContextTag.QueryOnDiskId, ByteOrder.Big);
        cw.WriteBytes(new byte[4]);             // name pad
        var diskId = new byte[32];
        diskId[0] = 0x11; diskId[8] = 0x22;     // FileId[0]=0x11, VolumeId[0]=0x22
        cw.WriteBytes(diskId);
        byte[] contexts = cw.ToArray();
        w.WriteUInt32((uint)contexts.Length);   // CreateContextsLength
        w.WriteBytes(contexts);

        var response = new Smb2CreateResponse();
        response.Unpack(w.ToArray());

        Assert.Equal(0x001F01FFu, response.MaximalAccess);
        Assert.Equal(0x11, response.OnDiskFileId![0]);
        Assert.Equal(0x22, response.OnDiskVolumeId![0]);
    }
}

public class Smb2ReadRequestTests
{
    [Fact]
    public void HasExpectedShape()
    {
        var fileId = new byte[16];
        fileId[0] = 0xAB;
        var request = new Smb2ReadRequest { FileId = fileId, Offset = 0x1000, Length = 59 };
        byte[] body = request.Pack();

        Assert.Equal((ushort)49, BitConverter.ToUInt16(body, 0)); // StructureSize
        Assert.Equal(59u, BitConverter.ToUInt32(body, 4));        // Length
        Assert.Equal(0x1000ul, BitConverter.ToUInt64(body, 8));   // Offset
        Assert.Equal(0xAB, body[16]);                             // FileId[0]
        Assert.Equal(49, body.Length);                            // 48 fixed + 1 pad byte
        Assert.Equal(0x50, body[2]);                              // Padding = 0x50 like Windows/impacket (not 0)
    }
}

public class Smb2CloseRequestTests
{
    [Fact]
    public void HasExpectedShape()
    {
        byte[] body = new Smb2CloseRequest { FileId = new byte[16], Flags = Smb2CloseRequest.PostQueryAttrib }.Pack();
        Assert.Equal((ushort)24, BitConverter.ToUInt16(body, 0));
        Assert.Equal((ushort)0x0001, BitConverter.ToUInt16(body, 2)); // POSTQUERY_ATTRIB like Windows (impacket: 0)
        Assert.Equal(24, body.Length);
    }
}

public class Smb2ResponseParseTests
{
    [Fact]
    public void Create_ParsesSizeAndFileId()
    {
        var writer = new ByteWriter(ByteOrder.Little);
        writer.WriteBytes(new byte[Smb2Header.Size]); // header placeholder
        writer.WriteUInt16(89);          // StructureSize
        writer.WriteByte(0);             // OplockLevel
        writer.WriteByte(0);             // Flags
        writer.WriteUInt32(1);           // CreateAction (FILE_OPENED)
        writer.WriteUInt64(0);           // CreationTime
        writer.WriteUInt64(0);           // LastAccessTime
        writer.WriteUInt64(0);           // LastWriteTime
        writer.WriteUInt64(0);           // ChangeTime
        writer.WriteUInt64(0);           // AllocationSize
        writer.WriteUInt64(59);          // EndOfFile
        writer.WriteUInt32(0x80);        // FileAttributes (NORMAL)
        writer.WriteUInt32(0);           // Reserved2
        var fileId = new byte[16];
        fileId[0] = 0x42;
        writer.WriteBytes(fileId);
        writer.WriteUInt32(0);           // CreateContextsOffset
        writer.WriteUInt32(0);           // CreateContextsLength

        var response = new Smb2CreateResponse();
        response.Unpack(writer.ToArray());

        Assert.Equal(59ul, response.EndOfFile);
        Assert.Equal(0x42, response.FileId[0]);
    }

    [Fact]
    public void Read_ParsesData()
    {
        byte[] payload = Encoding.ASCII.GetBytes("hello smb");
        var writer = new ByteWriter(ByteOrder.Little);
        writer.WriteBytes(new byte[Smb2Header.Size]); // header placeholder
        writer.WriteUInt16(17);                        // StructureSize
        writer.WriteByte((byte)(Smb2Header.Size + 16));// DataOffset = 80
        writer.WriteByte(0);                           // Reserved
        writer.WriteUInt32((uint)payload.Length);      // DataLength
        writer.WriteUInt32(0);                         // DataRemaining
        writer.WriteUInt32(0);                         // Reserved2
        writer.WriteBytes(payload);                    // data at offset 80

        var response = new Smb2ReadResponse();
        response.Unpack(writer.ToArray());

        Assert.Equal(payload, response.Data);
    }
}

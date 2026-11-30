using System.Security.Cryptography;
using System.Text;
using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Smb;

/// <summary>
/// SMB2 CREATE request (MS-SMB2 2.2.13): open or create a file/directory on a
/// connected tree. Port of impacket's <c>smb3structs.SMB2Create</c>, but — like a real
/// modern Windows client and unlike impacket (whose examples send none) — it appends the
/// SMB2 create contexts a Windows 10/11 client sends on an open (MS-SMB2 2.2.13.2). See
/// <c>docs/REALISM.md</c> / <c>docs/WIRE_DIFF.md</c>.
/// </summary>
public sealed class Smb2CreateRequest : NetStructure
{
    public override ByteOrder ByteOrder => ByteOrder.Little;

    public Smb2OplockLevel OplockLevel { get; set; } = Smb2OplockLevel.None;

    public Smb2ImpersonationLevel ImpersonationLevel { get; set; } = Smb2ImpersonationLevel.Impersonation;

    public Smb2AccessMask DesiredAccess { get; set; } = Smb2AccessMask.FileGenericRead;

    public Smb2FileAttributes FileAttributes { get; set; } = Smb2FileAttributes.None;

    public Smb2ShareAccess ShareAccess { get; set; } = Smb2ShareAccess.All;

    public Smb2CreateDisposition CreateDisposition { get; set; } = Smb2CreateDisposition.Open;

    public Smb2CreateOptions CreateOptions { get; set; } = Smb2CreateOptions.NonDirectoryFile;

    /// <summary>Share-relative path, no leading backslash (e.g. <c>readme.txt</c> or <c>dir\file.txt</c>).</summary>
    public string Path { get; set; } = string.Empty;

    // --- Create contexts (MS-SMB2 2.2.13.2). Windows sends these on an open; impacket sends none. ---

    /// <summary>
    /// SMB2_CREATE_QUERY_MAXIMAL_ACCESS_REQUEST ("MxAc"): ask the server for the caller's effective
    /// access to the opened file. Windows sends it on essentially every open (zero-length data, no
    /// Timestamp), independent of oplock/lease, so it is on by default.
    /// </summary>
    public bool RequestMaximalAccess { get; set; } = true;

    /// <summary>
    /// SMB2_CREATE_QUERY_ON_DISK_ID ("QFid"): ask the server for the file's on-disk FileId/VolumeId.
    /// Windows sends it on essentially every open; on by default.
    /// </summary>
    public bool RequestOnDiskId { get; set; } = true;

    /// <summary>
    /// SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 ("DH2Q"). A real client only sends this paired with a
    /// lease or batch oplock (the server ignores it otherwise, MS-SMB2 3.3.5.9.10), so to avoid an
    /// unrealistic byte combination it is <b>off by default</b>; enable it together with an
    /// oplock/lease. When set, <see cref="DurableCreateGuid"/> is sent (a fresh GUID if unset).
    /// </summary>
    public bool RequestDurableHandleV2 { get; set; }

    /// <summary>The CreateGuid for the DH2Q context; a fresh one is generated per request when null.</summary>
    public byte[]? DurableCreateGuid { get; set; }

    /// <summary>
    /// SMB2_CREATE_REQUEST_LEASE_V2 ("RqLs"): request a lease on the open. A modern Windows client
    /// requests a read/handle/write lease on essentially every file open (and sets the CREATE's
    /// RequestedOplockLevel to SMB2_OPLOCK_LEVEL_LEASE); impacket requests none. On for file opens.
    /// </summary>
    public bool RequestLease { get; set; }

    /// <summary>The lease state to request (default read+handle+write, like Windows).</summary>
    public Smb2LeaseState LeaseState { get; set; } = Smb2LeaseState.ReadWriteHandle;

    /// <summary>The 16-byte LeaseKey; a fresh one is generated per request when null.</summary>
    public byte[]? LeaseKey { get; set; }

    public override void PackInto(ByteWriter writer)
    {
        byte[] name = Encoding.Unicode.GetBytes(Path);
        byte[] nameBuffer = name.Length > 0 ? name : new byte[] { 0 };

        // Build the create-context blob (8-byte aligned from the start of the SMB2 header).
        int afterName = Smb2Header.Size + 56 + nameBuffer.Length;
        int contextsStart = Align8(afterName);
        byte[] contexts = BuildContexts();
        uint contextsOffset = contexts.Length > 0 ? (uint)contextsStart : 0u;

        // Requesting a lease requires RequestedOplockLevel = SMB2_OPLOCK_LEVEL_LEASE (MS-SMB2 3.3.5.9).
        byte oplock = RequestLease ? (byte)Smb2OplockLevel.Lease : (byte)OplockLevel;

        writer.WriteUInt16(57);                                 // StructureSize (fixed 56, +1)
        writer.WriteByte(0);                                    // SecurityFlags
        writer.WriteByte(oplock);
        writer.WriteUInt32((uint)ImpersonationLevel);
        writer.WriteUInt64(0);                                  // SmbCreateFlags
        writer.WriteUInt64(0);                                  // Reserved
        writer.WriteUInt32((uint)DesiredAccess);
        writer.WriteUInt32((uint)FileAttributes);
        writer.WriteUInt32((uint)ShareAccess);
        writer.WriteUInt32((uint)CreateDisposition);
        writer.WriteUInt32((uint)CreateOptions);
        writer.WriteUInt16((ushort)(Smb2Header.Size + 56));     // NameOffset
        writer.WriteUInt16((ushort)name.Length);                // NameLength
        writer.WriteUInt32(contextsOffset);                     // CreateContextsOffset
        writer.WriteUInt32((uint)contexts.Length);              // CreateContextsLength
        writer.WriteBytes(nameBuffer);                          // buffer (>=1 byte)

        if (contexts.Length > 0)
        {
            // Pad between the name and the 8-byte-aligned context list.
            for (int i = afterName; i < contextsStart; i++)
            {
                writer.WriteByte(0);
            }

            writer.WriteBytes(contexts);
        }
    }

    // The contexts a Windows client sends, in its order: RqLs, DH2Q (if enabled), MxAc, QFid.
    private byte[] BuildContexts()
    {
        var list = new List<byte[]>();
        if (RequestLease)
        {
            list.Add(BuildContext(Smb2CreateContextTag.RequestLease, BuildLeaseV2Data()));
        }

        if (RequestDurableHandleV2)
        {
            list.Add(BuildContext(Smb2CreateContextTag.DurableHandleRequestV2, BuildDh2qData()));
        }

        if (RequestMaximalAccess)
        {
            list.Add(BuildContext(Smb2CreateContextTag.QueryMaximalAccessRequest, Array.Empty<byte>()));
        }

        if (RequestOnDiskId)
        {
            list.Add(BuildContext(Smb2CreateContextTag.QueryOnDiskId, Array.Empty<byte>()));
        }

        if (list.Count == 0)
        {
            return Array.Empty<byte>();
        }

        var blob = new ByteWriter(ByteOrder.Little);
        for (int i = 0; i < list.Count; i++)
        {
            bool last = i == list.Count - 1;
            // Next is the offset from this context to the next (0 on the last), i.e. this context's
            // 8-byte-padded length.
            blob.WriteUInt32(last ? 0u : (uint)list[i].Length);
            blob.WriteBytes(list[i].AsSpan(4)); // the rest of the already-built context (after its Next field)
        }

        return blob.ToArray();
    }

    // One SMB2_CREATE_CONTEXT (MS-SMB2 2.2.13.2): 16-byte fixed part, the 4-byte ASCII Name tag, then
    // (8-byte-aligned) Data, padded to an 8-byte boundary. Next is left 0 here and patched by the caller.
    private static byte[] BuildContext(uint tag, byte[] data)
    {
        var w = new ByteWriter(ByteOrder.Little);
        bool hasData = data.Length > 0;
        w.WriteUInt32(0);                               // Next (patched when stitched)
        w.WriteUInt16(16);                              // NameOffset (name follows the 16-byte header)
        w.WriteUInt16(4);                               // NameLength (the 4-char tag)
        w.WriteUInt16(0);                               // Reserved
        w.WriteUInt16(hasData ? (ushort)24 : (ushort)0); // DataOffset (16 header + 4 name + 4 pad)
        w.WriteUInt32((uint)data.Length);               // DataLength
        w.WriteUInt32(tag, ByteOrder.Big);              // Name: the 4 ASCII tag bytes, big-endian
        if (hasData)
        {
            w.WriteBytes(new byte[4]);                  // pad name (4) up to the 8-byte Data boundary
            w.WriteBytes(data);
        }

        // Pad the whole context to an 8-byte multiple (the inter-context alignment).
        byte[] bytes = w.ToArray();
        int padded = Align8(bytes.Length);
        if (padded != bytes.Length)
        {
            Array.Resize(ref bytes, padded);
        }

        return bytes;
    }

    private byte[] BuildDh2qData()
    {
        byte[] guid = DurableCreateGuid is { Length: 16 } g ? g : RandomNumberGenerator.GetBytes(16);
        var w = new ByteWriter(ByteOrder.Little);
        w.WriteUInt32(0);                               // Timeout (0 = server default)
        w.WriteUInt32((uint)Smb2DurableHandleV2Flags.None); // Flags
        w.WriteBytes(new byte[8]);                      // Reserved
        w.WriteBytes(guid);                             // CreateGuid
        return w.ToArray();
    }

    // SMB2_CREATE_REQUEST_LEASE_V2 (MS-SMB2 2.2.13.2.10), 52 bytes — the lease form a 3.x client sends.
    private byte[] BuildLeaseV2Data()
    {
        byte[] key = LeaseKey is { Length: 16 } k ? k : RandomNumberGenerator.GetBytes(16);

        // A directory lease is read+handle only — Windows never requests write-caching on a directory,
        // so drop the write bit for a directory open to avoid an unrealistic combination.
        Smb2LeaseState state = LeaseState;
        if (CreateOptions.HasFlag(Smb2CreateOptions.DirectoryFile))
        {
            state &= ~Smb2LeaseState.WriteCaching;
        }

        var w = new ByteWriter(ByteOrder.Little);
        w.WriteBytes(key);                 // LeaseKey (16)
        w.WriteUInt32((uint)state);        // LeaseState
        w.WriteUInt32(0);                  // Flags
        w.WriteUInt64(0);                  // LeaseDuration
        w.WriteBytes(new byte[16]);        // ParentLeaseKey
        w.WriteUInt16(0);                  // Epoch
        w.WriteUInt16(0);                  // Reserved
        return w.ToArray();
    }

    private static int Align8(int value) => (value + 7) & ~7;
}

/// <summary>SMB2 CREATE response (MS-SMB2 2.2.14). The 16-byte FileId is the open handle.</summary>
public sealed class Smb2CreateResponse : NetStructure
{
    public override ByteOrder ByteOrder => ByteOrder.Little;

    public uint CreateAction { get; private set; }

    public ulong EndOfFile { get; private set; }

    public Smb2FileAttributes FileAttributes { get; private set; }

    public byte[] FileId { get; private set; } = new byte[16];

    /// <summary>
    /// The effective access mask from the server's SMB2_CREATE_QUERY_MAXIMAL_ACCESS_RESPONSE ("MxAc"),
    /// when the request asked for it and the server answered; null otherwise.
    /// </summary>
    public uint? MaximalAccess { get; private set; }

    /// <summary>The 8-byte on-disk file id from the "QFid" response context, when present.</summary>
    public byte[]? OnDiskFileId { get; private set; }

    /// <summary>The 8-byte volume id from the "QFid" response context, when present.</summary>
    public byte[]? OnDiskVolumeId { get; private set; }

    /// <summary>The lease state the server granted (the "RqLs" response context), when present.</summary>
    public Smb2LeaseState? GrantedLeaseState { get; private set; }

    public override void Unpack(ByteReader reader)
    {
        reader.Position += Smb2Header.Size; // skip the SMB2 header

        reader.ReadUInt16(); // StructureSize
        reader.ReadByte();   // OplockLevel
        reader.ReadByte();   // Flags
        CreateAction = reader.ReadUInt32();
        reader.ReadUInt64(); // CreationTime
        reader.ReadUInt64(); // LastAccessTime
        reader.ReadUInt64(); // LastWriteTime
        reader.ReadUInt64(); // ChangeTime
        reader.ReadUInt64(); // AllocationSize
        EndOfFile = reader.ReadUInt64();
        FileAttributes = (Smb2FileAttributes)reader.ReadUInt32();
        reader.ReadUInt32(); // Reserved2
        FileId = reader.ReadBytes(16);

        uint contextsOffset = reader.ReadUInt32(); // CreateContextsOffset (from the SMB2 header start)
        uint contextsLength = reader.ReadUInt32(); // CreateContextsLength
        if (contextsOffset != 0 && contextsLength != 0)
        {
            ParseResponseContexts(reader, (int)contextsOffset, (int)contextsLength);
        }
    }

    // Walk the response create-context list (MS-SMB2 2.2.13.2 chain) and lift the contexts we asked
    // for. Defensive: unknown tags and malformed offsets are skipped, so a server that answers with a
    // different set never breaks the open.
    private void ParseResponseContexts(ByteReader reader, int offset, int length)
    {
        int pos = offset;
        int end = offset + length;
        while (pos >= 0 && pos + 16 <= end)
        {
            reader.Position = pos;
            uint next = reader.ReadUInt32();
            ushort nameOffset = reader.ReadUInt16();
            ushort nameLength = reader.ReadUInt16();
            reader.ReadUInt16(); // Reserved
            ushort dataOffset = reader.ReadUInt16();
            uint dataLength = reader.ReadUInt32();

            if (nameLength == 4 && nameOffset != 0)
            {
                reader.Position = pos + nameOffset;
                uint tag = reader.ReadUInt32(ByteOrder.Big); // the 4 ASCII tag bytes
                int dataPos = pos + dataOffset;
                switch (tag)
                {
                    case Smb2CreateContextTag.QueryMaximalAccessRequest when dataOffset != 0 && dataLength >= 8:
                        reader.Position = dataPos;
                        reader.ReadUInt32();                  // QueryStatus
                        MaximalAccess = reader.ReadUInt32();  // MaximalAccess
                        break;
                    case Smb2CreateContextTag.QueryOnDiskId when dataOffset != 0 && dataLength >= 16:
                        reader.Position = dataPos;
                        OnDiskFileId = reader.ReadBytes(8);
                        OnDiskVolumeId = reader.ReadBytes(8);
                        break;
                    case Smb2CreateContextTag.RequestLease when dataOffset != 0 && dataLength >= 20:
                        // SMB2_CREATE_RESPONSE_LEASE(_V2): LeaseKey(16) then the granted LeaseState(4).
                        reader.Position = dataPos + 16;
                        GrantedLeaseState = (Smb2LeaseState)reader.ReadUInt32();
                        break;
                }
            }

            if (next == 0)
            {
                break;
            }

            pos += (int)next;
        }
    }
}

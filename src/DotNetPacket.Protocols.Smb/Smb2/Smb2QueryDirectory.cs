using System.Text;
using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Smb;

/// <summary>File information classes for QUERY_DIRECTORY (MS-FSCC 2.4).</summary>
public enum Smb2FileInfoClass : byte
{
    FileDirectoryInformation = 0x01,
    FileFullDirectoryInformation = 0x02,
    FileBothDirectoryInformation = 0x03,
    FileNamesInformation = 0x0C,
    FileIdBothDirectoryInformation = 0x25,
}

/// <summary>One parsed directory entry (name, size, attributes, and — for the
/// FileIdBothDirectoryInformation class — the on-disk FileId, else 0).</summary>
public sealed record Smb2DirectoryEntry(string Name, ulong EndOfFile, Smb2FileAttributes Attributes, ulong FileId = 0)
{
    public bool IsDirectory => Attributes.HasFlag(Smb2FileAttributes.Directory);
}

/// <summary>
/// SMB2 QUERY_DIRECTORY request (MS-SMB2 2.2.33): enumerate a directory handle.
/// Port of impacket's <c>smb3structs.SMB2QueryDirectory</c>.
/// </summary>
public sealed class Smb2QueryDirectoryRequest : NetStructure
{
    public override ByteOrder ByteOrder => ByteOrder.Little;

    /// <summary>
    /// The directory information class to enumerate with. Defaults to
    /// <see cref="Smb2FileInfoClass.FileIdBothDirectoryInformation"/> (0x25) — the class a real Windows
    /// client (Explorer / <c>dir</c>) uses, which carries the 8-byte on-disk FileId and the 8.3 short
    /// name. impacket does not use 0x25 at all (its smb3structs define only 0x01/0x03/0x0C), so the richer
    /// class is itself a divergence from the Python tool. See docs/WIRE_DIFF.md.
    /// </summary>
    public Smb2FileInfoClass FileInformationClass { get; set; } = Smb2FileInfoClass.FileIdBothDirectoryInformation;

    public byte Flags { get; set; }

    public byte[] FileId { get; set; } = new byte[16];

    /// <summary>Search pattern, e.g. "*".</summary>
    public string SearchPattern { get; set; } = "*";

    public uint OutputBufferLength { get; set; } = 65536;

    public override void PackInto(ByteWriter writer)
    {
        byte[] pattern = Encoding.Unicode.GetBytes(SearchPattern);
        writer.WriteUInt16(33);                               // StructureSize (fixed 32, +1)
        writer.WriteByte((byte)FileInformationClass);
        writer.WriteByte(Flags);
        writer.WriteUInt32(0);                                // FileIndex
        writer.WriteBytes(FileId.Length == 16 ? FileId : new byte[16]);
        writer.WriteUInt16((ushort)(Smb2Header.Size + 32));   // FileNameOffset
        writer.WriteUInt16((ushort)pattern.Length);           // FileNameLength
        writer.WriteUInt32(OutputBufferLength);
        writer.WriteBytes(pattern);
    }
}

/// <summary>
/// SMB2 QUERY_DIRECTORY response (MS-SMB2 2.2.34). Parses the chained directory-information
/// entries from the output buffer. The three "directory" classes that share the common
/// time/size/attribute header are supported — FileDirectoryInformation (MS-FSCC 2.4.10),
/// FileBothDirectoryInformation (2.4.8), and FileIdBothDirectoryInformation (2.4.17, the Windows
/// default) — which differ only in the fixed fields between FileNameLength and FileName.
/// </summary>
public static class Smb2QueryDirectoryResponse
{
    public static IReadOnlyList<Smb2DirectoryEntry> Parse(
        byte[] message, Smb2FileInfoClass infoClass = Smb2FileInfoClass.FileDirectoryInformation)
    {
        var reader = new ByteReader(message, ByteOrder.Little);
        reader.Position = Smb2Header.Size;

        reader.ReadUInt16(); // StructureSize
        ushort outputOffset = reader.ReadUInt16();
        uint outputLength = reader.ReadUInt32();

        var entries = new List<Smb2DirectoryEntry>();
        if (outputLength == 0)
        {
            return entries;
        }

        int bufferStart = outputOffset;
        int position = bufferStart;
        while (true)
        {
            reader.Position = position;
            uint nextEntryOffset = reader.ReadUInt32();
            reader.ReadUInt32();            // FileIndex
            reader.ReadUInt64();            // CreationTime
            reader.ReadUInt64();            // LastAccessTime
            reader.ReadUInt64();            // LastWriteTime
            reader.ReadUInt64();            // ChangeTime
            ulong endOfFile = reader.ReadUInt64();
            reader.ReadUInt64();            // AllocationSize
            var attributes = (Smb2FileAttributes)reader.ReadUInt32();
            uint fileNameLength = reader.ReadUInt32();

            // The fixed fields between FileNameLength and FileName depend on the information class.
            ulong fileId = 0;
            switch (infoClass)
            {
                case Smb2FileInfoClass.FileDirectoryInformation:
                    break;                                  // name follows immediately
                case Smb2FileInfoClass.FileBothDirectoryInformation:
                    reader.ReadUInt32();                    // EaSize
                    reader.ReadByte();                      // ShortNameLength
                    reader.ReadByte();                      // Reserved
                    reader.ReadBytes(24);                   // ShortName (fixed 24 bytes)
                    break;
                case Smb2FileInfoClass.FileIdBothDirectoryInformation:
                    reader.ReadUInt32();                    // EaSize
                    reader.ReadByte();                      // ShortNameLength
                    reader.ReadByte();                      // Reserved1
                    reader.ReadBytes(24);                   // ShortName (fixed 24 bytes)
                    reader.ReadUInt16();                    // Reserved2
                    fileId = reader.ReadUInt64();           // FileId (on-disk file reference number)
                    break;
                default:
                    throw new NotSupportedException(
                        $"QUERY_DIRECTORY response parse not implemented for {infoClass}.");
            }

            byte[] nameBytes = reader.ReadBytes((int)fileNameLength);
            entries.Add(new Smb2DirectoryEntry(
                Encoding.Unicode.GetString(nameBytes), endOfFile, attributes, fileId));

            if (nextEntryOffset == 0)
            {
                break;
            }

            position += (int)nextEntryOffset;
        }

        return entries;
    }
}

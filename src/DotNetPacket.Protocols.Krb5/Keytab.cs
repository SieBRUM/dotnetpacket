using System.Buffers.Binary;
using System.Text;
using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Krb5;

/// <summary>
/// Kerberos enctype numbers as used in a keytab's <see cref="KeyBlock"/>.
/// Port of the <c>Enctype</c> enum in <c>impacket.krb5.keytab</c>.
/// </summary>
public enum KeytabEnctype
{
    DesCrc = 1,
    DesMd4 = 2,
    DesMd5 = 3,
    Des3 = 16,
    Aes128 = 17,
    Aes256 = 18,
    Rc4 = 23,
}

/// <summary>
/// A keytab <c>CountedOctetString</c>: a big-endian <c>uint16</c> length followed by that many
/// raw bytes. Port of <c>impacket.krb5.keytab.CountedOctetString</c>. Note this differs from the
/// ccache <c>CountedOctetString</c> only in that the length prefix is 16-bit (ccache uses 32-bit).
/// </summary>
public sealed class KeytabCountedOctetString
{
    /// <summary>The raw byte payload (its length is written as the big-endian uint16 prefix).</summary>
    public byte[] Data { get; set; } = Array.Empty<byte>();

    public KeytabCountedOctetString()
    {
    }

    public KeytabCountedOctetString(byte[] data) => Data = data;

    internal static KeytabCountedOctetString Read(ByteReader r)
    {
        int length = r.ReadUInt16(ByteOrder.Big);
        return new KeytabCountedOctetString(r.ReadBytes(length));
    }

    internal void Write(ByteWriter w)
    {
        w.WriteUInt16((ushort)Data.Length, ByteOrder.Big);
        w.WriteBytes(Data);
    }
}

/// <summary>
/// A keytab key: a big-endian <c>uint16</c> enctype followed by the key as a
/// <see cref="KeytabCountedOctetString"/>. Port of <c>impacket.krb5.keytab.KeyBlock</c>.
/// </summary>
public sealed class KeyBlock
{
    /// <summary>The Kerberos enctype number (see <see cref="KeytabEnctype"/>).</summary>
    public ushort KeyType { get; set; }

    /// <summary>The raw key bytes.</summary>
    public byte[] KeyValue { get; set; } = Array.Empty<byte>();

    /// <summary>The enctype rendered as a name (e.g. <c>AES256</c>) or <c>UNKNOWN:0x..</c>.</summary>
    public string PrettyKeyType() =>
        Enum.IsDefined(typeof(KeytabEnctype), (int)KeyType)
            ? ((KeytabEnctype)KeyType).ToString()
            : $"UNKNOWN:0x{KeyType:x}";

    internal static KeyBlock Read(ByteReader r)
    {
        ushort keyType = r.ReadUInt16(ByteOrder.Big);
        KeytabCountedOctetString value = KeytabCountedOctetString.Read(r);
        return new KeyBlock { KeyType = keyType, KeyValue = value.Data };
    }

    internal void Write(ByteWriter w)
    {
        w.WriteUInt16(KeyType, ByteOrder.Big);
        new KeytabCountedOctetString(KeyValue).Write(w);
    }
}

/// <summary>
/// A keytab principal: a big-endian <c>uint16</c> component count, the realm, that many name
/// components (each a <see cref="KeytabCountedOctetString"/>), and a trailing big-endian
/// <c>uint32</c> name-type. Port of <c>impacket.krb5.keytab.KeytabPrincipal</c>. Unlike the ccache
/// principal, the component count is a plain <c>uint16</c> and the name-type follows the components.
/// </summary>
public sealed class KeytabPrincipal
{
    /// <summary>The realm bytes (e.g. UTF-8 of <c>LAB.LOCAL</c>).</summary>
    public byte[] Realm { get; set; } = Array.Empty<byte>();

    /// <summary>The principal name components (e.g. <c>host</c>, <c>lab.example$</c>).</summary>
    public List<byte[]> Components { get; set; } = new();

    /// <summary>The principal name-type (<c>NT_PRINCIPAL</c>=1, <c>NT_SRV_INST</c>=2, …).</summary>
    public uint NameType { get; set; }

    /// <summary>The realm decoded as UTF-8.</summary>
    public string RealmString => Encoding.UTF8.GetString(Realm);

    /// <summary>The components joined with <c>/</c> and decoded as UTF-8.</summary>
    public string Name => string.Join('/', Components.Select(c => Encoding.UTF8.GetString(c)));

    /// <summary><c>component/.../component@REALM</c>, matching impacket's <c>prettyPrint</c>.</summary>
    public string PrettyPrint() => $"{Name}@{RealmString}";

    internal static KeytabPrincipal Read(ByteReader r)
    {
        var p = new KeytabPrincipal();
        int numComponents = r.ReadUInt16(ByteOrder.Big);
        p.Realm = KeytabCountedOctetString.Read(r).Data;
        for (int i = 0; i < numComponents; i++)
        {
            p.Components.Add(KeytabCountedOctetString.Read(r).Data);
        }

        p.NameType = r.ReadUInt32(ByteOrder.Big);
        return p;
    }

    internal void Write(ByteWriter w)
    {
        w.WriteUInt16((ushort)Components.Count, ByteOrder.Big);
        new KeytabCountedOctetString(Realm).Write(w);
        foreach (byte[] component in Components)
        {
            new KeytabCountedOctetString(component).Write(w);
        }

        w.WriteUInt32(NameType, ByteOrder.Big);
    }
}

/// <summary>
/// One keytab entry. On the wire: a big-endian <b>signed</b> <c>int32</c> size (the "hole"
/// convention — a negative size marks a deleted/free slot, and the byte count it names excludes
/// the 4-byte size field itself), then the principal, a <c>uint32</c> timestamp, a <c>uint8</c>
/// vno8, the <see cref="KeyBlock"/>, and finally an optional trailing <c>uint32</c> kvno if the
/// entry still has &gt;=4 bytes left. Port of <c>impacket.krb5.keytab.KeytabEntry</c>.
/// </summary>
public sealed class KeytabEntry
{
    /// <summary>The raw signed size field as read/written. Negative marks a deleted slot.</summary>
    public int SizeField { get; set; }

    /// <summary>The entry's principal.</summary>
    public KeytabPrincipal Principal { get; set; } = new();

    /// <summary>Entry timestamp as a raw big-endian <c>uint32</c> (seconds since the Unix epoch).</summary>
    public uint Timestamp { get; set; }

    /// <summary>The 8-bit key version number (<c>vno8</c>).</summary>
    public byte Vno8 { get; set; }

    /// <summary>The entry's key.</summary>
    public KeyBlock KeyBlock { get; set; } = new();

    /// <summary>
    /// Any trailing bytes after the key up to the entry's declared size — normally the optional
    /// 4-byte <c>uint32</c> kvno. Preserved verbatim so serialization round-trips byte-for-byte.
    /// </summary>
    public byte[] Rest { get; set; } = Array.Empty<byte>();

    /// <summary>True when <see cref="SizeField"/> is negative (a deleted/free slot).</summary>
    public bool Deleted => SizeField < 0;

    /// <summary>Entry timestamp as a <see cref="DateTimeOffset"/>.</summary>
    public DateTimeOffset TimestampUtc => DateTimeOffset.FromUnixTimeSeconds(Timestamp);

    /// <summary>
    /// The effective key version number: the trailing <c>uint32</c> when present (&gt;=4 rest
    /// bytes), otherwise <see cref="Vno8"/>. Mirrors impacket's <c>KeytabEntry.kvno</c>.
    /// </summary>
    public uint Kvno =>
        Rest.Length >= 4 ? BinaryPrimitives.ReadUInt32BigEndian(Rest.AsSpan(0, 4)) : Vno8;

    internal static KeytabEntry Read(ByteReader r)
    {
        int entryStart = r.Position;
        int sizeField = r.ReadInt32(ByteOrder.Big);
        int totalEntrySize = Math.Abs(sizeField) + 4; // the size field excludes its own 4 bytes

        var e = new KeytabEntry { SizeField = sizeField };
        e.Principal = KeytabPrincipal.Read(r);
        e.Timestamp = r.ReadUInt32(ByteOrder.Big);
        e.Vno8 = r.ReadByte();
        e.KeyBlock = KeyBlock.Read(r);

        int entryEnd = entryStart + totalEntrySize;
        int restLen = entryEnd - r.Position;
        e.Rest = restLen > 0 ? r.ReadBytes(restLen) : Array.Empty<byte>();
        return e;
    }

    internal void Write(ByteWriter w)
    {
        w.WriteInt32(SizeField, ByteOrder.Big);
        Principal.Write(w);
        w.WriteUInt32(Timestamp, ByteOrder.Big);
        w.WriteByte(Vno8);
        KeyBlock.Write(w);
        w.WriteBytes(Rest);
    }
}

/// <summary>
/// Reads and writes the MIT Kerberos keytab v2 file format (magic <c>0x0502</c>): a big-endian
/// mini-header version followed by a sequence of size-prefixed <see cref="KeytabEntry"/> records.
/// Port of <c>impacket.krb5.keytab.Keytab</c> (file format:
/// https://repo.or.cz/w/krb5dissect.git/blob_plain/HEAD:/keytab.txt). All integers are big-endian.
/// This lets DotNetPacket interoperate with the MIT/impacket keytab toolchain (<c>-k</c> key
/// material); it is parse/serialize-only — lab/sample key values, never real secrets.
/// </summary>
public sealed class Keytab
{
    /// <summary>The keytab v2 file-format version (<c>0x0502</c>).</summary>
    public const ushort FileFormatVersion = 0x0502;

    /// <summary>The parsed entries, in file order.</summary>
    public List<KeytabEntry> Entries { get; set; } = new();

    /// <summary>Parses a keytab file's raw bytes.</summary>
    public static Keytab Parse(byte[] data)
    {
        var r = new ByteReader(data, ByteOrder.Big);
        ushort version = r.ReadUInt16(ByteOrder.Big);
        if (version != FileFormatVersion)
        {
            throw new NotSupportedException(
                $"keytab version 0x{version:X4} not supported (only 0x0502 / v2).");
        }

        var kt = new Keytab();
        while (r.Remaining > 0)
        {
            kt.Entries.Add(KeytabEntry.Read(r));
        }

        return kt;
    }

    /// <summary>Serializes this keytab back to its raw file bytes (round-trips byte-for-byte).</summary>
    public byte[] GetData()
    {
        var w = new ByteWriter(ByteOrder.Big);
        w.WriteUInt16(FileFormatVersion, ByteOrder.Big);
        foreach (KeytabEntry entry in Entries)
        {
            entry.Write(w);
        }

        return w.ToArray();
    }
}

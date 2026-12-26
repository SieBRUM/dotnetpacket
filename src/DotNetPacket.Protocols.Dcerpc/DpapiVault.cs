using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Offline Windows Credential Vault parsing + decryption (impacket <c>dpapi.py</c> <c>vpol</c> /
/// <c>vcrd</c> modes; structures <c>VAULT_VPOL</c>, <c>VAULT_VPOL_KEYS</c>, <c>VAULT_VCRD</c>,
/// <c>VAULT_ATTRIBUTE</c>, <c>VAULT_ATTRIBUTE_MAP_ENTRY</c>, <c>BCRYPT_KEY_WRAP</c> and
/// <c>BCRYPT_KEY_DATA_BLOB_HEADER</c>).
/// </summary>
/// <remarks>
/// Decrypt/parse-only and fully offline. Two stages, mirroring impacket's example flow:
/// <list type="number">
/// <item><description><see cref="DecryptVpol"/> parses a <c>VAULT_VPOL</c> policy file, decrypts
/// the embedded DPAPI_BLOB with a 64-byte master key (via <see cref="DpapiBlob"/>), and parses the
/// resulting <c>VAULT_VPOL_KEYS</c> to recover the AES-128 and AES-256 vault keys.</description></item>
/// <item><description><see cref="ParseVcrd"/> parses a <c>VAULT_VCRD</c> credential-resource file
/// into its attributes; <see cref="DecryptAttribute"/> AES-CBC-decrypts one attribute's data with a
/// vault key (IV taken from the attribute when present, else an all-zero IV) — byte-for-byte the
/// same operation as impacket's <c>cipher.decrypt(attribute['Data'])</c> (no PKCS7 unpad).</description></item>
/// </list>
/// The <c>VAULT_VPOL_KEYS</c> wraps each key in a <c>BCRYPT_KEY_WRAP</c>: the small KDBM form
/// (first Size byte 0x24/0x34) carries a <c>BCRYPT_KEY_DATA_BLOB_HEADER</c> directly, while the
/// KSSM form (modern AES-128/256 keys) carries the header as a raw blob; both are parsed here to
/// expose the inner <c>bKey</c>.
/// </remarks>
public static class DpapiVault
{
    /// <summary>The two vault keys recovered from a <c>VAULT_VPOL_KEYS</c> structure.</summary>
    public sealed class VaultKeys
    {
        /// <summary>First key (typically the AES-128 vault key) — the inner <c>bKey</c>.</summary>
        public byte[] Aes128 { get; init; } = Array.Empty<byte>();

        /// <summary>Second key (typically the AES-256 vault key) — the inner <c>bKey</c>.</summary>
        public byte[] Aes256 { get; init; } = Array.Empty<byte>();

        /// <summary>Raw <c>bKeyBlob</c> bytes of Key1, exactly as impacket's VAULT_VPOL_KEYS exposes them.</summary>
        public byte[] Key1Blob { get; init; } = Array.Empty<byte>();

        /// <summary>Raw <c>bKeyBlob</c> bytes of Key2, exactly as impacket's VAULT_VPOL_KEYS exposes them.</summary>
        public byte[] Key2Blob { get; init; } = Array.Empty<byte>();
    }

    /// <summary>One parsed <c>VAULT_ATTRIBUTE</c>.</summary>
    public sealed class VaultAttribute
    {
        /// <summary>The attribute Id (from the enclosing map entry / the attribute header).</summary>
        public uint Id { get; init; }

        /// <summary>Whether the attribute's extended block is present (Size/IV/Data fields decoded).</summary>
        public bool Extended { get; init; }

        /// <summary>True when a 16-byte (or other) IV accompanies the ciphertext.</summary>
        public bool HasIv { get; init; }

        /// <summary>The IV bytes (empty when <see cref="HasIv"/> is false).</summary>
        public byte[] Iv { get; init; } = Array.Empty<byte>();

        /// <summary>The attribute ciphertext (<c>VAULT_ATTRIBUTE.Data</c>).</summary>
        public byte[] Data { get; init; } = Array.Empty<byte>();

        /// <summary>The raw length of this attribute's slice (impacket <c>attributesLen[i]</c>).</summary>
        public int RawLength { get; init; }
    }

    /// <summary>A parsed <c>VAULT_VCRD</c> credential-resource file.</summary>
    public sealed class Vcrd
    {
        /// <summary>The 16-byte schema GUID.</summary>
        public byte[] SchemaGuid { get; init; } = Array.Empty<byte>();

        /// <summary>FILETIME last-written stamp (raw 64-bit value).</summary>
        public ulong LastWritten { get; init; }

        /// <summary>The friendly name (UTF-16LE), trailing NUL stripped.</summary>
        public string FriendlyName { get; init; } = string.Empty;

        /// <summary>The attributes, in map-entry order.</summary>
        public IReadOnlyList<VaultAttribute> Attributes { get; init; } = Array.Empty<VaultAttribute>();
    }

    /// <summary>
    /// Decrypts a <c>VAULT_VPOL</c> policy file with a 64-byte DPAPI master key and returns the
    /// recovered vault keys. Throws if the embedded DPAPI_BLOB signature check fails (wrong key).
    /// </summary>
    public static VaultKeys DecryptVpol(byte[] vpolFile, byte[] masterKey)
    {
        byte[] blob = ExtractVpolBlob(vpolFile);
        byte[]? keysPlain = DpapiBlob.Decrypt(blob, masterKey)
            ?? throw new CryptographicException("VAULT_VPOL blob decrypt failed (wrong master key?).");
        return ParseVpolKeys(keysPlain);
    }

    /// <summary>
    /// Extracts the embedded DPAPI_BLOB bytes from a <c>VAULT_VPOL</c> file (the <c>KeySize</c>-bounded
    /// <c>Blob</c> field). Ported from impacket <c>dpapi.VAULT_VPOL</c>.
    /// </summary>
    public static byte[] ExtractVpolBlob(byte[] vpolFile)
    {
        int p = 0;
        uint U32() { uint v = BinaryPrimitives.ReadUInt32LittleEndian(vpolFile.AsSpan(p, 4)); p += 4; return v; }

        U32();                       // Version
        p += 16;                     // Guid
        int descLen = (int)U32();
        p += descLen;                // Description
        p += 12;                     // Unknown
        U32();                       // Size
        p += 16;                     // Guid2
        p += 16;                     // Guid3
        int keySize = (int)U32();    // KeySize
        return vpolFile[p..(p + keySize)];
    }

    /// <summary>
    /// Parses a decrypted <c>VAULT_VPOL_KEYS</c> structure (two <c>BCRYPT_KEY_WRAP</c>) into the two
    /// vault keys. Ported from impacket <c>dpapi.VAULT_VPOL_KEYS</c> + <c>BCRYPT_KEY_WRAP</c>.
    /// </summary>
    public static VaultKeys ParseVpolKeys(byte[] keysPlain)
    {
        int p = 0;
        (byte[] blob, byte[] bKey) ReadWrap()
        {
            // BCRYPT_KEY_WRAP: Size(4), Version(4), Unknown2(4), bKeyBlob.
            uint size = BinaryPrimitives.ReadUInt32LittleEndian(keysPlain.AsSpan(p, 4));
            byte firstByte = (byte)(size & 0xff);
            bool kdbm = firstByte is 0x24 or 0x34;
            int headerEnd = p + 12;
            byte[] blob;
            if (kdbm)
            {
                // structureKDBM: bKeyBlob is a BCRYPT_KEY_DATA_BLOB_HEADER of exactly Size bytes.
                blob = keysPlain[headerEnd..(headerEnd + (int)size)];
                p = headerEnd + (int)size;
            }
            else
            {
                // structureKSSM: bKeyBlob is raw, (Size - 8) bytes.
                int blobLen = (int)size - 8;
                blob = keysPlain[headerEnd..(headerEnd + blobLen)];
                p = headerEnd + blobLen;
            }
            return (blob, ExtractBKey(blob));
        }

        (byte[] blob1, byte[] key1) = ReadWrap();
        (byte[] blob2, byte[] key2) = ReadWrap();
        return new VaultKeys { Aes128 = key1, Aes256 = key2, Key1Blob = blob1, Key2Blob = blob2 };
    }

    /// <summary>
    /// Reads the <c>bKey</c> out of a <c>BCRYPT_KEY_DATA_BLOB_HEADER</c>
    /// (dwMagic, dwVersion, cbKeyData, bKey[cbKeyData]).
    /// </summary>
    private static byte[] ExtractBKey(byte[] bKeyBlob)
    {
        if (bKeyBlob.Length < 12) return Array.Empty<byte>();
        int cb = (int)BinaryPrimitives.ReadUInt32LittleEndian(bKeyBlob.AsSpan(8, 4));
        if (cb < 0 || 12 + cb > bKeyBlob.Length) return Array.Empty<byte>();
        return bKeyBlob[12..(12 + cb)];
    }

    /// <summary>
    /// Parses a <c>VAULT_VCRD</c> credential-resource file into its attributes. Ported from impacket
    /// <c>dpapi.VAULT_VCRD</c> + <c>VAULT_ATTRIBUTE</c> + <c>VAULT_ATTRIBUTE_MAP_ENTRY</c>.
    /// </summary>
    public static Vcrd ParseVcrd(byte[] vcrdFile)
    {
        int p = 0;
        uint U32() { uint v = BinaryPrimitives.ReadUInt32LittleEndian(vcrdFile.AsSpan(p, 4)); p += 4; return v; }
        ulong U64() { ulong v = BinaryPrimitives.ReadUInt64LittleEndian(vcrdFile.AsSpan(p, 8)); p += 8; return v; }

        byte[] schemaGuid = vcrdFile[p..(p + 16)]; p += 16;
        U32();                          // Unknown0
        ulong lastWritten = U64();      // LastWritten (FILETIME)
        U32();                          // Unknown1
        U32();                          // Unknown2
        int fnLen = (int)U32();
        byte[] fnBytes = vcrdFile[p..(p + fnLen)]; p += fnLen;
        string friendly = Encoding.Unicode.GetString(fnBytes).TrimEnd('\0');

        int mapsSize = (int)U32();      // AttributesMapsSize
        int mapsStart = p;
        const int mapEntryLen = 12;     // Id(4) + Offset(4) + Unknown1(4)
        int entryCount = mapsSize / mapEntryLen;

        var ids = new uint[entryCount];
        var offsets = new int[entryCount];
        for (int i = 0; i < entryCount; i++)
        {
            int ep = mapsStart + i * mapEntryLen;
            ids[i] = BinaryPrimitives.ReadUInt32LittleEndian(vcrdFile.AsSpan(ep, 4));
            offsets[i] = (int)BinaryPrimitives.ReadUInt32LittleEndian(vcrdFile.AsSpan(ep + 4, 4));
        }

        // attributesLen[i]: offset[i]-offset[i-1] for i>0; last = len - offset[last].
        var attrLen = new int[entryCount];
        for (int i = 0; i < entryCount; i++)
        {
            if (i > 0) attrLen[i - 1] = offsets[i] - offsets[i - 1];
        }
        if (entryCount > 0) attrLen[entryCount - 1] = vcrdFile.Length - offsets[entryCount - 1];

        var attributes = new List<VaultAttribute>(entryCount);
        for (int i = 0; i < entryCount; i++)
        {
            byte[] slice = vcrdFile[offsets[i]..(offsets[i] + attrLen[i])];
            attributes.Add(ParseAttribute(slice, ids[i], attrLen[i]));
        }

        return new Vcrd
        {
            SchemaGuid = schemaGuid, LastWritten = lastWritten,
            FriendlyName = friendly, Attributes = attributes
        };
    }

    /// <summary>
    /// Parses one <c>VAULT_ATTRIBUTE</c> slice. The layout is conditional (impacket mutates the
    /// structure by inspecting the raw bytes): a 6-byte padding when bytes 16..21 are zero, a
    /// 4-byte extra field when Id &gt;= 100, then the extended Size/IV/Data block when present.
    /// </summary>
    private static VaultAttribute ParseAttribute(byte[] data, uint mapId, int rawLength)
    {
        // Base: Id(4), Unknown1(4), Unknown2(4), Unknown3(4).
        uint id = data.Length >= 4 ? BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(0, 4)) : mapId;
        if (data.Length <= 20)
            return new VaultAttribute { Id = id, Extended = false, RawLength = rawLength };

        int p = 16;
        // padding: present when data[16:22] == 00*6.
        bool hasPad = data.Length >= 22 && IsZero(data, 16, 6);
        if (hasPad) p += 6;
        // id100: present when the leading uint >= 100.
        if (id >= 100) p += 4;

        // extended: present when len(data[16:]) >= 9.
        if (data.Length - 16 < 9 || p + 9 > data.Length)
            return new VaultAttribute { Id = id, Extended = false, RawLength = rawLength };

        int size = (int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(p, 4)); p += 4;
        byte ivPresent = data[p]; p += 1;
        int ivSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(p, 4)); p += 4;
        byte[] iv = data[p..(p + ivSize)]; p += ivSize;
        int dataLen = ivPresent != 0 ? size - ivSize - 5 : size - 1;
        byte[] attrData = data[p..(p + dataLen)];

        return new VaultAttribute
        {
            Id = id, Extended = true, HasIv = ivPresent != 0 && iv.Length > 0,
            Iv = iv, Data = attrData, RawLength = rawLength
        };
    }

    /// <summary>
    /// AES-CBC-decrypts one attribute's ciphertext with a vault key. When the attribute carries a
    /// 16-byte IV it is used; otherwise an all-zero IV is used. Returns the raw CBC output with no
    /// PKCS7 unpad, byte-identical to impacket's <c>cipher.decrypt(attribute['Data'])</c>.
    /// </summary>
    public static byte[] DecryptAttribute(VaultAttribute attribute, byte[] vaultKey)
    {
        byte[] iv = attribute.HasIv && attribute.Iv.Length == 16 ? attribute.Iv : new byte[16];
        using var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        aes.Key = vaultKey;
        using ICryptoTransform dec = aes.CreateDecryptor(vaultKey, iv);
        return dec.TransformFinalBlock(attribute.Data, 0, attribute.Data.Length);
    }

    private static bool IsZero(byte[] data, int offset, int count)
    {
        for (int i = 0; i < count; i++)
            if (data[offset + i] != 0) return false;
        return true;
    }
}

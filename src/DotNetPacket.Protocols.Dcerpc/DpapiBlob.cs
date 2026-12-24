using System.Buffers.Binary;
using System.Security.Cryptography;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Offline DPAPI blob decryption (impacket <c>dpapi.DPAPI_BLOB</c>): parses a DPAPI_BLOB and
/// decrypts its payload with a 64-byte master key (recovered via <see cref="DpapiCrypto"/>),
/// optionally mixing in application entropy. DPAPI blobs wrap credentials, Vault items, browser
/// secrets, Wi-Fi keys, etc.
/// </summary>
/// <remarks>
/// Decrypt-only and fully offline. The session-key / sign path is ported byte-faithfully from
/// impacket's <c>DPAPI_BLOB.decrypt</c> + <c>deriveKey</c>. The modern AES-256 + SHA-512 scheme is
/// implemented; the legacy 3DES scheme whose hash digest is shorter than the cipher key (the
/// impacket "extend the key" branch) throws <see cref="NotSupportedException"/> and is noted as
/// pending (no offline oracle exercised it here).
/// </remarks>
public static class DpapiBlob
{
    /// <summary>A parsed DPAPI_BLOB: the fields the decrypt path needs plus the byte ranges it signs over.</summary>
    public sealed class Parsed
    {
        public uint CryptAlgo { get; init; }
        public uint HashAlgo { get; init; }
        public byte[] Salt { get; init; } = Array.Empty<byte>();
        public byte[] HMac { get; init; } = Array.Empty<byte>();
        public byte[] Data { get; init; } = Array.Empty<byte>();
        public byte[] Sign { get; init; } = Array.Empty<byte>();
        public byte[] ToSign { get; init; } = Array.Empty<byte>();
    }

    /// <summary>
    /// Parses a DPAPI_BLOB from its raw bytes. <paramref name="offset"/> is where the blob starts
    /// within <paramref name="raw"/> (0 for a standalone blob).
    /// </summary>
    public static Parsed Parse(byte[] raw, int offset = 0)
    {
        int p = offset;
        uint U32() { uint v = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(p, 4)); p += 4; return v; }
        byte[] Take(int n) { byte[] b = raw[p..(p + n)]; p += n; return b; }

        U32();            // Version
        Take(16);         // GuidCredential
        U32();            // MasterKeyVersion
        Take(16);         // GuidMasterKey
        U32();            // Flags
        int descLen = (int)U32();
        Take(descLen);    // Description
        uint cryptAlgo = U32();
        U32();            // CryptAlgoLen
        int saltLen = (int)U32();
        byte[] salt = Take(saltLen);
        int hmacKeyLen = (int)U32();
        Take(hmacKeyLen); // HMacKey
        uint hashAlgo = U32();
        U32();            // HashAlgoLen
        int hmacLen = (int)U32();
        byte[] hmac = Take(hmacLen);
        int dataLen = (int)U32();
        byte[] data = Take(dataLen);
        int signLen = (int)U32();
        byte[] sign = Take(signLen);

        int blobLen = p - offset;
        // impacket: toSign = rawData[20 : len - len(Sign) - 4]  (skip Version+GuidCredential, drop SignLen+Sign)
        byte[] toSign = raw[(offset + 20)..(offset + blobLen - signLen - 4)];

        return new Parsed
        {
            CryptAlgo = cryptAlgo, HashAlgo = hashAlgo, Salt = salt,
            HMac = hmac, Data = data, Sign = sign, ToSign = toSign
        };
    }

    /// <summary>
    /// Decrypts a DPAPI_BLOB with a 64-byte master key, returning the cleartext payload, or null if
    /// the signature check fails (wrong key/entropy). Supports the modern AES-256 + SHA-512 scheme.
    /// </summary>
    public static byte[]? Decrypt(byte[] blob, byte[] masterKey, byte[]? entropy = null)
    {
        Parsed b = Parse(blob);

        if (b.CryptAlgo != DpapiCrypto.CalgAes256 || b.HashAlgo != DpapiCrypto.CalgSha512)
        {
            throw new NotSupportedException(
                $"DPAPI_BLOB CryptAlgo 0x{b.CryptAlgo:x}/HashAlgo 0x{b.HashAlgo:x} not supported (only AES-256+SHA-512).");
        }

        byte[] keyHash = SHA1.HashData(masterKey);

        // sessionKey = HMAC-SHA512(keyHash, Salt [|| entropy]).
        using var sk = new HMACSHA512(keyHash);
        byte[] sessionKey = entropy is null
            ? sk.ComputeHash(b.Salt)
            : sk.ComputeHash(Concat(b.Salt, entropy));

        // deriveKey (AES-256/SHA-512 path): sessionKey (64B) is neither > blockSize nor < keyLen,
        // so the derived key is the session key; cryptKey = first 32 bytes, iv = zero.
        byte[] cryptKey = sessionKey[..32];
        byte[] cleartext = AesCbcDecryptUnpad(cryptKey, new byte[16], b.Data);

        // Verify the signature (impacket tries two constructions; accept either).
        if (SignMatches(b, keyHash, entropy))
        {
            return cleartext;
        }
        return null;
    }

    private static bool SignMatches(Parsed b, byte[] keyHash, byte[]? entropy)
    {
        const int blockSize = 128; // SHA-512
        // Variant 3: HMAC-SHA512(keyHash, HMac [|| entropy] || toSign).
        using (var h3 = new HMACSHA512(keyHash))
        {
            byte[] msg3 = entropy is null ? Concat(b.HMac, b.ToSign) : Concat(b.HMac, entropy, b.ToSign);
            if (h3.ComputeHash(msg3).AsSpan().SequenceEqual(b.Sign)) return true;
        }

        // Variant 1: raw ipad/opad over keyHash padded to the block size.
        byte[] keyHash2 = new byte[blockSize];
        Array.Copy(keyHash, keyHash2, Math.Min(keyHash.Length, blockSize));
        byte[] ipad = new byte[blockSize];
        byte[] opad = new byte[blockSize];
        for (int i = 0; i < blockSize; i++) { ipad[i] = (byte)(keyHash2[i] ^ 0x36); opad[i] = (byte)(keyHash2[i] ^ 0x5c); }

        byte[] a = SHA512.HashData(Concat(ipad, b.HMac));
        byte[] outer = entropy is null ? Concat(opad, a, b.ToSign) : Concat(opad, a, entropy, b.ToSign);
        byte[] calc1 = SHA512.HashData(outer);
        return calc1.AsSpan().SequenceEqual(b.Sign);
    }

    private static byte[] AesCbcDecryptUnpad(byte[] key, byte[] iv, byte[] data)
    {
        using var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        aes.Key = key;
        using ICryptoTransform dec = aes.CreateDecryptor(key, iv);
        byte[] clear = dec.TransformFinalBlock(data, 0, data.Length);
        // PKCS7 unpad (defensive: only strip a valid 1..16 pad).
        if (clear.Length == 0) return clear;
        int pad = clear[^1];
        if (pad is >= 1 and <= 16 && pad <= clear.Length) return clear[..^pad];
        return clear;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        int len = 0;
        foreach (byte[] p in parts) len += p.Length;
        var r = new byte[len];
        int o = 0;
        foreach (byte[] p in parts) { Array.Copy(p, 0, r, o, p.Length); o += p.Length; }
        return r;
    }
}

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using DotNetPacket.Protocols.Ntlm;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Offline DPAPI (MS-DPAPI / DPAPI-NG predecessor) user-masterkey cryptography, ported from
/// impacket's <c>impacket/dpapi.py</c> and <c>examples/dpapi.py</c> (<c>deriveKeysFromUser</c>,
/// <c>deriveKeysFromUserkey</c>, <c>MasterKey.deriveKey</c>/<c>decrypt</c>). Given a user's SID and
/// password (or NT/SHA1 hash), this derives the DPAPI pre-keys and decrypts a user masterkey file's
/// 64-byte master key — the key higher layers use to decrypt DPAPI blobs (credentials, Vault,
/// browser secrets, etc.).
/// </summary>
/// <remarks>
/// Decrypt-only and fully offline: it operates on a masterkey file you already have (e.g. from
/// <c>%APPDATA%\Microsoft\Protect\&lt;SID&gt;\</c>), so a SOC can observe and detect DPAPI secret
/// extraction. The masterkey key-stretch is Microsoft's custom XOR-chaining KDF (<see cref="MsKdf"/>),
/// not standard PBKDF2 — ported byte-faithfully from impacket.
/// </remarks>
public static class DpapiCrypto
{
    // impacket ALGORITHMS CALG_* ids that appear in user masterkeys.
    public const uint CalgSha = 0x8004;       // 32772 CALG_SHA (SHA1)
    public const uint CalgHmac = 0x8009;      // 32777 CALG_HMAC (impacket maps the hash module to SHA512)
    public const uint CalgSha512 = 0x800e;    // 32782 CALG_SHA_512
    public const uint Calg3Des = 0x6603;      // 26115 CALG_3DES
    public const uint CalgAes256 = 0x6610;    // 26128 CALG_AES_256

    /// <summary>
    /// Derives the three DPAPI pre-keys from a cleartext password (impacket deriveKeysFromUser):
    /// SHA1-based, MD4-based, and the Protected-Users PBKDF2 variant. Each is HMAC-SHA1 over the
    /// SID (UTF-16LE, NUL-terminated) keyed by the password hash.
    /// </summary>
    public static (byte[] Sha1Key, byte[] Md4Key, byte[] ProtectedKey) DeriveKeysFromUser(string sid, string password)
    {
        byte[] pwUtf16 = Encoding.Unicode.GetBytes(password);
        byte[] sidBlob = Encoding.Unicode.GetBytes(sid + "\0");

        byte[] key1 = HmacSha1(SHA1.HashData(pwUtf16), sidBlob);
        byte[] key2 = HmacSha1(NtlmCrypto.Md4(pwUtf16), sidBlob);

        // Protected Users: PBKDF2-SHA256(MD4(pw), sid) x10000, then x1 -> 16 bytes -> HMAC-SHA1.
        byte[] sidUtf16 = Encoding.Unicode.GetBytes(sid);
        byte[] tmp = Rfc2898(NtlmCrypto.Md4(pwUtf16), sidUtf16, 10000, 32);
        byte[] tmp2 = Rfc2898(tmp, sidUtf16, 1, 16);
        byte[] key3 = HmacSha1(tmp2, sidBlob);

        return (key1, key2, key3);
    }

    /// <summary>
    /// Derives the DPAPI pre-key(s) from a precomputed password hash (impacket deriveKeysFromUserkey):
    /// a 20-byte value is treated as the SHA1 key directly; otherwise it is treated as the NT (MD4)
    /// hash and both the HMAC key and the Protected-Users variant are returned.
    /// </summary>
    public static byte[][] DeriveKeysFromUserkey(string sid, byte[] pwdHash)
    {
        byte[] sidBlob = Encoding.Unicode.GetBytes(sid + "\0");
        byte[] key1 = HmacSha1(pwdHash, sidBlob);
        if (pwdHash.Length == 20)
        {
            return new[] { key1 };
        }

        byte[] sidUtf16 = Encoding.Unicode.GetBytes(sid);
        byte[] tmp = Rfc2898(pwdHash, sidUtf16, 10000, 32);
        byte[] tmp2 = Rfc2898(tmp, sidUtf16, 1, 16);
        byte[] key2 = HmacSha1(tmp2, sidBlob);
        return new[] { key1, key2 };
    }

    /// <summary>
    /// Microsoft's custom DPAPI key-stretch (impacket MasterKey.deriveKey): like PBKDF2 but each
    /// round XORs the running block instead of accumulating, and the counter is appended big-endian.
    /// </summary>
    public static byte[] MsKdf(byte[] passphrase, byte[] salt, int keyLen, int count, Func<byte[], byte[], byte[]> prf)
    {
        var material = new List<byte>();
        uint i = 1;
        while (material.Count < keyLen)
        {
            Span<byte> ctr = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(ctr, i);
            i++;
            byte[] u = Concat(salt, ctr.ToArray());
            byte[] derived = prf(passphrase, u);
            for (int r = 0; r < count - 1; r++)
            {
                byte[] actual = prf(passphrase, derived);
                var next = new byte[derived.Length];
                for (int b = 0; b < next.Length; b++) next[b] = (byte)(derived[b] ^ actual[b]);
                derived = next;
            }
            material.AddRange(derived);
        }
        return material.GetRange(0, keyLen).ToArray();
    }

    /// <summary>
    /// Decrypts a user MasterKey blob (impacket MasterKey.decrypt) with a DPAPI pre-key, returning
    /// the 64-byte master key, or null if the HMAC integrity check fails (wrong key/password).
    /// </summary>
    public static byte[]? DecryptMasterKey(byte[] masterKeyBlob, byte[] userKey)
    {
        // MasterKey: Version(4) Salt(16) IterationCount(4) HashAlgo(4) CryptAlgo(4) data(:).
        uint iterations = BinaryPrimitives.ReadUInt32LittleEndian(masterKeyBlob.AsSpan(20, 4));
        uint hashAlgo = BinaryPrimitives.ReadUInt32LittleEndian(masterKeyBlob.AsSpan(24, 4));
        uint cryptAlgo = BinaryPrimitives.ReadUInt32LittleEndian(masterKeyBlob.AsSpan(28, 4));
        byte[] salt = masterKeyBlob[4..20];
        byte[] data = masterKeyBlob[32..];

        HashKind hk = HashKindFor(hashAlgo);
        (int keyLen, int ivLen) = CipherFor(cryptAlgo);
        int hashLen = HashLenFor(hashAlgo);

        Func<byte[], byte[], byte[]> prf = (p, s) => Hmac(hk, p, s);
        byte[] derivedBlob = MsKdf(userKey, salt, keyLen + ivLen, (int)iterations, prf);
        byte[] cryptKey = derivedBlob[..keyLen];
        byte[] iv = derivedBlob[keyLen..(keyLen + ivLen)];

        byte[] cleartext = CbcDecrypt(cryptAlgo, cryptKey, iv, data);

        byte[] decryptedKey = cleartext[^64..];
        byte[] hmacSalt = cleartext[..16];
        byte[] storedHmac = cleartext[16..(16 + hashLen)];

        byte[] hmacKey = Hmac(hk, userKey, hmacSalt);
        byte[] hmacCalc = Hmac(hk, hmacKey, decryptedKey);

        return hmacCalc.AsSpan(0, hashLen).SequenceEqual(storedHmac) ? decryptedKey : null;
    }

    /// <summary>
    /// Extracts the MasterKey blob from a raw masterkey file (impacket MasterKeyFile header: a fixed
    /// 128-byte header, then MasterKeyLen bytes of MasterKey).
    /// </summary>
    public static byte[] ExtractMasterKeyBlob(byte[] fileBytes)
    {
        const int headerLen = 128;
        ulong masterKeyLen = BinaryPrimitives.ReadUInt64LittleEndian(fileBytes.AsSpan(96, 8));
        return fileBytes[headerLen..(headerLen + (int)masterKeyLen)];
    }

    private enum HashKind { Sha1, Sha512 }

    private static HashKind HashKindFor(uint hashAlgo) => hashAlgo switch
    {
        CalgHmac => HashKind.Sha1,       // impacket: CALG_HMAC -> SHA1 module in MasterKey.decrypt
        CalgSha => HashKind.Sha1,
        CalgSha512 => HashKind.Sha512,
        _ => throw new NotSupportedException($"Unsupported DPAPI HashAlgo 0x{hashAlgo:x}")
    };

    private static int HashLenFor(uint hashAlgo) => hashAlgo switch
    {
        CalgHmac => 20,
        CalgSha => 20,
        CalgSha512 => 16,   // impacket ALGORITHMS_DATA[CALG_SHA_512][0] == 16
        _ => throw new NotSupportedException($"Unsupported DPAPI HashAlgo 0x{hashAlgo:x}")
    };

    private static (int KeyLen, int IvLen) CipherFor(uint cryptAlgo) => cryptAlgo switch
    {
        CalgAes256 => (32, 16),
        Calg3Des => (24, 8),
        _ => throw new NotSupportedException($"Unsupported DPAPI CryptAlgo 0x{cryptAlgo:x}")
    };

    private static byte[] Hmac(HashKind kind, byte[] key, byte[] data) =>
        kind == HashKind.Sha1 ? HmacSha1(key, data) : HmacSha512(key, data);

    private static byte[] HmacSha1(byte[] key, byte[] data)
    {
        using var h = new HMACSHA1(key);
        return h.ComputeHash(data);
    }

    private static byte[] HmacSha512(byte[] key, byte[] data)
    {
        using var h = new HMACSHA512(key);
        return h.ComputeHash(data);
    }

    private static byte[] Rfc2898(byte[] password, byte[] salt, int iterations, int len) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, len);

    private static byte[] CbcDecrypt(uint cryptAlgo, byte[] key, byte[] iv, byte[] data)
    {
        if (cryptAlgo == CalgAes256)
        {
            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.None;
            aes.Key = key;
            using ICryptoTransform dec = aes.CreateDecryptor(key, iv);
            return dec.TransformFinalBlock(data, 0, data.Length);
        }

        using var des = TripleDES.Create();
        des.Mode = CipherMode.CBC;
        des.Padding = PaddingMode.None;
        des.Key = key;
        using ICryptoTransform d = des.CreateDecryptor(key, iv);
        return d.TransformFinalBlock(data, 0, data.Length);
    }

    private static byte[] Concat(byte[] a, byte[] b)
    {
        var r = new byte[a.Length + b.Length];
        Array.Copy(a, 0, r, 0, a.Length);
        Array.Copy(b, 0, r, a.Length, b.Length);
        return r;
    }
}

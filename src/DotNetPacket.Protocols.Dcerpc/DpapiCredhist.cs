using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Offline DPAPI CREDHIST file parsing and decryption, ported from impacket's
/// <c>dpapi.CREDHIST_FILE</c> + <c>dpapi.CREDHIST_ENTRY</c> and the <c>credhist</c> action of
/// <c>examples/dpapi.py</c>. A CREDHIST file (under <c>%APPDATA%\Microsoft\Protect\CREDHIST</c>)
/// records the chain of a user's previous credentials: each <see cref="Entry"/> is encrypted with a
/// key derived from the <em>next (newer)</em> credential, so starting from the current password (or
/// its hash) the whole chain of prior SHA1/NTLM hashes can be walked and recovered — the mechanism
/// DPAPI uses to still decrypt masterkeys protected under an old password after a password change.
/// </summary>
/// <remarks>
/// Decrypt-only and fully offline: it operates on a CREDHIST file you already have, so a SOC can
/// observe and detect DPAPI credential-history extraction. Key derivation reuses
/// <see cref="DpapiCrypto.DeriveKeysFromUser"/> / <see cref="DpapiCrypto.DeriveKeysFromUserkey"/> and
/// the Microsoft XOR-chaining KDF (<see cref="DpapiCrypto.MsKdf"/>). Note that, unlike the user
/// masterkey, a CREDHIST entry carries no HMAC integrity tag: impacket validates a successful
/// decrypt by checking that the plaintext tail past the SHA1+NT hashes is all-zero, and this port
/// does the same.
/// </remarks>
public static class DpapiCredhist
{
    // impacket ALGORITHMS CALG_* ids that appear in CREDHIST entries.
    private const uint CalgSha = 0x8004;      // CALG_SHA (SHA1)  -> SHA1 prf
    private const uint CalgHmac = 0x8009;     // CALG_HMAC        -> SHA1 prf in CREDHIST_ENTRY.decrypt
    private const uint CalgSha512 = 0x800e;   // CALG_SHA_512     -> SHA512 prf
    private const uint Calg3Des = 0x6603;     // CALG_3DES  (24-byte key, 8-byte IV, CBC)
    private const uint CalgAes256 = 0x6610;   // CALG_AES_256 (32-byte key, 16-byte IV, CBC)

    private const int NtHashSize = 16;        // impacket fixes the NT-hash slice at 16 bytes

    /// <summary>A single CREDHIST record (impacket dpapi.CREDHIST_ENTRY).</summary>
    public sealed class Entry
    {
        public uint Version { get; init; }
        public uint HashAlgo { get; init; }
        public uint Rounds { get; init; }
        public uint SidLen { get; init; }
        public uint CryptAlgo { get; init; }
        public uint ShaHashLen { get; init; }
        public uint NtHashLen { get; init; }
        public byte[] Salt { get; init; } = Array.Empty<byte>();
        /// <summary>The raw SID structure bytes (impacket CREDHIST_ENTRY "Sid" field).</summary>
        public byte[] SidBytes { get; init; } = Array.Empty<byte>();
        /// <summary>The SID in canonical "S-1-5-..." form (impacket CREDHIST_ENTRY.sid).</summary>
        public string Sid { get; init; } = string.Empty;
        /// <summary>The (block-padded) encrypted SHA1+NT hash blob (impacket CREDHIST_ENTRY "data").</summary>
        public byte[] Data { get; init; } = Array.Empty<byte>();
        public uint Version2 { get; init; }
        public byte[] Guid { get; init; } = Array.Empty<byte>();

        /// <summary>Decrypted previous-credential SHA1 (DPAPI "pwdhash"); null until a successful decrypt.</summary>
        public byte[]? PwdHash { get; internal set; }
        /// <summary>Decrypted previous-credential NT/MD4 hash; null until a successful decrypt.</summary>
        public byte[]? NtHash { get; internal set; }
    }

    /// <summary>A parsed CREDHIST file (impacket dpapi.CREDHIST_FILE).</summary>
    public sealed class CredhistFile
    {
        public uint Version { get; init; }
        /// <summary>The GUID of the currently active credential (impacket CREDHIST_FILE.current_guid).</summary>
        public byte[] CurrentGuid { get; init; } = Array.Empty<byte>();
        /// <summary>
        /// Entries in impacket order: index 0 is the newest (decryptable with the current credential),
        /// later indices are older and chain off the preceding entry's recovered hash.
        /// </summary>
        public IReadOnlyList<Entry> Entries { get; init; } = Array.Empty<Entry>();
    }

    /// <summary>
    /// Parses a raw CREDHIST file (impacket CREDHIST_FILE.__init__): a 20-byte header
    /// (Version + current GUID) then a run of length-trailered entries walked from the end of the
    /// file, newest first, until a zero length terminator.
    /// </summary>
    public static CredhistFile Parse(byte[] raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        if (raw.Length < 24)
            throw new FormatException("CREDHIST file too short.");

        uint version = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0, 4));
        byte[] currentGuid = raw[4..20];

        var entries = new List<Entry>();
        int len = raw.Length;
        int i = 0;
        uint nextLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(len - 4, 4));
        i += 4;
        while (nextLen != 0)
        {
            if (nextLen < 4)
                throw new FormatException("CREDHIST entry length underflow.");
            int start = len - (int)(i + nextLen - 4);
            int end = len - i;
            if (start < 0 || end < start)
                throw new FormatException("CREDHIST entry extends past start of file.");
            entries.Add(ParseEntry(raw[start..end]));
            i += (int)nextLen - 4;
            if (len - i - 4 < 0)
                throw new FormatException("CREDHIST file truncated while reading entry length.");
            nextLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(len - i - 4, 4));
            i += 4;
        }

        return new CredhistFile { Version = version, CurrentGuid = currentGuid, Entries = entries };
    }

    /// <summary>Parses one CREDHIST entry body (impacket CREDHIST_ENTRY structure).</summary>
    public static Entry ParseEntry(byte[] body)
    {
        ArgumentNullException.ThrowIfNull(body);
        int p = 0;
        uint U32()
        {
            uint v = BinaryPrimitives.ReadUInt32LittleEndian(body.AsSpan(p, 4));
            p += 4;
            return v;
        }

        uint version = U32();
        uint hashAlgo = U32();
        uint rounds = U32();
        uint sidLen = U32();
        uint cryptAlgo = U32();
        uint shaHashLen = U32();
        uint ntHashLen = U32();
        byte[] salt = body[p..(p + 16)]; p += 16;
        byte[] sidBytes = body[p..(p + (int)sidLen)]; p += (int)sidLen;

        long total = (long)shaHashLen + ntHashLen;
        int dataLen = (int)(total + ((16 - (total % 16)) % 16)); // round up to a 16-byte block
        byte[] data = body[p..(p + dataLen)]; p += dataLen;

        uint version2 = U32();
        byte[] guid = body[p..(p + 16)];

        return new Entry
        {
            Version = version, HashAlgo = hashAlgo, Rounds = rounds, SidLen = sidLen,
            CryptAlgo = cryptAlgo, ShaHashLen = shaHashLen, NtHashLen = ntHashLen,
            Salt = salt, SidBytes = sidBytes, Sid = FormatSid(sidBytes),
            Data = data, Version2 = version2, Guid = guid
        };
    }

    /// <summary>
    /// Decrypts a single entry with a 20-byte DPAPI pre-key (impacket CREDHIST_ENTRY.decrypt),
    /// populating <see cref="Entry.PwdHash"/>/<see cref="Entry.NtHash"/> and returning true on
    /// success. On failure (wrong key) both are cleared and it returns false.
    /// </summary>
    public static bool DecryptEntry(Entry entry, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(key);

        (int keyLen, int ivLen) = CipherFor(entry.CryptAlgo);
        Func<byte[], byte[], byte[]> prf = PrfFor(entry.HashAlgo);

        byte[] derivedBlob = DpapiCrypto.MsKdf(key, entry.Salt, keyLen + ivLen, (int)entry.Rounds, prf);
        byte[] cryptKey = derivedBlob[..keyLen];
        byte[] iv = derivedBlob[keyLen..(keyLen + ivLen)];

        byte[] cleartext = CbcDecrypt(entry.CryptAlgo, cryptKey, iv, entry.Data);

        int sha = (int)entry.ShaHashLen;
        byte[] pwdHash = cleartext[..sha];
        byte[] ntHash = cleartext[sha..(sha + NtHashSize)];

        // impacket validates the decrypt by requiring the remaining plaintext to be all zero.
        for (int b = sha + NtHashSize; b < cleartext.Length; b++)
        {
            if (cleartext[b] != 0)
            {
                entry.PwdHash = null;
                entry.NtHash = null;
                return false;
            }
        }

        entry.PwdHash = pwdHash;
        entry.NtHash = ntHash;
        return true;
    }

    /// <summary>
    /// Walks and decrypts the whole chain from an initial pre-key (impacket CREDHIST_FILE.decrypt):
    /// decrypt entry 0 with <paramref name="key"/>, then derive the next entry's candidate keys from
    /// the recovered hash via <see cref="DpapiCrypto.DeriveKeysFromUserkey"/>. Returns true only if
    /// every entry decrypted.
    /// </summary>
    public static bool DecryptChain(CredhistFile file, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(key);

        var keys = new List<byte[]> { key };
        foreach (Entry e in file.Entries)
        {
            bool ok = false;
            foreach (byte[] k in keys)
            {
                if (DecryptEntry(e, k)) { ok = true; break; }
            }
            if (!ok || e.PwdHash is null)
                return false;

            keys = new List<byte[]>(DpapiCrypto.DeriveKeysFromUserkey(e.Sid, e.PwdHash));
        }
        return true;
    }

    /// <summary>
    /// Convenience wrapper over <see cref="DecryptChain"/>: derives candidate pre-keys from the user's
    /// SID (taken from entry 0) and cleartext password (impacket deriveKeysFromUser), finds the one
    /// that decrypts entry 0, then decrypts the whole chain. Returns the key that worked, or null if
    /// no derived key decrypts entry 0.
    /// </summary>
    public static byte[]? DecryptWithPassword(CredhistFile file, string password)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (file.Entries.Count == 0)
            return null;

        (byte[] k1, byte[] k2, byte[] k3) = DpapiCrypto.DeriveKeysFromUser(file.Entries[0].Sid, password);
        foreach (byte[] k in new[] { k1, k2, k3 })
        {
            if (DecryptEntry(file.Entries[0], k))
            {
                DecryptChain(file, k);
                return k;
            }
        }
        return null;
    }

    private static Func<byte[], byte[], byte[]> PrfFor(uint hashAlgo) => hashAlgo switch
    {
        // CREDHIST_ENTRY.decrypt special-cases CALG_HMAC to SHA1 (not SHA512); CALG_SHA is SHA1 too.
        CalgHmac => HmacSha1,
        CalgSha => HmacSha1,
        CalgSha512 => HmacSha512,
        _ => throw new NotSupportedException($"Unsupported CREDHIST HashAlgo 0x{hashAlgo:x}")
    };

    private static (int KeyLen, int IvLen) CipherFor(uint cryptAlgo) => cryptAlgo switch
    {
        CalgAes256 => (32, 16),
        Calg3Des => (24, 8),
        _ => throw new NotSupportedException($"Unsupported CREDHIST CryptAlgo 0x{cryptAlgo:x}")
    };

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

    /// <summary>
    /// Formats a CREDHIST "Sid" field as a canonical SID string, mirroring impacket's
    /// <c>RPC_SID(b"\x05\x00\x00\x00" + Sid).formatCanonical()</c> (the stored field is the SID
    /// structure: Revision, SubAuthorityCount, 6-byte IdentifierAuthority, little-endian subauthorities).
    /// </summary>
    public static string FormatSid(byte[] sid)
    {
        if (sid.Length < 8)
            return string.Empty;
        byte revision = sid[0];
        byte subAuthCount = sid[1];
        // impacket formatCanonical reads only byte [5] of the 6-byte authority.
        byte authority = sid[7];
        var sb = new StringBuilder();
        sb.Append("S-").Append(revision).Append('-').Append(authority);
        for (int n = 0; n < subAuthCount; n++)
        {
            int off = 8 + n * 4;
            if (off + 4 > sid.Length) break;
            uint sub = BinaryPrimitives.ReadUInt32LittleEndian(sid.AsSpan(off, 4));
            sb.Append('-').Append(sub);
        }
        return sb.ToString();
    }
}

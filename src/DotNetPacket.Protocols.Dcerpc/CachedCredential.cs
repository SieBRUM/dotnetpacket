using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using DotNetPacket.Protocols.Ntlm;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Cached domain logon credentials (MS-CACHE v2, "DCC2" / mscash2), ported from impacket's
/// <c>examples/secretsdump.py</c> (<c>LSASecrets.dumpCachedHashes</c> and its <c>NL_RECORD</c>
/// structure). impacket's secretsdump only <em>decrypts</em> the stored verifier out of the
/// SECURITY hive and formats it; this type adds the forward compute-from-password path
/// (DCC1 -> DCC2, hashcat mode 2100 / john <c>mscash2</c>) and reproduces secretsdump's exact
/// <c>$DCC2$</c> output format, so a SOC can generate and detect cached-credential material in
/// the lab. The NL_RECORD field parse mirrors impacket's <c>NL_RECORD</c> so a recovered cache
/// entry can be split into its username / IV / encrypted body.
/// </summary>
/// <remarks>
/// <para>Compute-only; lab/sample values only.</para>
/// <para>
/// Algorithm (MS-CACHE v2, Windows Vista+): <br/>
///   DCC1 = MD4( MD4(UTF-16LE password) || lower(username) as UTF-16LE ) <br/>
///   DCC2 = PBKDF2-HMAC-SHA1( key = DCC1, salt = lower(username) UTF-16LE, iterations, dkLen = 16 ).
/// </para>
/// <para>
/// The default iteration count is 10240 (impacket <c>iterationCount = 10240</c>; the registry
/// may override it via the <c>NL$IterationCount</c> value). The salt and the DCC1 inner hash both
/// use the <em>lower-cased</em> username encoded as UTF-16LE.
/// </para>
/// <para>
/// Decrypting a real <see cref="ParseNlRecord"/> body needs the LSA secret <c>NL$KM</c> key
/// (AES for Vista-style, RC4 for legacy) — the same decrypt primitives as
/// <see cref="SamLocalCrypto.DecryptAesCbc"/> — which is out of scope here; this type stops at
/// parsing the record into its fields.
/// </para>
/// </remarks>
public static class CachedCredential
{
    /// <summary>impacket's default MS-CACHE v2 PBKDF2 iteration count (<c>secretsdump.py</c>).</summary>
    public const int DefaultIterations = 10240;

    /// <summary>The DCC2 verifier length in bytes (PBKDF2 dkLen).</summary>
    public const int HashLength = 16;

    /// <summary>
    /// Computes the DCC1 (MS-CACHE v1 / mscash) value:
    /// <c>MD4( NTHash(password) || lower(username) UTF-16LE )</c>.
    /// </summary>
    public static byte[] ComputeDcc1(string username, string password)
    {
        if (username is null) throw new ArgumentNullException(nameof(username));
        if (password is null) throw new ArgumentNullException(nameof(password));

        byte[] ntHash = NtlmCrypto.NtHash(password);
        byte[] userLower = Encoding.Unicode.GetBytes(username.ToLowerInvariant());
        var buf = new byte[ntHash.Length + userLower.Length];
        Buffer.BlockCopy(ntHash, 0, buf, 0, ntHash.Length);
        Buffer.BlockCopy(userLower, 0, buf, ntHash.Length, userLower.Length);
        return NtlmCrypto.Md4(buf);
    }

    /// <summary>
    /// Computes the DCC2 (MS-CACHE v2 / mscash2) verifier from a username and password.
    /// </summary>
    public static byte[] ComputeDcc2(string username, string password, int iterations = DefaultIterations)
        => ComputeDcc2FromDcc1(ComputeDcc1(username, password), username, iterations);

    /// <summary>
    /// Computes the DCC2 verifier from an already-known DCC1 value:
    /// <c>PBKDF2-HMAC-SHA1(key = dcc1, salt = lower(username) UTF-16LE, iterations, dkLen = 16)</c>.
    /// </summary>
    public static byte[] ComputeDcc2FromDcc1(byte[] dcc1, string username, int iterations = DefaultIterations)
    {
        if (dcc1 is null) throw new ArgumentNullException(nameof(dcc1));
        if (username is null) throw new ArgumentNullException(nameof(username));
        if (iterations <= 0) throw new ArgumentOutOfRangeException(nameof(iterations));

        byte[] salt = Encoding.Unicode.GetBytes(username.ToLowerInvariant());
        using var pbkdf2 = new Rfc2898DeriveBytes(dcc1, salt, iterations, HashAlgorithmName.SHA1);
        return pbkdf2.GetBytes(HashLength);
    }

    /// <summary>
    /// Formats the hashcat (mode 2100) / john <c>mscash2</c> line exactly as impacket's
    /// <c>secretsdump.py</c> emits it: <c>$DCC2$&lt;iterations&gt;#&lt;username&gt;#&lt;hash-hex&gt;</c>.
    /// The username is shown as supplied; the hash is lower-case hex.
    /// </summary>
    public static string Format(string username, byte[] dcc2, int iterations = DefaultIterations)
    {
        if (username is null) throw new ArgumentNullException(nameof(username));
        if (dcc2 is null) throw new ArgumentNullException(nameof(dcc2));
        return $"$DCC2${iterations}#{username}#{Convert.ToHexString(dcc2).ToLowerInvariant()}";
    }

    /// <summary>
    /// Convenience: computes DCC2 from a password and returns the full <c>$DCC2$</c> line.
    /// </summary>
    public static string FormatFromPassword(string username, string password, int iterations = DefaultIterations)
        => Format(username, ComputeDcc2(username, password, iterations), iterations);

    /// <summary>
    /// Derives the effective iteration count from the raw <c>NL$IterationCount</c> registry value,
    /// matching impacket: a value &gt; 10240 is masked to <c>value &amp; 0xfffffc00</c>, otherwise it
    /// is multiplied by 1024. The default (no registry value) is <see cref="DefaultIterations"/>.
    /// </summary>
    public static int IterationCountFromRegistry(uint record)
        => record > 10240 ? (int)(record & 0xfffffc00) : (int)(record * 1024);

    /// <summary>
    /// Parsed MS-CACHE v2 cache entry (impacket <c>NL_RECORD</c>): the fixed 64-byte header
    /// followed by the 16-byte <c>IV</c>, the 16-byte <c>CH</c>, and the encrypted body.
    /// </summary>
    public sealed class NlRecord
    {
        /// <summary>Length in bytes of the UTF-16LE username inside the decrypted body.</summary>
        public ushort UserLength { get; init; }
        /// <summary>Length in bytes of the UTF-16LE NetBIOS domain name.</summary>
        public ushort DomainNameLength { get; init; }
        /// <summary>Length in bytes of the UTF-16LE effective (SAM) name.</summary>
        public ushort EffectiveNameLength { get; init; }
        /// <summary>Length in bytes of the UTF-16LE full name.</summary>
        public ushort FullNameLength { get; init; }
        /// <summary>Account RID.</summary>
        public uint UserId { get; init; }
        /// <summary>Primary group RID.</summary>
        public uint PrimaryGroupId { get; init; }
        /// <summary>Number of supplementary groups.</summary>
        public uint GroupCount { get; init; }
        /// <summary>Record revision.</summary>
        public uint Revision { get; init; }
        /// <summary>Flags; bit 0 set means the body is encrypted.</summary>
        public uint Flags { get; init; }
        /// <summary>FILETIME of the last cache write.</summary>
        public ulong LastWrite { get; init; }
        /// <summary>Length in bytes of the UTF-16LE DNS domain name.</summary>
        public ushort DnsDomainNameLength { get; init; }
        /// <summary>The 16-byte encryption IV.</summary>
        public byte[] Iv { get; init; } = new byte[16];
        /// <summary>The 16-byte checksum/MAC field (impacket <c>CH</c>).</summary>
        public byte[] Ch { get; init; } = new byte[16];
        /// <summary>The encrypted body (NT/DCC2 hash + names), still enciphered under <c>NL$KM</c>.</summary>
        public byte[] EncryptedData { get; init; } = Array.Empty<byte>();

        /// <summary>True when the cache entry body is encrypted (impacket: <c>Flags &amp; 1 == 1</c>).</summary>
        public bool IsEncrypted => (Flags & 1) == 1;
    }

    /// <summary>The fixed NL_RECORD header size: IV begins at this offset.</summary>
    private const int HeaderSize = 64;

    /// <summary>
    /// Parses an MS-CACHE v2 cache entry blob into an <see cref="NlRecord"/>, mirroring impacket's
    /// <c>NL_RECORD</c> field layout (little-endian). The blob is a 64-byte fixed header, then
    /// <c>IV</c>(16), <c>CH</c>(16), and the rest as <c>EncryptedData</c>.
    /// </summary>
    public static NlRecord ParseNlRecord(ReadOnlySpan<byte> blob)
    {
        if (blob.Length < HeaderSize + 32)
            throw new ArgumentException($"NL_RECORD too short: {blob.Length} bytes", nameof(blob));

        return new NlRecord
        {
            UserLength = BinaryPrimitives.ReadUInt16LittleEndian(blob.Slice(0, 2)),
            DomainNameLength = BinaryPrimitives.ReadUInt16LittleEndian(blob.Slice(2, 2)),
            EffectiveNameLength = BinaryPrimitives.ReadUInt16LittleEndian(blob.Slice(4, 2)),
            FullNameLength = BinaryPrimitives.ReadUInt16LittleEndian(blob.Slice(6, 2)),
            // 8..15: LogonScriptName/ProfilePath/HomeDirectory/HomeDirectoryDrive lengths (unused here)
            UserId = BinaryPrimitives.ReadUInt32LittleEndian(blob.Slice(16, 4)),
            PrimaryGroupId = BinaryPrimitives.ReadUInt32LittleEndian(blob.Slice(20, 4)),
            GroupCount = BinaryPrimitives.ReadUInt32LittleEndian(blob.Slice(24, 4)),
            // 28..31: logonDomainNameLength + unk0
            LastWrite = BinaryPrimitives.ReadUInt64LittleEndian(blob.Slice(32, 8)),
            Revision = BinaryPrimitives.ReadUInt32LittleEndian(blob.Slice(40, 4)),
            // 44..47: SidCount
            Flags = BinaryPrimitives.ReadUInt32LittleEndian(blob.Slice(48, 4)),
            // 52..59: unk1 + LogonPackageLength
            DnsDomainNameLength = BinaryPrimitives.ReadUInt16LittleEndian(blob.Slice(60, 2)),
            // 62..63: UPN
            Iv = blob.Slice(64, 16).ToArray(),
            Ch = blob.Slice(80, 16).ToArray(),
            EncryptedData = blob.Slice(96).ToArray(),
        };
    }
}

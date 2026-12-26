using System.Text;
using DotNetPacket.Protocols.Ntlm;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Offline decryption of cached domain logon credentials, ported from impacket's
/// <c>examples/secretsdump.py</c> (<c>LSASecrets.dumpCachedHashes</c> and its
/// <c>LSASecrets.__decryptHash</c>). Given the decrypted <c>NL$KM</c> LSA secret (the 64-byte
/// key that protects the <c>SECURITY\Cache\NL$n</c> entries) and an encrypted <c>NL_RECORD</c>
/// blob, this recovers the DCC2/mscash2 verifier, the account username, the NetBIOS domain, the
/// DNS domain and secretsdump's <c>$DCC2$</c> hashcat (mode 2100) line.
/// </summary>
/// <remarks>
/// <para>Decrypt-only; lab/offline-first; sample values only. No real secrets or hostnames.</para>
/// <para>
/// Two schemes, selected by the hive (Vista+ vs legacy) exactly as secretsdump's
/// <c>__vistaStyle</c> flag selects them — the <c>NL_RECORD</c> itself carries no marker, so the
/// caller passes <paramref name="legacy"/>:
/// </para>
/// <list type="bullet">
///   <item><description>
///     Modern (Vista+): <c>AES-128-CBC</c> keyed by <c>NL$KM[16:32]</c> with the record's own
///     16-byte IV (<c>NL_RECORD.IV</c>) — the same primitive as
///     <see cref="SamLocalCrypto.DecryptAesCbc"/>.
///   </description></item>
///   <item><description>
///     Legacy (pre-Vista): <c>RC4( HMAC-MD5(NL$KM, IV), EncryptedData )</c> — secretsdump's
///     <c>__decryptHash(key, value, iv)</c>.
///   </description></item>
/// </list>
/// <para>
/// Decrypted-buffer layout (secretsdump): bytes <c>[0x00:0x10]</c> are the DCC2 verifier
/// (<c>encHash</c>); bytes <c>[0x10:0x48]</c> are reserved and skipped; the UTF-16LE names begin
/// at <c>0x48</c> as <c>username</c> (<c>UserLength</c>), then the NetBIOS domain
/// (<c>DomainNameLength</c>), then the DNS domain (<c>DnsDomainNameLength</c>), each field aligned
/// by secretsdump's <c>__pad</c> rule. The <c>$DCC2$</c> line is
/// <c>$DCC2$&lt;iterations&gt;#&lt;username&gt;#&lt;hex(encHash)&gt;</c>, built via
/// <see cref="CachedCredential.Format"/>; the iteration count comes from the registry
/// (<see cref="CachedCredential.IterationCountFromRegistry"/>), defaulting to 10240.
/// </para>
/// </remarks>
public static class CachedCredentialDecrypt
{
    /// <summary>Offset of the UTF-16LE name block inside the decrypted NL_RECORD body (secretsdump <c>0x48</c>).</summary>
    private const int NamesOffset = 0x48;

    /// <summary>Length of the decrypted DCC2 verifier (<c>encHash</c>), in bytes.</summary>
    private const int HashLength = 0x10;

    /// <summary>A decrypted cache entry: the recovered DCC2 hash plus the account names.</summary>
    public sealed class CachedEntry
    {
        /// <summary>The 16-byte DCC2/mscash2 verifier (secretsdump <c>encHash</c>).</summary>
        public byte[] Hash { get; init; } = Array.Empty<byte>();
        /// <summary>The account username (UTF-16LE, decoded).</summary>
        public string Username { get; init; } = string.Empty;
        /// <summary>The NetBIOS (logon) domain name.</summary>
        public string DomainName { get; init; } = string.Empty;
        /// <summary>The DNS domain name (secretsdump <c>domainLong</c>).</summary>
        public string DnsDomainName { get; init; } = string.Empty;
        /// <summary>The PBKDF2 iteration count used in the <c>$DCC2$</c> line.</summary>
        public int Iterations { get; init; }
        /// <summary>The parsed NL_RECORD header this entry was decrypted from.</summary>
        public CachedCredential.NlRecord Record { get; init; } = new();

        /// <summary>The DCC2 verifier as lower-case hex.</summary>
        public string HashHex => Convert.ToHexString(Hash).ToLowerInvariant();

        /// <summary>The hashcat mode-2100 / john <c>mscash2</c> line (<see cref="CachedCredential.Format"/>).</summary>
        public string Dcc2Line => CachedCredential.Format(Username, Hash, Iterations);
    }

    /// <summary>
    /// Decrypts one encrypted <c>NL_RECORD</c> blob with the supplied <c>NL$KM</c> key and recovers
    /// the DCC2 hash, username, NetBIOS domain and DNS domain. Mirrors secretsdump's
    /// <c>dumpCachedHashes</c> inner loop for a single entry.
    /// </summary>
    /// <param name="nlkm">The decrypted NL$KM LSA secret (64 bytes; the AES path uses bytes 16..31).</param>
    /// <param name="nlRecordBytes">The raw <c>SECURITY\Cache\NL$n</c> record (header + IV + CH + body).</param>
    /// <param name="iterations">The MS-CACHE v2 PBKDF2 iteration count (default 10240).</param>
    /// <param name="legacy">
    /// <see langword="false"/> (default) for the modern AES-128-CBC scheme; <see langword="true"/>
    /// for the legacy RC4(HMAC-MD5) scheme (secretsdump's non-<c>__vistaStyle</c> path).
    /// </param>
    public static CachedEntry Decrypt(
        byte[] nlkm,
        ReadOnlySpan<byte> nlRecordBytes,
        int iterations = CachedCredential.DefaultIterations,
        bool legacy = false)
    {
        if (nlkm is null) throw new ArgumentNullException(nameof(nlkm));

        CachedCredential.NlRecord record = CachedCredential.ParseNlRecord(nlRecordBytes);

        if (!record.IsEncrypted)
            throw new ArgumentException("NL_RECORD is not encrypted (Flags & 1 == 0); nothing to decrypt.", nameof(nlRecordBytes));

        byte[] plain;
        if (legacy)
        {
            // secretsdump __decryptHash: RC4( HMAC-MD5(NL$KM, IV), EncryptedData ).
            byte[] rc4Key = NtlmCrypto.HmacMd5(nlkm, record.Iv);
            plain = NtlmCrypto.Rc4(rc4Key, record.EncryptedData);
        }
        else
        {
            // secretsdump vistaStyle: AES-128-CBC( key = NL$KM[16:32], value = EncryptedData, iv = IV ).
            if (nlkm.Length < 32)
                throw new ArgumentException("NL$KM must be at least 32 bytes for the AES path.", nameof(nlkm));
            byte[] aesKey = nlkm[16..32];
            plain = SamLocalCrypto.DecryptAesCbc(aesKey, record.EncryptedData, record.Iv);
        }

        if (plain.Length < NamesOffset)
            throw new ArgumentException($"Decrypted NL_RECORD body too short: {plain.Length} bytes.", nameof(nlRecordBytes));

        byte[] encHash = plain[..HashLength];

        // Names begin at 0x48; each field is aligned by secretsdump's __pad rule.
        ReadOnlySpan<byte> body = plain.AsSpan(NamesOffset);
        int userOff = 0;
        int domainOff = Pad(record.UserLength);
        int dnsOff = Pad(record.UserLength) + Pad(record.DomainNameLength);

        string userName = DecodeUtf16(body, userOff, record.UserLength);
        string domainName = DecodeUtf16(body, domainOff, record.DomainNameLength);
        string dnsDomainName = DecodeUtf16(body, dnsOff, record.DnsDomainNameLength);

        return new CachedEntry
        {
            Hash = encHash,
            Username = userName,
            DomainName = domainName,
            DnsDomainName = dnsDomainName,
            Iterations = iterations,
            Record = record,
        };
    }

    /// <summary>
    /// secretsdump's <c>LSASecrets.__pad</c> field-alignment quirk:
    /// <c>(data &amp; 3) &gt; 0 ? data + (data &amp; 3) : data</c>. Used to step over the inter-name gaps.
    /// </summary>
    private static int Pad(int data) => (data & 0x3) > 0 ? data + (data & 0x3) : data;

    /// <summary>
    /// Decodes <paramref name="length"/> bytes of UTF-16LE at <paramref name="offset"/> within
    /// <paramref name="body"/>, clamped to the available bytes (defensive against a truncated blob).
    /// </summary>
    private static string DecodeUtf16(ReadOnlySpan<byte> body, int offset, int length)
    {
        if (length <= 0 || offset >= body.Length) return string.Empty;
        int avail = Math.Min(length, body.Length - offset);
        return Encoding.Unicode.GetString(body.Slice(offset, avail));
    }
}

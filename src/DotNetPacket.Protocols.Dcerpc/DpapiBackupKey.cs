using System.Buffers.Binary;
using System.Security.Cryptography;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Offline DPAPI domain backup-key handling (impacket <c>dpapi.py</c> backupkeys path): parses the
/// LSA <c>G$BCKUPKEY_*</c> secrets that a DC stores and <c>reg save</c> / LSA retrieval recovers, and
/// exposes the recovered domain RSA private key as a usable key / standard <c>.pvk</c> blob.
/// </summary>
/// <remarks>
/// <para>
/// Ports impacket's <c>PREFERRED_BACKUP_KEY</c>, <c>P_BACKUP_KEY</c>, <c>PVK_FILE_HDR</c>,
/// <c>PRIVATE_KEY_BLOB</c>, <c>DPAPI_DOMAIN_RSA_MASTER_KEY</c> structures plus
/// <c>privatekeyblob_to_pkcs1</c> and the backupkeys <c>.pvk</c>-emit / domain-masterkey-decrypt
/// branches of <c>impacket/examples/dpapi.py</c>.
/// </para>
/// <para>
/// A DC keeps two LSA secrets per backup key: the <c>G$BCKUPKEY_PREFERRED</c> pointer (a GUID) and
/// the <c>G$BCKUPKEY_{guid}</c> payload. The payload's <c>Version</c> is 1 for a legacy symmetric key
/// (<see cref="LegacyBackupKey"/>) or 2 for the preferred RSA key (<see cref="PreferredBackupKey"/>),
/// whose <c>Data</c> is a Microsoft <c>PRIVATEKEYBLOB</c> followed by the matching DER certificate.
/// </para>
/// <para>Decrypt/parse-only and fully offline. No network, no key generation.</para>
/// </remarks>
public static class DpapiBackupKey
{
    /// <summary>PVK file magic (impacket <c>0xb0b5f11e</c>).</summary>
    public const uint PvkMagic = 0xb0b5f11e;

    /// <summary>Size of a <c>PVK_FILE_HDR</c> in bytes (6 × uint32).</summary>
    public const int PvkHeaderLength = 24;

    /// <summary>impacket <c>P_BACKUP_KEY</c>: a legacy (version 1) symmetric backup key.</summary>
    public sealed class LegacyBackupKey
    {
        public uint Version { get; init; }
        public byte[] Data { get; init; } = Array.Empty<byte>();
    }

    /// <summary>impacket <c>PREFERRED_BACKUP_KEY</c>: the preferred (version 2) RSA backup key.</summary>
    public sealed class PreferredBackupKey
    {
        public uint Version { get; init; }
        public uint KeyLength { get; init; }
        public uint CertificateLength { get; init; }

        /// <summary>The Microsoft <c>PRIVATEKEYBLOB</c> (<c>Data[:KeyLength]</c>).</summary>
        public byte[] PrivateKeyBlob { get; init; } = Array.Empty<byte>();

        /// <summary>The DER certificate (<c>Data[KeyLength : KeyLength+CertificateLength]</c>).</summary>
        public byte[] Certificate { get; init; } = Array.Empty<byte>();
    }

    /// <summary>impacket <c>PVK_FILE_HDR</c>: the 24-byte header of a standard <c>.pvk</c> file.</summary>
    public sealed class PvkFileHeader
    {
        public uint Magic { get; init; } = PvkMagic;
        public uint Version { get; init; }
        public uint KeySpec { get; init; } = 1;        // AT_KEYEXCHANGE
        public uint EncryptType { get; init; }         // PVK_NO_ENCRYPT
        public uint EncryptDataLength { get; init; }
        public uint PvkLength { get; init; }

        public byte[] Pack()
        {
            var b = new byte[PvkHeaderLength];
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0), Magic);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(4), Version);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(8), KeySpec);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(12), EncryptType);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(16), EncryptDataLength);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(20), PvkLength);
            return b;
        }

        public static PvkFileHeader Parse(byte[] raw, int offset = 0) => new()
        {
            Magic = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(offset + 0)),
            Version = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(offset + 4)),
            KeySpec = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(offset + 8)),
            EncryptType = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(offset + 12)),
            EncryptDataLength = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(offset + 16)),
            PvkLength = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(offset + 20)),
        };
    }

    /// <summary>
    /// A parsed Microsoft <c>PRIVATEKEYBLOB</c> (impacket <c>PRIVATE_KEY_BLOB</c>). All RSA integers
    /// are held big-endian (the blob stores them little-endian; impacket reverses them in
    /// <c>privatekeyblob_to_pkcs1</c>).
    /// </summary>
    public sealed class RsaPrivateKeyBlob
    {
        public byte BType { get; init; }
        public byte BVersion { get; init; }
        public uint AlgId { get; init; }
        public uint Magic { get; init; }     // 'RSA2' = 0x32415352
        public uint BitLen { get; init; }
        public uint PubExp { get; init; }

        public byte[] Modulus { get; init; } = Array.Empty<byte>();          // n, BitLen/8
        public byte[] Prime1 { get; init; } = Array.Empty<byte>();           // p, BitLen/16
        public byte[] Prime2 { get; init; } = Array.Empty<byte>();           // q, BitLen/16
        public byte[] Exponent1 { get; init; } = Array.Empty<byte>();        // dp, BitLen/16
        public byte[] Exponent2 { get; init; } = Array.Empty<byte>();        // dq, BitLen/16
        public byte[] Coefficient { get; init; } = Array.Empty<byte>();      // iqmp, BitLen/16
        public byte[] PrivateExponent { get; init; } = Array.Empty<byte>();  // d, BitLen/8

        /// <summary>Builds .NET <see cref="RSAParameters"/> from the big-endian CRT fields.</summary>
        public RSAParameters ToRsaParameters() => new()
        {
            Modulus = Modulus,
            Exponent = TrimLeadingZeros(ToBigEndian(PubExp)),
            D = PrivateExponent,
            P = Prime1,
            Q = Prime2,
            DP = Exponent1,
            DQ = Exponent2,
            InverseQ = Coefficient,
        };

        /// <summary>Constructs an <see cref="RSA"/> instance from this blob (equivalent to impacket's PKCS#1 key).</summary>
        public RSA CreateRsa()
        {
            var rsa = RSA.Create();
            rsa.ImportParameters(ToRsaParameters());
            return rsa;
        }
    }

    /// <summary>impacket <c>DPAPI_DOMAIN_RSA_MASTER_KEY</c>: a domain-protected masterkey after RSA unwrap.</summary>
    public sealed class DomainRsaMasterKey
    {
        public uint MasterKeyLength { get; init; }
        public uint SuppKeyLength { get; init; }
        public byte[] Buffer { get; init; } = Array.Empty<byte>();

        /// <summary>The recovered masterkey (<c>buffer[:cbMasterKey]</c>).</summary>
        public byte[] MasterKey => Buffer[..(int)MasterKeyLength];

        /// <summary>The optional supplemental key (<c>buffer[cbMasterKey : cbMasterKey+cbSuppKey]</c>).</summary>
        public byte[] SuppKey => Buffer[(int)MasterKeyLength..(int)(MasterKeyLength + SuppKeyLength)];

        public static DomainRsaMasterKey Parse(byte[] raw)
        {
            uint mk = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0));
            uint sk = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(4));
            return new DomainRsaMasterKey { MasterKeyLength = mk, SuppKeyLength = sk, Buffer = raw[8..] };
        }
    }

    /// <summary>Reads the version dword of a <c>G$BCKUPKEY_{guid}</c> LSA secret (1 = legacy, 2 = preferred).</summary>
    public static uint ReadKeyVersion(byte[] secret) =>
        BinaryPrimitives.ReadUInt32LittleEndian(secret.AsSpan(0));

    /// <summary>Parses a legacy (version 1) <c>P_BACKUP_KEY</c> LSA secret.</summary>
    public static LegacyBackupKey ParseLegacy(byte[] secret) => new()
    {
        Version = BinaryPrimitives.ReadUInt32LittleEndian(secret.AsSpan(0)),
        Data = secret[4..],
    };

    /// <summary>Parses a preferred (version 2) <c>PREFERRED_BACKUP_KEY</c> LSA secret.</summary>
    public static PreferredBackupKey ParsePreferred(byte[] secret)
    {
        uint version = BinaryPrimitives.ReadUInt32LittleEndian(secret.AsSpan(0));
        int keyLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(secret.AsSpan(4));
        int certLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(secret.AsSpan(8));
        byte[] data = secret[12..];
        return new PreferredBackupKey
        {
            Version = version,
            KeyLength = (uint)keyLen,
            CertificateLength = (uint)certLen,
            PrivateKeyBlob = data[..keyLen],
            Certificate = data[keyLen..(keyLen + certLen)],
        };
    }

    /// <summary>
    /// Builds a standard <c>.pvk</c> file from a preferred backup key: a 24-byte
    /// <c>PVK_FILE_HDR</c> (magic/version 0/keyspec 1/no-encrypt) followed by the <c>PRIVATEKEYBLOB</c>,
    /// byte-identical to impacket's backupkeys export.
    /// </summary>
    public static byte[] BuildPvk(PreferredBackupKey key)
    {
        var header = new PvkFileHeader
        {
            Magic = PvkMagic,
            Version = 0,
            KeySpec = 1,
            EncryptType = 0,
            EncryptDataLength = 0,
            PvkLength = key.KeyLength,
        };
        byte[] hdr = header.Pack();
        var pvk = new byte[hdr.Length + key.PrivateKeyBlob.Length];
        Array.Copy(hdr, 0, pvk, 0, hdr.Length);
        Array.Copy(key.PrivateKeyBlob, 0, pvk, hdr.Length, key.PrivateKeyBlob.Length);
        return pvk;
    }

    /// <summary>Parses a Microsoft <c>PRIVATEKEYBLOB</c> (impacket <c>PRIVATE_KEY_BLOB</c>) into big-endian RSA fields.</summary>
    public static RsaPrivateKeyBlob ParsePrivateKeyBlob(byte[] blob, int offset = 0)
    {
        int p = offset;
        byte bType = blob[p]; p += 1;
        byte bVersion = blob[p]; p += 1;
        p += 2;                               // reserved
        uint algId = BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(p)); p += 4;
        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(p)); p += 4;
        uint bitLen = BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(p)); p += 4;
        uint pubExp = BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(p)); p += 4;

        int l8 = (int)bitLen / 8;
        int l16 = (int)bitLen / 16;
        byte[] TakeRev(int n) { byte[] b = blob[p..(p + n)]; p += n; Array.Reverse(b); return b; }

        return new RsaPrivateKeyBlob
        {
            BType = bType,
            BVersion = bVersion,
            AlgId = algId,
            Magic = magic,
            BitLen = bitLen,
            PubExp = pubExp,
            Modulus = TakeRev(l8),
            Prime1 = TakeRev(l16),
            Prime2 = TakeRev(l16),
            Exponent1 = TakeRev(l16),
            Exponent2 = TakeRev(l16),
            Coefficient = TakeRev(l16),
            PrivateExponent = TakeRev(l8),
        };
    }

    /// <summary>
    /// Parses a <c>.pvk</c> file (strips the 24-byte <c>PVK_FILE_HDR</c>, same as impacket's
    /// <c>PRIVATE_KEY_BLOB(pvkfile[len(PVK_FILE_HDR()):])</c>) into the RSA private-key blob.
    /// </summary>
    public static RsaPrivateKeyBlob ParsePvk(byte[] pvkFile) =>
        ParsePrivateKeyBlob(pvkFile, PvkHeaderLength);

    /// <summary>Imports the RSA private key from a <c>.pvk</c> file.</summary>
    public static RSA ImportPvk(byte[] pvkFile) => ParsePvk(pvkFile).CreateRsa();

    /// <summary>
    /// Decrypts a domain-protected masterkey with the backup RSA key (impacket's <c>MasterKey</c>
    /// domain-backup branch): the DomainKey <c>SecretData</c> is reversed, PKCS#1 v1.5 decrypted with
    /// the private key, then parsed as a <see cref="DomainRsaMasterKey"/> whose <c>MasterKey</c> is the
    /// 64-byte masterkey. Returns null if the padding check fails (wrong key).
    /// </summary>
    public static DomainRsaMasterKey? DecryptDomainMasterKey(RSA rsa, byte[] secretData)
    {
        byte[] reversed = (byte[])secretData.Clone();
        Array.Reverse(reversed);
        byte[] plain;
        try
        {
            plain = rsa.Decrypt(reversed, RSAEncryptionPadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            return null;
        }
        return DomainRsaMasterKey.Parse(plain);
    }

    /// <summary>Overload: decrypt a domain masterkey straight from a <c>.pvk</c> file.</summary>
    public static DomainRsaMasterKey? DecryptDomainMasterKey(byte[] pvkFile, byte[] secretData)
    {
        using RSA rsa = ImportPvk(pvkFile);
        return DecryptDomainMasterKey(rsa, secretData);
    }

    private static byte[] ToBigEndian(uint value)
    {
        var b = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(b, value);
        return b;
    }

    private static byte[] TrimLeadingZeros(byte[] b)
    {
        int i = 0;
        while (i < b.Length - 1 && b[i] == 0) i++;
        return b[i..];
    }
}

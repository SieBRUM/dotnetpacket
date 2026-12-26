using System.Buffers.Binary;
using System.Security.Cryptography;
using DotNetPacket.Protocols.Ntlm;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Offline LSA-secrets cryptography for <c>secretsdump.py</c>'s SECURITY-hive path
/// (<c>\Policy\Secrets\&lt;name&gt;\CurrVal</c>), ported from impacket's
/// <c>examples/secretsdump.py</c> (<c>LSASecrets.__sha256</c>, <c>__decryptSecret</c>,
/// <c>__decryptLSA</c>) and <c>CryptoCommon.decryptAES</c>. Given the LSA key and an encrypted
/// LSA secret blob, this decrypts it to cleartext. Both of impacket's schemes are covered:
/// the modern Vista+ scheme (<c>LSA_SECRET</c> + SHA-256 key derivation + AES-256-CBC) and the
/// legacy pre-Vista scheme (<c>LSA_SECRET_XP</c> + the stepped single-DES layer).
/// </summary>
/// <remarks>
/// Decrypt-only and lab/offline-first: it operates on hive-derived blobs you already extracted
/// (e.g. via <c>reg save</c> / the MS-RRP SaveKey path), so a SOC can observe and detect LSA
/// secret extraction. The <paramref>key</paramref> fed to the modern/legacy decrypt is impacket's
/// <c>self.__LSAKey</c> when unwrapping a <c>\Policy\Secrets</c> entry, or the raw SYSTEM-hive
/// bootKey (syskey) when unwrapping the top-level <c>\Policy\PolEKList</c> / <c>PolSecretEncryptionKey</c>
/// LSA key record itself — the byte path is identical, which is why both callers share this code.
/// AES reuses <see cref="SamLocalCrypto.DecryptAesCbc"/>; the DES primitive and key expansion reuse
/// <see cref="NtlmCrypto"/>.
/// </remarks>
public static class LsaSecretCrypto
{
    /// <summary>
    /// impacket's <c>LSASecrets.__sha256</c>: SHA-256 over <paramref name="key"/> followed by
    /// <paramref name="value"/> repeated <paramref name="rounds"/> times (default 1000). This is the
    /// modern LSA-secret key-derivation step.
    /// </summary>
    public static byte[] Sha256DeriveKey(byte[] key, byte[] value, int rounds = 1000)
    {
        using var sha = SHA256.Create();
        sha.TransformBlock(key, 0, key.Length, null, 0);
        for (int i = 0; i < rounds; i++)
        {
            sha.TransformBlock(value, 0, value.Length, null, 0);
        }
        sha.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        return sha.Hash ?? throw new CryptographicException("SHA-256 produced no hash");
    }

    /// <summary>
    /// Modern (Vista+/"AES") LSA secret decrypt, matching impacket's <c>__decryptLSA</c> /
    /// <c>dumpSecrets</c> vista path. <paramref name="lsaSecret"/> is the raw <c>LSA_SECRET</c>
    /// structure (<c>Version</c>(4) <c>EncKeyID</c>(16) <c>EncAlgorithm</c>(4) <c>Flags</c>(4)
    /// <c>EncryptedData</c>). The derivation key is <c>SHA-256(key, EncryptedData[:32])</c>; the
    /// body <c>EncryptedData[32:]</c> is AES-256-CBC decrypted with a zero IV (no padding removal),
    /// and the plaintext is parsed as an <c>LSA_SECRET_BLOB</c> whose <c>Secret</c> field is returned.
    /// </summary>
    public static byte[] DecryptModern(byte[] key, byte[] lsaSecret)
    {
        if (lsaSecret.Length < 28)
        {
            throw new ArgumentException("LSA_SECRET too short", nameof(lsaSecret));
        }

        // LSA_SECRET: Version(4) EncKeyID(16) EncAlgorithm(4) Flags(4) EncryptedData(:)
        byte[] encryptedData = lsaSecret[28..];
        if (encryptedData.Length < 32)
        {
            throw new ArgumentException("LSA_SECRET EncryptedData too short", nameof(lsaSecret));
        }

        byte[] salt = encryptedData[..32];
        byte[] body = encryptedData[32..];

        byte[] derived = Sha256DeriveKey(key, salt);
        byte[] plain = SamLocalCrypto.DecryptAesCbc(derived, body, new byte[16]);

        return ParseSecretBlob(plain);
    }

    /// <summary>
    /// Parses an impacket <c>LSA_SECRET_BLOB</c> (<c>Length</c>(4) <c>Unknown</c>(12) <c>Secret</c>(Length))
    /// and returns the <c>Secret</c> field. Exposed for callers that already hold the decrypted blob.
    /// </summary>
    public static byte[] ParseSecretBlob(byte[] plain)
    {
        if (plain.Length < 16)
        {
            throw new ArgumentException("LSA_SECRET_BLOB too short", nameof(plain));
        }

        int length = (int)BinaryPrimitives.ReadUInt32LittleEndian(plain.AsSpan(0, 4));
        if (length < 0 || 16 + length > plain.Length)
        {
            throw new ArgumentException($"LSA_SECRET_BLOB Length {length} exceeds buffer", nameof(plain));
        }

        return plain[16..(16 + length)];
    }

    /// <summary>
    /// Legacy (pre-Vista) LSA secret decrypt, matching impacket's <c>LSASecrets.__decryptSecret</c>.
    /// The trailing <c>encryptedSecretSize</c> bytes (prefixed as a little-endian uint32 at offset 0)
    /// are decrypted in 8-byte DES-ECB blocks, the DES key advancing 7 bytes at a time across the LSA
    /// <paramref name="key"/> and wrapping ("AdvanceKey") when fewer than 7 bytes remain. The result is
    /// parsed as an <c>LSA_SECRET_XP</c> (<c>Length</c>(4) <c>Version</c>(4) <c>Secret</c>(Length)).
    /// </summary>
    public static byte[] DecryptLegacy(byte[] key, byte[] value)
    {
        if (value.Length < 4)
        {
            throw new ArgumentException("legacy LSA secret too short", nameof(value));
        }

        int encryptedSecretSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(value.AsSpan(0, 4));
        if (encryptedSecretSize < 0 || encryptedSecretSize > value.Length)
        {
            throw new ArgumentException("legacy LSA secret size out of range", nameof(value));
        }

        byte[] ct = value[(value.Length - encryptedSecretSize)..];

        var plain = new List<byte>(ct.Length);
        int keyPos = 0;          // offset into key for the current 7-byte slice
        int valPos = 0;
        while (valPos < ct.Length)
        {
            byte[] cipherText = ct[valPos..(valPos + 8)];
            byte[] keySlice = key[keyPos..Math.Min(keyPos + 7, key.Length)];
            byte[] desKey = NtlmCrypto.ExpandDesKey(keySlice);
            plain.AddRange(NtlmCrypto.DesDecryptBlock(desKey, cipherText));

            keyPos += 7;
            valPos += 8;
            // AdvanceKey: if fewer than 7 key bytes remain, wrap by the amount left over.
            if (key.Length - keyPos < 7)
            {
                keyPos = key.Length - keyPos;
            }
        }

        byte[] plainText = plain.ToArray();
        if (plainText.Length < 8)
        {
            throw new CryptographicException("legacy LSA_SECRET_XP too short after decrypt");
        }

        // LSA_SECRET_XP: Length(4) Version(4) Secret(Length)
        int length = (int)BinaryPrimitives.ReadUInt32LittleEndian(plainText.AsSpan(0, 4));
        if (length < 0 || 8 + length > plainText.Length)
        {
            throw new CryptographicException($"legacy LSA_SECRET_XP Length {length} exceeds buffer");
        }

        return plainText[8..(8 + length)];
    }

    /// <summary>
    /// Machine and user DPAPI keys carried by the special <c>DPAPI_SYSTEM</c> LSA secret, as parsed by
    /// impacket's <c>dpapi.DPAPI_SYSTEM</c> (<c>Version</c>(4) <c>MachineKey</c>(20) <c>UserKey</c>(20)).
    /// </summary>
    public readonly record struct DpapiSystemKeys(uint Version, byte[] MachineKey, byte[] UserKey);

    /// <summary>
    /// Decodes a decrypted <c>DPAPI_SYSTEM</c> LSA secret (the cleartext returned by
    /// <see cref="DecryptModern"/>/<see cref="DecryptLegacy"/> for the <c>DPAPI_SYSTEM</c> secret)
    /// into its machine and user DPAPI master keys. Mirrors impacket's <c>dpapi.DPAPI_SYSTEM</c>.
    /// </summary>
    public static DpapiSystemKeys DecodeDpapiSystem(byte[] decryptedSecret)
    {
        if (decryptedSecret.Length < 44)
        {
            throw new ArgumentException("DPAPI_SYSTEM secret must be at least 44 bytes", nameof(decryptedSecret));
        }

        uint version = BinaryPrimitives.ReadUInt32LittleEndian(decryptedSecret.AsSpan(0, 4));
        byte[] machineKey = decryptedSecret[4..24];
        byte[] userKey = decryptedSecret[24..44];
        return new DpapiSystemKeys(version, machineKey, userKey);
    }
}

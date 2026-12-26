using System.Text;
using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Krb5;

/// <summary>
/// NTLM_SUPPLEMENTAL_CREDENTIAL ([MS-PAC] 2.6.4): the LM/NT OWF password hashes smuggled inside a PAC
/// credential buffer. This is the material UnPAC-the-hash recovers.
/// </summary>
public sealed record NtlmSupplementalCredential(uint Version, uint Flags, byte[] LmHash, byte[] NtHash);

/// <summary>SECPKG_SUPPLEMENTAL_CRED ([MS-PAC] 2.6.3): one security package's opaque credential blob.</summary>
public sealed record SecpkgSupplementalCred(string PackageName, byte[] Credentials);

/// <summary>
/// The decrypted + decoded contents of a PAC_CREDENTIAL_INFO buffer (the PAC_CREDENTIAL_DATA, [MS-PAC]
/// 2.6.2). <see cref="Ntlm"/> is the recovered NTLM hashes when an "NTLM" package is present.
/// </summary>
public sealed record PacCredentialResult(
    uint Version,
    int EncryptionType,
    IReadOnlyList<SecpkgSupplementalCred> Credentials,
    NtlmSupplementalCredential? Ntlm);

/// <summary>
/// UnPAC-the-hash: decrypt and decode a PAC_CREDENTIAL_INFO buffer to recover a user's LM/NT hashes.
/// Port of impacket's <c>impacket/krb5/pac.py</c> credential structures — <c>PAC_CREDENTIAL_INFO</c>
/// (§2.6.1), <c>PAC_CREDENTIAL_DATA</c> (§2.6.2), <c>SECPKG_SUPPLEMENTAL_CRED</c> (§2.6.3) and
/// <c>NTLM_SUPPLEMENTAL_CREDENTIAL</c> (§2.6.4). The KDC puts this buffer in the PAC when PA-PAC-OPTIONS
/// requests it (e.g. PKINIT / device certificate logon); the <c>SerializedData</c> field is the
/// NDR-marshalled PAC_CREDENTIAL_DATA encrypted with the AS-REP/TGT reply key under Kerberos key usage
/// <c>KERB_NON_KERB_SALT = 16</c> (impacket <c>krb5.constants.KERB_NON_KERB_SALT</c>). Recovering the
/// NT hash from a PKINIT-obtained TGT this way ("UnPAC-the-hash") lets an attacker pivot from a
/// certificate to NTLM; the SOC inspects PAC_CREDENTIAL_INFO to spot that path. Decode/decrypt-only.
/// The inner NDR structures are decoded by hand on <see cref="ByteReader"/> to match <c>Pac</c> and keep
/// this module free of the DCERPC NDR stack.
/// </summary>
public static class PacCredential
{
    /// <summary>
    /// Kerberos key usage for PAC_CREDENTIAL_INFO.SerializedData (KERB_NON_KERB_SALT). impacket's UnPAC
    /// path decrypts the serialized credential data at this usage with the AS-REP/TGT session key.
    /// </summary>
    public const int KerbNonKerbSalt = 16;

    /// <summary>
    /// Decrypts a raw PAC_CREDENTIAL_INFO buffer with the AS-REP/TGT reply key and decodes the
    /// PAC_CREDENTIAL_DATA within. <paramref name="etype"/> must match the buffer's stored
    /// <c>EncryptionType</c> and the key's etype (RC4 23 / AES-128 17 / AES-256 18). Returns the decoded
    /// credentials, including the recovered NTLM hashes when an "NTLM" package is present.
    /// </summary>
    public static PacCredentialResult Decrypt(byte[] pacCredentialInfo, byte[] key, int etype)
    {
        ArgumentNullException.ThrowIfNull(pacCredentialInfo);
        ArgumentNullException.ThrowIfNull(key);

        var r = new ByteReader(pacCredentialInfo, ByteOrder.Little);
        uint version = r.ReadUInt32();
        int encryptionType = (int)r.ReadUInt32();
        byte[] serializedData = r.ReadBytes(r.Remaining);

        byte[] plaintext = Krb5Cipher.Decrypt(etype, key, KerbNonKerbSalt, serializedData);

        IReadOnlyList<SecpkgSupplementalCred> creds = ParseCredentialData(plaintext);
        NtlmSupplementalCredential? ntlm = null;
        foreach (SecpkgSupplementalCred c in creds)
        {
            if (string.Equals(c.PackageName, "NTLM", StringComparison.OrdinalIgnoreCase))
            {
                ntlm = ParseNtlmSupplementalCredential(c.Credentials);
                break;
            }
        }

        return new PacCredentialResult(version, encryptionType, creds, ntlm);
    }

    /// <summary>
    /// NDR-decodes a decrypted PAC_CREDENTIAL_DATA ([MS-PAC] 2.6.2): a CredentialCount followed by a
    /// conformant array of SECPKG_SUPPLEMENTAL_CRED (type-serialization v1, no CommonTypeHeader — the
    /// structure is marshalled on its own). Each entry carries a package name and an opaque blob.
    /// </summary>
    public static IReadOnlyList<SecpkgSupplementalCred> ParseCredentialData(byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        var r = new ByteReader(plaintext, ByteOrder.Little);

        uint credentialCount = r.ReadUInt32();
        // SECPKG_SUPPLEMENTAL_CRED_ARRAY is an NDRUniConformantArray: a leading conformant max_count,
        // then every element's fixed part, then every element's deferred referents in field order.
        uint maxCount = r.ReadUInt32();
        uint count = Math.Min(credentialCount, maxCount);

        var nameRefs = new uint[count];
        var credRefs = new uint[count];

        for (uint i = 0; i < count; i++)
        {
            // SECPKG_SUPPLEMENTAL_CRED: PackageName (RPC_UNICODE_STRING), CredentialSize (ULONG),
            // Credentials (PUCHAR_ARRAY pointer).
            r.ReadUInt16();                // Length (bytes)
            r.ReadUInt16();                // MaximumLength
            nameRefs[i] = r.ReadUInt32();  // Buffer referent
            r.ReadUInt32();                // CredentialSize
            credRefs[i] = r.ReadUInt32();  // Credentials referent
        }

        var result = new List<SecpkgSupplementalCred>((int)count);
        for (uint i = 0; i < count; i++)
        {
            string packageName = nameRefs[i] != 0 ? ReadUnicodeBuffer(r) : string.Empty;
            byte[] credentials = credRefs[i] != 0 ? ReadUcharArray(r) : Array.Empty<byte>();
            result.Add(new SecpkgSupplementalCred(packageName, credentials));
        }

        return result;
    }

    /// <summary>
    /// Parses an NTLM_SUPPLEMENTAL_CREDENTIAL ([MS-PAC] 2.6.4): Version (ULONG), Flags (ULONG),
    /// LmPassword (16 bytes), NtPassword (16 bytes). The hashes are the account's LM/NT OWFs.
    /// </summary>
    public static NtlmSupplementalCredential ParseNtlmSupplementalCredential(byte[] blob)
    {
        ArgumentNullException.ThrowIfNull(blob);
        var r = new ByteReader(blob, ByteOrder.Little);
        uint version = r.ReadUInt32();
        uint flags = r.ReadUInt32();
        byte[] lm = r.ReadBytes(16);
        byte[] nt = r.ReadBytes(16);
        return new NtlmSupplementalCredential(version, flags, lm, nt);
    }

    /// <summary>Reads a deferred conformant-varying wchar buffer (MaxCount, Offset, ActualCount, chars).</summary>
    private static string ReadUnicodeBuffer(ByteReader r)
    {
        r.ReadUInt32();                 // MaxCount
        r.ReadUInt32();                 // Offset
        uint actual = r.ReadUInt32();   // ActualCount (wchars)
        byte[] chars = r.ReadBytes((int)actual * 2);
        Align4(r);
        return Encoding.Unicode.GetString(chars);
    }

    /// <summary>Reads a deferred conformant array of UCHAR (PUCHAR_ARRAY): MaxCount, then that many bytes.</summary>
    private static byte[] ReadUcharArray(ByteReader r)
    {
        uint max = r.ReadUInt32();      // conformant max_count == number of bytes
        byte[] data = r.ReadBytes((int)max);
        Align4(r);
        return data;
    }

    private static void Align4(ByteReader r)
    {
        int m = r.Position % 4;
        if (m != 0)
        {
            r.ReadBytes(4 - m);
        }
    }
}

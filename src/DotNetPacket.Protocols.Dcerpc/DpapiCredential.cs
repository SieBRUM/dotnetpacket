using System.Buffers.Binary;
using System.Text;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Offline Windows Credential Manager file parsing for DPAPI, ported from impacket's
/// <c>dpapi.CredentialFile</c> + <c>dpapi.CREDENTIAL_BLOB</c>. A credential file (under
/// <c>%APPDATA%\Microsoft\Credentials\</c>) wraps a DPAPI_BLOB; once that blob is decrypted with the
/// owner's master key (via <see cref="DpapiBlob"/>), its cleartext is a CREDENTIAL_BLOB holding the
/// target, username, description and secret.
/// </summary>
/// <remarks>Parse-only and fully offline; the secret itself still requires the DPAPI master key.</remarks>
public static class DpapiCredential
{
    /// <summary>The decrypted CREDENTIAL_BLOB fields (impacket dpapi.CREDENTIAL_BLOB).</summary>
    public sealed class Credential
    {
        public uint Flags { get; init; }
        public uint Type { get; init; }
        public uint Persist { get; init; }
        public uint AttributeCount { get; init; }
        public ulong LastWrittenFileTime { get; init; }
        public string Target { get; init; } = string.Empty;
        public string TargetAlias { get; init; } = string.Empty;
        public string Description { get; init; } = string.Empty;
        public string Username { get; init; } = string.Empty;
        /// <summary>The credential secret (impacket CREDENTIAL_BLOB "Unknown3"); often a UTF-16LE password.</summary>
        public string Secret { get; init; } = string.Empty;

        /// <summary>LastWritten as UTC, or null when unset (FILETIME 0).</summary>
        public DateTime? LastWritten =>
            LastWrittenFileTime == 0 ? null : DateTime.FromFileTimeUtc((long)LastWrittenFileTime);
    }

    /// <summary>
    /// Extracts the inner DPAPI_BLOB from a raw credential file (CredentialFile: Version(4) Size(4)
    /// Unknown(4) Data[Size]).
    /// </summary>
    public static byte[] ExtractDpapiBlob(byte[] credentialFile)
    {
        uint size = BinaryPrimitives.ReadUInt32LittleEndian(credentialFile.AsSpan(4, 4));
        return credentialFile[12..(12 + (int)size)];
    }

    /// <summary>
    /// Parses a decrypted CREDENTIAL_BLOB (the cleartext of the credential file's DPAPI_BLOB).
    /// </summary>
    public static Credential ParseCredentialBlob(byte[] cleartext)
    {
        int p = 0;
        uint U32() { uint v = BinaryPrimitives.ReadUInt32LittleEndian(cleartext.AsSpan(p, 4)); p += 4; return v; }
        ulong U64() { ulong v = BinaryPrimitives.ReadUInt64LittleEndian(cleartext.AsSpan(p, 8)); p += 8; return v; }
        string Str() { int n = (int)U32(); string s = Encoding.Unicode.GetString(cleartext, p, n); p += n; return s; }

        uint flags = U32();
        U32();               // Size
        U32();               // Unknown0
        uint type = U32();
        U32();               // Flags2
        ulong lastWritten = U64();
        U32();               // Unknown2
        uint persist = U32();
        uint attrCount = U32();
        U64();               // Unknown3 (reserved)

        string target = Str();
        string targetAlias = Str();
        string description = Str();
        Str();               // Unknown (unused blob)
        string username = Str();
        string secret = Str(); // CREDENTIAL_BLOB "Unknown3" — the secret

        return new Credential
        {
            Flags = flags, Type = type, Persist = persist, AttributeCount = attrCount,
            LastWrittenFileTime = lastWritten, Target = target, TargetAlias = targetAlias,
            Description = description, Username = username, Secret = secret
        };
    }
}

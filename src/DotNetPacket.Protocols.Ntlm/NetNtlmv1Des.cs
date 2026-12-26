using System.Security.Cryptography;

namespace DotNetPacket.Protocols.Ntlm;

/// <summary>
/// Single-DES ECB block primitive for the NetNTLMv1 response computation. <see cref="NtlmCrypto"/>
/// already ships the 7-&gt;8 byte key expansion (<c>ExpandDesKey</c>) and the NTLMv2 crypto, but its
/// own single-block DES encrypt is <c>private</c>; this small public helper exposes exactly that
/// primitive so <see cref="NetNtlmv1"/> can drive the three DES blocks of impacket's
/// <c>ntlm.ntlmssp_DES_encrypt</c> without re-implementing DES.
/// </summary>
public static class NetNtlmv1Des
{
    /// <summary>
    /// DES-ECB encrypt one 8-byte block with an already-expanded 8-byte DES key (parity bit in the LSB,
    /// as produced by <see cref="NtlmCrypto.ExpandDesKey"/>). Mirror of impacket's <c>ntlm.__DES_block</c>
    /// cipher step.
    /// </summary>
    public static byte[] DesEncryptBlock(byte[] key8, byte[] block8)
    {
        if (key8.Length != 8)
        {
            throw new ArgumentException("DES key must be 8 bytes.", nameof(key8));
        }

        if (block8.Length != 8)
        {
            throw new ArgumentException("DES block must be 8 bytes.", nameof(block8));
        }

        using var des = DES.Create();
        des.Mode = CipherMode.ECB;
        des.Padding = PaddingMode.None;
        des.Key = key8;
        using ICryptoTransform e = des.CreateEncryptor();
        return e.TransformFinalBlock(block8, 0, 8);
    }
}

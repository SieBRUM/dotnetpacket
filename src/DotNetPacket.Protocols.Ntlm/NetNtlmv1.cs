using System.Security.Cryptography;

namespace DotNetPacket.Protocols.Ntlm;

/// <summary>
/// Computes the NetNTLMv1 challenge/response (the 24-byte LMv1 and NTLMv1 responses) and formats the
/// <c>user::domain:LMresp:NTresp:serverChallenge</c> hashcat/john line (hashcat mode 5500) for offline
/// cracking. Port of impacket's <c>ntlm.computeResponseNTLMv1</c> / <c>ntlm.get_ntlmv1_response</c>
/// (the <c>ntlm.ntlmssp_DES_encrypt</c> three-block DES), with the NTLMv1-with-ESS ("NTLM2 session
/// response") variant; the line shape mirrors impacket's <c>smbserver.outputToJohnFormat</c> NTLMv1 branch.
/// </summary>
/// <remarks>
/// Both response bytes derive from the 16-byte hash via the 21-byte DES key schedule: the hash is
/// right-padded with zeros to 21 bytes, split into three 7-byte chunks, each expanded to an 8-byte DES
/// key and used to DES-encrypt the 8-byte challenge (24 bytes total). This is compute/format-only and
/// takes hashes rather than a cleartext password (impacket's <c>-hashes</c> / pass-the-hash path).
/// </remarks>
public static class NetNtlmv1
{
    /// <summary>The two 24-byte NetNTLMv1 responses.</summary>
    public readonly record struct NetNtlmv1Response(byte[] NtResponse, byte[] LmResponse);

    /// <summary>
    /// Computes the NTLMv1 NT and LM responses from a 16-byte NT hash (and optional 16-byte LM hash),
    /// an 8-byte <paramref name="serverChallenge"/>, and an optional 8-byte <paramref name="clientChallenge"/>.
    /// When <paramref name="clientChallenge"/> is supplied the NTLMv1-with-ESS ("NTLM2 session response")
    /// path is used: the NT response is DES over <c>MD5(serverChallenge || clientChallenge)[:8]</c> and the
    /// LM response is <c>clientChallenge || 16 zero bytes</c> (impacket <c>NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY</c>).
    /// Otherwise the plain NTLMv1 path is used (NT response over the NT hash, LM response over the LM hash).
    /// If <paramref name="lmHash"/> is null on the plain path the NT hash is reused for the LM response
    /// (the common pass-the-hash convention when only the NT hash is known).
    /// </summary>
    public static NetNtlmv1Response Compute(
        byte[] ntHash,
        byte[]? lmHash,
        byte[] serverChallenge,
        byte[]? clientChallenge = null)
    {
        if (ntHash is null || ntHash.Length != 16)
        {
            throw new ArgumentException("NT hash must be 16 bytes.", nameof(ntHash));
        }

        if (serverChallenge is null || serverChallenge.Length != 8)
        {
            throw new ArgumentException("Server challenge must be 8 bytes.", nameof(serverChallenge));
        }

        if (lmHash is not null && lmHash.Length != 16)
        {
            throw new ArgumentException("LM hash must be 16 bytes.", nameof(lmHash));
        }

        if (clientChallenge is not null)
        {
            if (clientChallenge.Length != 8)
            {
                throw new ArgumentException("Client challenge must be 8 bytes.", nameof(clientChallenge));
            }

            // ESS / NTLM2 session response: NT response = DES over MD5(serverChallenge || clientChallenge)[:8].
            byte[] md5 = MD5.HashData(Concat(serverChallenge, clientChallenge));
            byte[] ntResponse = NtlmsspDesEncrypt(ntHash, md5[..8]);

            // LM response = clientChallenge || 16 zero bytes (24 bytes total).
            var lmResponse = new byte[24];
            Array.Copy(clientChallenge, 0, lmResponse, 0, 8);

            return new NetNtlmv1Response(ntResponse, lmResponse);
        }
        else
        {
            byte[] ntResponse = NtlmsspDesEncrypt(ntHash, serverChallenge);
            byte[] lmResponse = NtlmsspDesEncrypt(lmHash ?? ntHash, serverChallenge);
            return new NetNtlmv1Response(ntResponse, lmResponse);
        }
    }

    /// <summary>
    /// Computes the responses and formats the hashcat/john NetNTLMv1 line
    /// <c>user::domain:LMresp:NTresp:serverChallenge</c> (all hex, lowercase). See <see cref="Compute"/>
    /// for the ESS vs plain path selection.
    /// </summary>
    public static string Format(
        string user,
        string domain,
        byte[] serverChallenge,
        byte[] ntHash,
        byte[]? lmHash = null,
        byte[]? clientChallenge = null)
        => Format(user, domain, serverChallenge, Compute(ntHash, lmHash, serverChallenge, clientChallenge));

    /// <summary>
    /// Formats the hashcat/john NetNTLMv1 line for already-computed responses:
    /// <c>user::domain:LMresp:NTresp:serverChallenge</c> (hashcat mode 5500).
    /// </summary>
    public static string Format(string user, string domain, byte[] serverChallenge, NetNtlmv1Response response)
        => $"{user}::{domain}:{Hex(response.LmResponse)}:{Hex(response.NtResponse)}:{Hex(serverChallenge)}";

    /// <summary>
    /// impacket's <c>ntlm.ntlmssp_DES_encrypt</c>: expand the 16-byte key to the 21-byte DES key schedule
    /// (zero-padded), split into three 7-byte chunks, and DES-encrypt the 8-byte <paramref name="challenge8"/>
    /// under each — yielding the 24-byte response.
    /// </summary>
    public static byte[] NtlmsspDesEncrypt(byte[] key, byte[] challenge8)
    {
        var k21 = new byte[21];
        Array.Copy(key, 0, k21, 0, Math.Min(key.Length, 21));

        byte[] b1 = NetNtlmv1Des.DesEncryptBlock(NtlmCrypto.ExpandDesKey(k21[0..7]), challenge8);
        byte[] b2 = NetNtlmv1Des.DesEncryptBlock(NtlmCrypto.ExpandDesKey(k21[7..14]), challenge8);
        byte[] b3 = NetNtlmv1Des.DesEncryptBlock(NtlmCrypto.ExpandDesKey(k21[14..21]), challenge8);

        var result = new byte[24];
        Array.Copy(b1, 0, result, 0, 8);
        Array.Copy(b2, 0, result, 8, 8);
        Array.Copy(b3, 0, result, 16, 8);
        return result;
    }

    private static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    private static byte[] Concat(byte[] left, byte[] right)
    {
        var result = new byte[left.Length + right.Length];
        Array.Copy(left, 0, result, 0, left.Length);
        Array.Copy(right, 0, result, left.Length, right.Length);
        return result;
    }
}

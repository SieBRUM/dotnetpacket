using System.Buffers.Binary;
using DotNetPacket.Protocols.Ntlm;

namespace DotNetPacket.Protocols.Ldap;

/// <summary>
/// NTLM SASL sign-and-seal for a GSS-SPNEGO (NTLMSSP) bound LDAP connection — the
/// confidentiality layer a modern Windows LDAP client (and impacket, with its default
/// <c>signing=True</c>) applies to every PDU after the bind, rather than sending the
/// password and queries over cleartext 389.
/// </summary>
/// <remarks>
/// Port of impacket's <c>impacket.spnego.SPNEGOCipher</c> for the extended-session-security
/// + key-exchange case (the shape a Windows GSS-SPNEGO NTLM bind negotiates):
/// <list type="bullet">
/// <item>directional signing/sealing keys are derived from the exported session key
/// (MS-NLMP 3.4.5.2 / 3.4.5.3), with a continuous per-direction RC4 handle;</item>
/// <item>the 8-byte HMAC-MD5 checksum is itself RC4-sealed by the sending handle
/// (MS-NLMP 3.4.4.2, key-exchange variant);</item>
/// <item>the SPNEGO mechListMIC is produced by <see cref="SignMechListMic"/> at sequence 0
/// and then the sealing handles are reset (impacket's <c>sign(..., reset_cipher=True)</c>),
/// so the first wrapped PDU rides a fresh keystream at sequence 1.</item>
/// </list>
/// Wire framing is applied by <see cref="LdapConnection"/>: a 4-byte big-endian length then,
/// per impacket, the 16-byte signature followed by the sealed payload.
/// </remarks>
public sealed class NtlmLdapSealer : ILdapSealer
{
    private const int SignatureSize = 16;

    private readonly byte[] _clientSigningKey;
    private readonly byte[] _serverSigningKey;
    private readonly byte[] _clientSealingKey;
    private readonly byte[] _serverSealingKey;
    private Rc4State _clientHandle;
    private Rc4State _serverHandle;
    private uint _sequence;

    /// <summary>Builds the sealer from the NTLM exported session key negotiated during the bind.</summary>
    public NtlmLdapSealer(byte[] exportedSessionKey)
    {
        _clientSigningKey = NtlmCrypto.SignKey(exportedSessionKey, clientToServer: true);
        _serverSigningKey = NtlmCrypto.SignKey(exportedSessionKey, clientToServer: false);
        _clientSealingKey = NtlmCrypto.SealKey(exportedSessionKey, clientToServer: true);
        _serverSealingKey = NtlmCrypto.SealKey(exportedSessionKey, clientToServer: false);
        _clientHandle = new Rc4State(_clientSealingKey);
        _serverHandle = new Rc4State(_serverSealingKey);
    }

    /// <summary>
    /// Signs the SPNEGO mechanism list (the <c>mechListMIC</c> carried in the final SASL bind
    /// token) at sequence 0, then resets both sealing handles and advances the shared sequence to 1 —
    /// impacket's <c>SPNEGOCipher.sign(mechListDer, 0, reset_cipher=True)</c>. The returned 16-byte
    /// signature is the mechListMIC; call this once, before any <see cref="Wrap"/>.
    /// </summary>
    public byte[] SignMechListMic(byte[] mechListDer)
    {
        byte[] signature = Mac(_clientSigningKey, _clientHandle, 0, mechListDer);
        _clientHandle = new Rc4State(_clientSealingKey);
        _serverHandle = new Rc4State(_serverSealingKey);
        _sequence = 1;
        return signature;
    }

    /// <summary>
    /// Seals one outgoing LDAPMessage: RC4-encrypts the body, then MACs it, and returns
    /// <c>signature(16) || sealedBody</c> (impacket's <c>SPNEGOCipher.encrypt</c> layout). Advances
    /// the shared sequence number.
    /// </summary>
    public byte[] Wrap(byte[] ldapMessage)
    {
        // Order matters: the body advances the same handle that then seals the checksum.
        byte[] sealedBody = _clientHandle.Process(ldapMessage);
        byte[] signature = Mac(_clientSigningKey, _clientHandle, _sequence, ldapMessage);
        _sequence++;

        var output = new byte[signature.Length + sealedBody.Length];
        Buffer.BlockCopy(signature, 0, output, 0, signature.Length);
        Buffer.BlockCopy(sealedBody, 0, output, signature.Length, sealedBody.Length);
        return output;
    }

    /// <summary>
    /// Unseals one incoming token: skips the 16-byte signature, RC4-decrypts the body with the
    /// server handle, and advances that handle by the 8 bytes the (discarded) MAC checksum consumes,
    /// keeping the server keystream in step — exactly what impacket's <c>SPNEGOCipher.decrypt</c> does
    /// (it recomputes but ignores the server signature).
    /// </summary>
    public byte[] Unwrap(byte[] token)
    {
        byte[] body = token.Length > SignatureSize ? token[SignatureSize..] : Array.Empty<byte>();
        byte[] plain = _serverHandle.Process(body);
        _serverHandle.Process(new byte[8]); // the MAC's checksum RC4 step (signature discarded)
        return plain;
    }

    // MS-NLMP 3.4.4.2 MAC, extended-session-security + key-exchange variant:
    //   checksum = RC4(sealingHandle, HMAC_MD5(signingKey, seqnum || message)[:8])
    //   signature = version(1) || checksum(8) || seqnum(4)
    private static byte[] Mac(byte[] signingKey, Rc4State handle, uint sequence, byte[] message)
    {
        var seqMessage = new byte[4 + message.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(seqMessage, sequence);
        Buffer.BlockCopy(message, 0, seqMessage, 4, message.Length);

        byte[] hmac8 = NtlmCrypto.HmacMd5(signingKey, seqMessage)[..8];
        byte[] encryptedChecksum = handle.Process(hmac8);

        var signature = new byte[SignatureSize];
        signature[0] = 0x01; // Version = 0x00000001 (little-endian)
        Buffer.BlockCopy(encryptedChecksum, 0, signature, 4, 8);
        BinaryPrimitives.WriteUInt32LittleEndian(signature.AsSpan(12), sequence);
        return signature;
    }
}

using System;
using System.Buffers.Binary;
using DotNetPacket.Protocols.Ldap;
using DotNetPacket.Protocols.Ntlm;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Tests for <see cref="NtlmLdapSealer"/> — the NTLM SASL sign-and-seal layer of a GSS-SPNEGO LDAP
/// bind (impacket <c>spnego.SPNEGOCipher</c>, extended-session-security + key-exchange). Validates the
/// <c>signature(16) || sealedBody</c> wrap layout, the HMAC-MD5 checksum sealed by the client handle,
/// the mechListMIC reset-and-advance behaviour, and keystream-synced unwrap, all against the same
/// <c>NtlmCrypto</c> primitives the production path derives its keys from.
/// </summary>
public class NtlmLdapSealerTests
{
    private static readonly byte[] SessionKey =
        Convert.FromHexString("0123456789abcdef0123456789abcdef");

    [Fact]
    public void Wrap_LaysOutSignatureThenSealedBody_SealedWithClientKey()
    {
        var sealer = new NtlmLdapSealer(SessionKey);
        byte[] plaintext = System.Text.Encoding.ASCII.GetBytes("LDAPMessage body to seal");

        byte[] wrapped = sealer.Wrap(plaintext);

        // Layout: 16-byte signature, then the RC4-sealed body (same length as the plaintext).
        Assert.Equal(16 + plaintext.Length, wrapped.Length);
        Assert.Equal(0x01, wrapped[0]);                                        // Version = 1
        Assert.Equal(0u, BinaryPrimitives.ReadUInt32LittleEndian(wrapped.AsSpan(12))); // SeqNum = 0 (no mechListMIC)

        // The body is sealed with the client sealing key (fresh keystream, since no mechListMIC was signed).
        var clientSeal = new Rc4State(NtlmCrypto.SealKey(SessionKey, clientToServer: true));
        byte[] decrypted = clientSeal.Process(wrapped[16..]);
        Assert.Equal(plaintext, decrypted);

        // The checksum is HMAC-MD5(clientSignKey, seq0 || plaintext)[:8] then RC4'd by the SAME handle,
        // continuing the keystream after the body (impacket MAC, key-exchange variant).
        byte[] seqMsg = new byte[4 + plaintext.Length];
        plaintext.CopyTo(seqMsg, 4); // seq 0 little-endian already zero
        byte[] expectedChecksum =
            clientSeal.Process(NtlmCrypto.HmacMd5(NtlmCrypto.SignKey(SessionKey, clientToServer: true), seqMsg)[..8]);
        Assert.Equal(expectedChecksum, wrapped[4..12]);
    }

    [Fact]
    public void SignMechListMic_SignsAtSequenceZero_ThenArmsWrapAtSequenceOne()
    {
        var sealer = new NtlmLdapSealer(SessionKey);

        byte[] mic = sealer.SignMechListMic(Spnego.NtlmMechListDer);
        Assert.Equal(16, mic.Length);
        Assert.Equal(0x01, mic[0]);
        Assert.Equal(0u, BinaryPrimitives.ReadUInt32LittleEndian(mic.AsSpan(12))); // mechListMIC is sequence 0

        // After the mechListMIC the sealing handle is reset and the sequence advances to 1, so the first
        // wrapped PDU carries SeqNum 1 and its body rides a FRESH client keystream.
        byte[] plaintext = System.Text.Encoding.ASCII.GetBytes("first post-bind PDU");
        byte[] wrapped = sealer.Wrap(plaintext);
        Assert.Equal(1u, BinaryPrimitives.ReadUInt32LittleEndian(wrapped.AsSpan(12)));

        var freshClientSeal = new Rc4State(NtlmCrypto.SealKey(SessionKey, clientToServer: true));
        Assert.Equal(plaintext, freshClientSeal.Process(wrapped[16..]));
    }

    [Fact]
    public void Unwrap_DecryptsServerBody_AndStaysKeystreamSyncedAcrossMessages()
    {
        var sealer = new NtlmLdapSealer(SessionKey);

        // Build the server side by hand the way impacket's peer would: seal the body with the server
        // handle, then advance it by the 8 bytes the MAC checksum consumes.
        var serverSeal = new Rc4State(NtlmCrypto.SealKey(SessionKey, clientToServer: false));
        byte[] msg1 = System.Text.Encoding.ASCII.GetBytes("server response one");
        byte[] msg2 = System.Text.Encoding.ASCII.GetBytes("server response number two");

        byte[] token1 = ServerSeal(serverSeal, msg1);
        byte[] token2 = ServerSeal(serverSeal, msg2);

        Assert.Equal(msg1, sealer.Unwrap(token1));
        Assert.Equal(msg2, sealer.Unwrap(token2)); // only correct if the +8 checksum advance kept the keystream in step
    }

    // Mirrors the server side of impacket's SPNEGOCipher: 16-byte (dummy) signature || RC4-sealed body,
    // and the server handle is advanced by the checksum's 8 bytes just as the real MAC would.
    private static byte[] ServerSeal(Rc4State serverSeal, byte[] plaintext)
    {
        byte[] body = serverSeal.Process(plaintext);
        serverSeal.Process(new byte[8]); // MAC checksum RC4 step
        var token = new byte[16 + body.Length];
        token[0] = 0x01;
        body.CopyTo(token, 16);
        return token;
    }
}

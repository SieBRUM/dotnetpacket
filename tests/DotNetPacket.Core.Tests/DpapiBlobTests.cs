using System;
using System.Text;
using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer test for <see cref="DpapiBlob"/>. The blob was synthesized with impacket's own
/// <c>DPAPI_BLOB</c> primitives (AES-256 + SHA-512) and verified to round-trip through stock
/// impacket's <c>DPAPI_BLOB.decrypt</c> to the same cleartext, so this asserts byte-for-byte parity
/// without a Windows artifact.
/// </summary>
public class DpapiBlobTests
{
    private static readonly byte[] MasterKey = Convert.FromHexString(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");

    private static readonly byte[] Blob = Convert.FromHexString(
        "0100000000000000000000000000000000000000010000001111111111111111111111111111111100000000" +
        "000000001066000000010000100000000f0e0d0c0b0a09080706050403020100000000000e8000000002000010" +
        "0000000000000000000000000000000000000020000000" +
        "4108ffe025faa20667a3f284f62080ea9b49da55993d6a165f2a4b762df94716" +
        "40000000" +
        "b0d2287d649a0ae6b417d8ac1a78558ac0ca315ed37d1dc9d6202d0422ce742a" +
        "d033248f420b917041e965aee731956a773f52e2a0fa3e3044773409af392af3");

    [Fact]
    public void Decrypt_Aes256Sha512_MatchesImpacketPlaintext()
    {
        byte[]? clear = DpapiBlob.Decrypt(Blob, MasterKey);
        Assert.NotNull(clear);
        Assert.Equal("the-credential-secret-123", Encoding.ASCII.GetString(clear!));
    }

    [Fact]
    public void Decrypt_WrongMasterKey_ReturnsNull()
    {
        byte[] wrong = new byte[64];
        Assert.Null(DpapiBlob.Decrypt(Blob, wrong));
    }
}

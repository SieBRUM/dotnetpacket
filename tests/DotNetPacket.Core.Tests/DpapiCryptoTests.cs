using System;
using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="DpapiCrypto"/>, the offline DPAPI user-masterkey crypto.
/// Expected values were produced by impacket's own <c>dpapi</c> primitives: the user-key derivation
/// from a sample SID+password, and a self-consistent masterkey blob that stock impacket's
/// <c>MasterKey.decrypt</c> round-trips to the same 64-byte key. No Windows artifacts needed.
/// </summary>
public class DpapiCryptoTests
{
    private const string Sid = "S-1-5-21-111111111-222222222-333333333-1001";
    private const string Password = "Sup3rSecret!";

    [Fact]
    public void DeriveKeysFromUser_Sha1Key_MatchesImpacket()
    {
        (byte[] sha1Key, _, _) = DpapiCrypto.DeriveKeysFromUser(Sid, Password);
        Assert.Equal("3ef3461a230e17f10ff30b5e8143f2b1b5bc3ff3", Convert.ToHexString(sha1Key).ToLowerInvariant());
    }

    [Fact]
    public void DecryptMasterKey_Aes256Sha512_MatchesImpacket()
    {
        // userKey = DeriveKeysFromUser(Sid, Password)[0]; blob synthesized + verified via impacket.
        byte[] userKey = Convert.FromHexString("3ef3461a230e17f10ff30b5e8143f2b1b5bc3ff3");
        byte[] mkBlob = Convert.FromHexString(
            "0200000000112233445566778899aabbccddeeff401f00000e800000106600009a82afee754ac1b84c" +
            "eef5394d3dcce4369cf36407faa73b0641464666d3c9891bad37244274c2345a846b6f91692b1ef1152" +
            "15968d879d03715c3d88db45aef2c4c5f1fdc6d759b92d9470ba9f193c50ff8c27741ec92b3b44088dd" +
            "cf90e8a92ed084965e2fded4e95cba31b2c1a67541f8b8e4fb721fdc6736cfad888719a541f20df4b9c" +
            "6cd108db786c34aadf31f");

        byte[]? decrypted = DpapiCrypto.DecryptMasterKey(mkBlob, userKey);
        Assert.NotNull(decrypted);
        Assert.Equal(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
            Convert.ToHexString(decrypted!).ToLowerInvariant());
    }

    [Fact]
    public void DecryptMasterKey_WrongKey_ReturnsNull()
    {
        byte[] wrongKey = new byte[20]; // all-zero pre-key: HMAC check must fail
        byte[] mkBlob = Convert.FromHexString(
            "0200000000112233445566778899aabbccddeeff401f00000e800000106600009a82afee754ac1b84c" +
            "eef5394d3dcce4369cf36407faa73b0641464666d3c9891bad37244274c2345a846b6f91692b1ef1152" +
            "15968d879d03715c3d88db45aef2c4c5f1fdc6d759b92d9470ba9f193c50ff8c27741ec92b3b44088dd" +
            "cf90e8a92ed084965e2fded4e95cba31b2c1a67541f8b8e4fb721fdc6736cfad888719a541f20df4b9c" +
            "6cd108db786c34aadf31f");

        Assert.Null(DpapiCrypto.DecryptMasterKey(mkBlob, wrongKey));
    }
}

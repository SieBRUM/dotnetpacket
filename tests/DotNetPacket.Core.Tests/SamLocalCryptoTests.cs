using System;
using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="SamLocalCrypto"/>, the secretsdump.py LOCAL SAM-hash
/// decryption crypto. Every expected value was produced by impacket's own primitives
/// (<c>CryptoCommon</c> / <c>SAMHashes</c>) on crafted inputs, so these assert byte-for-byte
/// parity with stock impacket without needing a Windows hive.
/// </summary>
public class SamLocalCryptoTests
{
    [Fact]
    public void BootKeyDescramble_MatchesImpacketPermutation()
    {
        byte[] scrambled = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        byte[] boot = SamLocalCrypto.DescrambleBootKey(scrambled);
        Assert.Equal("080504020b090d030006010c0e0a0f07", Convert.ToHexString(boot).ToLowerInvariant());
    }

    [Fact]
    public void HashedBootKey_Rc4Scheme_MatchesImpacket()
    {
        byte[] bootKey = Convert.FromHexString("0123456789abcdef0123456789abcdef");
        byte[] salt = Convert.FromHexString("aabbccddeeff00112233445566778899");
        byte[] key = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        byte[] checkSum = Convert.FromHexString("101112131415161718191a1b1c1d1e1f");

        // DOMAIN_ACCOUNT_F: 104 fixed bytes, then Key0 = rev(01) len(4) salt(16) key(16) checksum(16) reserved(8).
        byte[] f = BuildF(0x01, salt: salt, keyOrData: key, checkSum: checkSum, reserved: new byte[8]);
        byte[] hbk = SamLocalCrypto.HashedBootKey(f, bootKey);

        Assert.Equal("70d63b1ad6a65676aacb1a3f9e73052200973dcba449bc4058c4c16766c1b191",
            Convert.ToHexString(hbk).ToLowerInvariant());
    }

    [Fact]
    public void HashedBootKey_AesScheme_MatchesImpacket()
    {
        byte[] bootKey = Convert.FromHexString("00112233445566778899aabbccddeeff");
        byte[] salt = Convert.FromHexString("0a0b0c0d0e0f00010203040506070809");
        byte[] data = Convert.FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

        byte[] f = BuildFAes(salt, data);
        byte[] hbk = SamLocalCrypto.HashedBootKey(f, bootKey);

        Assert.Equal("88375ff60cc8bdd109aa32bce0a04be0451257c53eb907f8ca0f0fb92aef1dde",
            Convert.ToHexString(hbk).ToLowerInvariant());
    }

    [Fact]
    public void DecryptHash_LegacyRc4_MatchesImpacket()
    {
        byte[] hbk = Convert.FromHexString("70d63b1ad6a65676aacb1a3f9e73052200973dcba449bc4058c4c16766c1b191");
        byte[] encHash = Convert.FromHexString("00112233445566778899aabbccddeeff");
        byte[] nt = SamLocalCrypto.DecryptHash(1001, encHash, SamLocalCrypto.NtPassword, hbk, salt: null);
        Assert.Equal("79fcaa32446fe48bb39897c21313f0e7", Convert.ToHexString(nt).ToLowerInvariant());
    }

    [Fact]
    public void DecryptHash_NewStyleAes_MatchesImpacket()
    {
        byte[] hbk = Convert.FromHexString("fedcba9876543210fedcba9876543210");
        byte[] salt = Convert.FromHexString("11111111222222223333333344444444");
        byte[] encHash = Convert.FromHexString("55555555666666667777777788888888");
        byte[] nt = SamLocalCrypto.DecryptHash(1001, encHash, SamLocalCrypto.NtPassword, hbk, salt: salt);
        Assert.Equal("ba29d10121a5f07ee5b87b7b5e777d5d", Convert.ToHexString(nt).ToLowerInvariant());
    }

    [Fact]
    public void DeriveKey_Rid1001_MatchesImpacket()
    {
        (byte[] key1, byte[] key2) = DrsCrypto.DeriveKey(1001);
        Assert.Equal("e880c0000e480c00", Convert.ToHexString(key1).ToLowerInvariant());
        Assert.Equal("007440600006a406", Convert.ToHexString(key2).ToLowerInvariant());
    }

    private static byte[] BuildF(byte revision, byte[] salt, byte[] keyOrData, byte[] checkSum, byte[] reserved)
    {
        var key0 = new byte[64];
        key0[0] = revision; // Revision (low byte)
        // Length at [4..8] left zero.
        Array.Copy(salt, 0, key0, 8, 16);
        Array.Copy(keyOrData, 0, key0, 24, 16);
        Array.Copy(checkSum, 0, key0, 40, 16);
        Array.Copy(reserved, 0, key0, 56, 8);
        var f = new byte[104 + key0.Length];
        Array.Copy(key0, 0, f, 104, key0.Length);
        return f;
    }

    private static byte[] BuildFAes(byte[] salt, byte[] data)
    {
        // Key0 = rev(02) len(4) checksumlen(4) datalen(4) salt(16) data(:).
        var key0 = new byte[32 + data.Length];
        key0[0] = 0x02;
        key0[12] = (byte)(data.Length & 0xff);
        key0[13] = (byte)((data.Length >> 8) & 0xff);
        key0[14] = (byte)((data.Length >> 16) & 0xff);
        key0[15] = (byte)((data.Length >> 24) & 0xff);
        Array.Copy(salt, 0, key0, 16, 16);
        Array.Copy(data, 0, key0, 32, data.Length);
        var f = new byte[104 + key0.Length];
        Array.Copy(key0, 0, f, 104, key0.Length);
        return f;
    }
}

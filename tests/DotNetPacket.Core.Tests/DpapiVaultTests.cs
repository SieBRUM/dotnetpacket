using System;
using System.Text;
using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="DpapiVault"/> (impacket <c>dpapi.py</c> <c>vpol</c>/<c>vcrd</c>
/// modes). The VAULT_VPOL and VAULT_VCRD artifacts were synthesized with impacket's own primitives
/// (VAULT_VPOL_KEYS / BCRYPT_KEY_WRAP / DPAPI_BLOB / VAULT_VCRD / VAULT_ATTRIBUTE) and verified to
/// round-trip through stock impacket 0.13.1 — both the API (<c>VAULT_VPOL</c> + <c>Blob.decrypt</c>
/// + <c>VAULT_VPOL_KEYS</c>, and <c>VAULT_VCRD</c> attribute AES-CBC decrypt) and the stock CLI
/// (<c>dpapi.py vault -vpol/-vcrd</c>) reproduce the known keys/cleartext below — so these assert
/// byte-for-byte parity with impacket without a Windows-captured artifact.
/// </summary>
public class DpapiVaultTests
{
    // 64-byte decrypted DPAPI master key (bytes 0x01..0x40).
    private static readonly byte[] MasterKey = Convert.FromHexString(
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40");

    // The two vault keys stored in the VPOL policy.
    private static readonly byte[] ExpectedAes128 = Convert.FromHexString(
        "000102030405060708090a0b0c0d0e0f");
    private static readonly byte[] ExpectedAes256 = Convert.FromHexString(
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f");

    // VAULT_VPOL file (header + embedded AES-256/SHA-512 DPAPI_BLOB).
    private static readonly byte[] VpolFile = Convert.FromHexString(
        "01000000000000000000000000000000000000000800000070006f006c0000000000000000000000000000009201000000000000000000000000000000000000000000000000000000000000000000006e01000001000000000000000000000000000000000000000100000000000000000000000000000000000000000000000a000000760070006f006c000000106600000001000020000000404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f20000000707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f0e8000000002000020000000707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f70000000f7a0cd5b9771d91e4593daf3b2b2e76e7a010e18adcf6cabd387ae7278c9adc6bbaf118ce9d072f09165eb9ed054fadab319ebf99d772a61618ada7496c6e57d79f20ee5e2d2155b5f5f992d143787e13e01caf0c7a8a5b33b05d057cac97f27f28a7db3f6b252f5837245aa743347a940000000539f005ada74cca27ca2336bd88e64d859ef7ff960403954780da11ce6ae93799ca40ac8aca82ad2bd38f3ffa888aef0dca5f6eafba94fc712b7ecbc761f8a60");

    // VAULT_VCRD file: one attribute whose data is the known cleartext AES-256-CBC encrypted
    // under ExpectedAes256 with the IV below.
    private static readonly byte[] VcrdFile = Convert.FromHexString(
        "00000000000000000000000000000000000000000000000000000000000000000000000016000000540065007300740053006300680065006d00610000000c000000010000004e0000000000000001000000000000000000000000000000000000000000250000000110000000a0a1a2a3a4a5a6a7a8a9aaabacadaeafaf31ec1a14bdff7a684d268484435b04");

    private static readonly byte[] ExpectedVcrdIv = Convert.FromHexString(
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");

    // "TopSecretPwd!!!\0" — the 16-byte (block-aligned) attribute cleartext.
    private const string ExpectedSecret = "TopSecretPwd!!!\0";

    [Fact]
    public void DecryptVpol_RecoversBothVaultKeys()
    {
        DpapiVault.VaultKeys keys = DpapiVault.DecryptVpol(VpolFile, MasterKey);

        Assert.Equal(ExpectedAes128, keys.Aes128);
        Assert.Equal(ExpectedAes256, keys.Aes256);
    }

    [Fact]
    public void ParseVcrd_ReadsSchemaAndAttribute()
    {
        DpapiVault.Vcrd vcrd = DpapiVault.ParseVcrd(VcrdFile);

        Assert.Equal("TestSchema", vcrd.FriendlyName);
        Assert.Single(vcrd.Attributes);

        DpapiVault.VaultAttribute attr = vcrd.Attributes[0];
        Assert.True(attr.Extended);
        Assert.True(attr.HasIv);
        Assert.Equal(ExpectedVcrdIv, attr.Iv);
        Assert.Equal(16, attr.Data.Length); // one AES block
    }

    [Fact]
    public void DecryptAttribute_WithVaultKey_RecoversCleartext()
    {
        DpapiVault.VaultKeys keys = DpapiVault.DecryptVpol(VpolFile, MasterKey);
        DpapiVault.Vcrd vcrd = DpapiVault.ParseVcrd(VcrdFile);

        byte[] clear = DpapiVault.DecryptAttribute(vcrd.Attributes[0], keys.Aes256);

        Assert.Equal(ExpectedSecret, Encoding.ASCII.GetString(clear));
    }

    [Fact]
    public void DecryptVpol_WrongMasterKey_Throws()
    {
        byte[] wrong = new byte[64];
        Array.Fill(wrong, (byte)0xAB);
        Assert.ThrowsAny<Exception>(() => DpapiVault.DecryptVpol(VpolFile, wrong));
    }
}

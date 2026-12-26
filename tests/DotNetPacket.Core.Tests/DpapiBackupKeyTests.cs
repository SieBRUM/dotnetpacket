using System;
using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="DpapiBackupKey"/>. Every vector was synthesized with impacket's
/// own <c>PREFERRED_BACKUP_KEY</c> / <c>P_BACKUP_KEY</c> / <c>PVK_FILE_HDR</c> / <c>PRIVATE_KEY_BLOB</c>
/// / <c>DPAPI_DOMAIN_RSA_MASTER_KEY</c> primitives around a deterministic 1024-bit lab RSA key and
/// verified to round-trip through stock impacket (<c>privatekeyblob_to_pkcs1</c> + the backupkeys
/// <c>.pvk</c>-emit and PKCS#1 domain-masterkey-decrypt branches of <c>examples/dpapi.py</c>), so this
/// asserts byte-for-byte parity with no Windows artifact. Lab/sample values only.
/// </summary>
public class DpapiBackupKeyTests
{
    // G$BCKUPKEY_{guid} preferred (version 2) LSA secret.
    private static readonly byte[] PreferredSecret = Convert.FromHexString(
        "0200000054020000100000000702000000a400005253413200040000010001005daf80c05fb8b953d3ed78301a49f6e2f587238023546d4eccc059a20bd5262e4d6c3416e77857d767324fbef7549db1ba2fc58715f136c8b367fec02b93114480fc220119b79d8ad588354de8a5d12734d3e43b610a96873427243f8d1a9a1c03c6b4e227eb674cfa374c71d7aca46708377b9d9a2c3f43ecbd5b4e6b44c3cfd502fa514c867bf0bd4a34308ce457b1d4a761a2965a4408b17921b18d35da82139430be03fdc17b09546f8a6cd805bb0d7957d5e6e2f69aec9c17fe7cf94cda696ec6f74392f35d4bfeae22b6e5044a67ff85ec5513d01db113d421c9b23710756149ba99648282f871b23798ae8750ac66ba35172a759343349376e169a4f391cbb163dfbfdd623ea4be55320009df571c4d09f040cb424d83f77472244e8c9765e63e8738c6933f76ed96a6db1d9c186b63ef463554f747c27b33878b1aac914c9f66a4132f6cf9e576a4be9616fa64232954faae1c56506783bd14b6dda9d5b3e0dd7d1eaebbc362b43e7b5ab2d5971f313250226de7a1291b17aacd5de241e9fb832cca64c4fb2c40cde117f12af347a173c63256c2c4a177dfb71947b1b4e219ca8d51dc28863e913da1335a91acc6dbaaf9336818bf0e85b91bae44379146df5f63b3b2830e767d9f323997197c7b2411aa269afa62afc343042850c424cf67be7da005c5c8312ecb9f9e45a7efd06c7d6eaf9186a6c4e7d93d8bfcfbd1e9dbfc6873508e4dedd33e09accc41e0f21e1466461086f511e0185c5520d39fc53d48dae5b034d97813ec0ac115e96ba8c4387fc47e7b577ef3e43b264714b5acb8cae8d0d642e7b39ef3a50c2c5d");

    // Expected .pvk file (24-byte PVK_FILE_HDR + PRIVATEKEYBLOB) impacket emits for the above.
    private static readonly byte[] ExpectedPvk = Convert.FromHexString(
        "1ef1b5b000000000010000000000000000000000540200000702000000a400005253413200040000010001005daf80c05fb8b953d3ed78301a49f6e2f587238023546d4eccc059a20bd5262e4d6c3416e77857d767324fbef7549db1ba2fc58715f136c8b367fec02b93114480fc220119b79d8ad588354de8a5d12734d3e43b610a96873427243f8d1a9a1c03c6b4e227eb674cfa374c71d7aca46708377b9d9a2c3f43ecbd5b4e6b44c3cfd502fa514c867bf0bd4a34308ce457b1d4a761a2965a4408b17921b18d35da82139430be03fdc17b09546f8a6cd805bb0d7957d5e6e2f69aec9c17fe7cf94cda696ec6f74392f35d4bfeae22b6e5044a67ff85ec5513d01db113d421c9b23710756149ba99648282f871b23798ae8750ac66ba35172a759343349376e169a4f391cbb163dfbfdd623ea4be55320009df571c4d09f040cb424d83f77472244e8c9765e63e8738c6933f76ed96a6db1d9c186b63ef463554f747c27b33878b1aac914c9f66a4132f6cf9e576a4be9616fa64232954faae1c56506783bd14b6dda9d5b3e0dd7d1eaebbc362b43e7b5ab2d5971f313250226de7a1291b17aacd5de241e9fb832cca64c4fb2c40cde117f12af347a173c63256c2c4a177dfb71947b1b4e219ca8d51dc28863e913da1335a91acc6dbaaf9336818bf0e85b91bae44379146df5f63b3b2830e767d9f323997197c7b2411aa269afa62afc343042850c424cf67be7da005c5c8312ecb9f9e45a7efd06c7d6eaf9186a6c4e7d93d8bfcfbd1e9dbfc6873508e4dedd33e09accc41e0f21e1466461086f511e0185c5520d39fc53d48dae5b034d97813ec0ac115e96ba8c4387fc47e7b577ef3e43b264714");

    // P_BACKUP_KEY legacy (version 1) LSA secret.
    private static readonly byte[] LegacySecret = Convert.FromHexString(
        "0100000066e7585cd93c916fb80dc393475223deb81830836dc1f834cca51cac90a42a57");

    private static readonly byte[] ExpectedLegacyData = Convert.FromHexString(
        "66e7585cd93c916fb80dc393475223deb81830836dc1f834cca51cac90a42a57");

    private static readonly byte[] ExpectedModulus = Convert.FromHexString(
        "cfc3446b4e5bbdec433f2c9a9d7b370867a4acd7714c37fa4c67eb27e2b4c6031c9a1a8d3f24273487960a613be4d33427d1a5e84d3588d58a9db7190122fc804411932bc0fe67b3c836f11587c52fbab19d54f7be4f3267d75778e716346c4d2e26d50ba259c0cc4e6d5423802387f5e2f6491a3078edd353b9b85fc080af5d");

    private static readonly byte[] ExpectedPrivateExponent = Convert.FromHexString(
        "1447263be4f37e577b7ec47f38c4a86be915c10aec1378d934b0e5da483dc59fd320555c18e011f586104666141ef2e041ccac093ed3ed4d8e507368fcdbe9d1fbfc8b3dd9e7c4a68691af6e7d6cd0efa7459e9fcb2e31c8c505a07dbe67cf24c450280443c3af62fa9a26aa11247b7c199739329f7d760e83b2b3635fdf4691");

    private static readonly byte[] ExpectedPrime1 = Convert.FromHexString(
        "da4cf97cfe179cec9af6e2e6d557790dbb05d86c8a6f54097bc1fd03be30941382da358db12179b108445a96a261a7d4b157e48c30344abdf07b864c51fa02d5");

    private static readonly byte[] ExpectedPrime2 = Convert.FromHexString(
        "f3a469e17693344393752a1735ba66ac5087ae9837b271f882826499ba4961751037b2c921d413b11dd01355ec85ff674a04e5b622aefe4b5df39243f7c66e69");

    private static readonly byte[] ExpectedCertificate = Convert.FromHexString(
        "b5acb8cae8d0d642e7b39ef3a50c2c5d");

    // DomainKey SecretData (ciphertext, stored reversed) encrypted to the backup public key.
    private static readonly byte[] DomainSecretData = Convert.FromHexString(
        "216c21bfbc67c06f17ea0b9cd91e161e306737bf17d2c5806d38e4facb310271c92f486e6da9327627474d9f3c8e9ea68b35c5cdf6035013364cf6c2bdf771cf0c63da61fa99ac28f6364d6246a1e5d48082eedd96390c00bbcb90dbbf974d1bb58bb3f1ed15b8d100893b548c8e91fa905694e304ff2647bfc51b06b66f0239");

    private static readonly byte[] ExpectedMasterKey = Convert.FromHexString(
        "f862933a9ae99cbfbf6c8bbb8df7739f6c24050566b945e9486defdf1a08c5736532657bb79a61dbec25fa820a217ed009721002f228c6c4c87e5df029594d64");

    [Fact]
    public void ReadKeyVersion_DistinguishesPreferredAndLegacy()
    {
        Assert.Equal(2u, DpapiBackupKey.ReadKeyVersion(PreferredSecret));
        Assert.Equal(1u, DpapiBackupKey.ReadKeyVersion(LegacySecret));
    }

    [Fact]
    public void ParsePreferred_SplitsBlobAndCertificate()
    {
        DpapiBackupKey.PreferredBackupKey k = DpapiBackupKey.ParsePreferred(PreferredSecret);
        Assert.Equal(2u, k.Version);
        Assert.Equal(596u, k.KeyLength);
        Assert.Equal(16u, k.CertificateLength);
        Assert.Equal((int)k.KeyLength, k.PrivateKeyBlob.Length);
        Assert.Equal(ExpectedCertificate, k.Certificate);
    }

    [Fact]
    public void ParseLegacy_ExtractsData()
    {
        DpapiBackupKey.LegacyBackupKey k = DpapiBackupKey.ParseLegacy(LegacySecret);
        Assert.Equal(1u, k.Version);
        Assert.Equal(ExpectedLegacyData, k.Data);
    }

    [Fact]
    public void BuildPvk_MatchesImpacketBytes()
    {
        DpapiBackupKey.PreferredBackupKey k = DpapiBackupKey.ParsePreferred(PreferredSecret);
        byte[] pvk = DpapiBackupKey.BuildPvk(k);
        Assert.Equal(ExpectedPvk, pvk);
    }

    [Fact]
    public void PvkHeader_HasExpectedMagicAndFields()
    {
        DpapiBackupKey.PvkFileHeader hdr = DpapiBackupKey.PvkFileHeader.Parse(ExpectedPvk);
        Assert.Equal(DpapiBackupKey.PvkMagic, hdr.Magic);
        Assert.Equal(0u, hdr.Version);
        Assert.Equal(1u, hdr.KeySpec);
        Assert.Equal(0u, hdr.EncryptType);
        Assert.Equal(596u, hdr.PvkLength);
    }

    [Fact]
    public void ParsePrivateKeyBlob_RecoversRsaFields()
    {
        DpapiBackupKey.RsaPrivateKeyBlob blob = DpapiBackupKey.ParsePvk(ExpectedPvk);
        Assert.Equal(1024u, blob.BitLen);
        Assert.Equal(0x32415352u, blob.Magic); // 'RSA2'
        Assert.Equal(65537u, blob.PubExp);
        Assert.Equal(ExpectedModulus, blob.Modulus);
        Assert.Equal(ExpectedPrivateExponent, blob.PrivateExponent);
        Assert.Equal(ExpectedPrime1, blob.Prime1);
        Assert.Equal(ExpectedPrime2, blob.Prime2);
    }

    [Fact]
    public void ImportPvk_ProducesUsableRsaKey()
    {
        using var rsa = DpapiBackupKey.ImportPvk(ExpectedPvk);
        System.Security.Cryptography.RSAParameters p = rsa.ExportParameters(true);
        Assert.Equal(ExpectedModulus, p.Modulus);
        Assert.Equal(128, p.Modulus!.Length);
    }

    [Fact]
    public void DecryptDomainMasterKey_RecoversKnownMasterKey()
    {
        DpapiBackupKey.DomainRsaMasterKey? dm =
            DpapiBackupKey.DecryptDomainMasterKey(ExpectedPvk, DomainSecretData);
        Assert.NotNull(dm);
        Assert.Equal(64u, dm!.MasterKeyLength);
        Assert.Equal(ExpectedMasterKey, dm.MasterKey);
    }
}

using System;
using System.Text;
using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="DpapiNg"/>. The DPAPI-NG blob (a msLAPS-style CMS
/// <c>ContentInfo</c>/<c>EnvelopedData</c>) was synthesized with impacket's OWN <c>dpapi_ng</c> and
/// <c>gkdi</c> primitives: a KDS L2 seed + <c>GroupKeyEnvelope</c> + <c>KeyIdentifier</c> drive
/// impacket's <c>compute_kek</c>, a random CEK is RFC 3394 wrapped under that KEK, and the LAPS JSON
/// cleartext is AES-256-GCM sealed under the CEK. Stock impacket's <c>unwrap_cek</c> +
/// <c>decrypt_plaintext</c> were confirmed to recover the known cleartext from these exact bytes, so
/// the SP800-108 KEK derivation, the RFC 3394 unwrap and the AES-256-GCM unwrap are KAT'd against
/// impacket; the structure parsers (KeyIdentifier / GroupKeyEnvelope / EncryptedPasswordBlob / CMS)
/// round-trip the same artifact.
/// </summary>
public class DpapiNgTests
{
    // ---- vectors emitted by the impacket oracle (lab/sample values only) ----

    private const string BlobHex = "44332211f0d9d90193010000000000003082018f06092a864886f70d010703a08201803082017c0201023181a5a281a202010430660464010000004b44534b00000000690100000a00000014000000000102030405060708090a0b0c0d0e0f08000000140000001400000011223344556677886c00610062002e006c006f00630061006c0000006c00610062002e006c006f00630061006c000000300b060960864801650304012d0428ca100766e9c03340ccde353e5fa1b250136f73e85fd0feefcb7841b0f46c1631b9344bf2507f9ce43081ce06092a864886f70d010701301e060960864801650304012e3011040ca0a1a2a3a4a5a6a7a8a9aaab0201108081a01df8ee21277c95258241696e94b898fddc366aef670327e616f2239a4b1a0ba3d4b2f263319c29a4229482334c33c38903a3f319597dbdbe4dec8f849c018e67d434f8d6f447b8d0675332ed754a43ca8657e2c02be11f8e26293d827fdd3bdbfaec3f96ce2e43170a5d852c126b2fbe1ca92661874ff55640c1112561b280900853a4ca9f6e078f9c3f685108c1dafbeaf38005227d69cbcfef9dade5c8c66a";

    private const string GkeHex = "010000004b44534b00000000690100000a00000014000000000102030405060708090a0b0c0d0e0f260000001e0000000600000000000000000800000008000040000000400000001400000014000000530050003800300030005f003100300038005f004300540052005f0048004d0041004300000000000000000000000e0000000000000053004800410035003100320000004400480000006c00610062002e006c006f00630061006c0000006c00610062002e006c006f00630061006c00000001060b10151a1f24292e33383d42474c51565b60656a6f74797e83888d92979ca1a6abb0b5babfc4c9ced3d8dde2e7ecf1f6fb00050a0f14191e23282d32373c030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bc";

    private const string RootL2Hex = "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bc";

    private const string KekHex = "393fd71ffa3a035a44a1a1ac20eae5be51a75948fa81a50d3d32b7eac0db0df9";
    private const string CekHex = "09141f2a35404b56616c77828d98a3aeb9c4cfdae5f0fb06111c27323d48535e";
    private const string WrappedHex = "ca100766e9c03340ccde353e5fa1b250136f73e85fd0feefcb7841b0f46c1631b9344bf2507f9ce4";
    private const string NonceHex = "a0a1a2a3a4a5a6a7a8a9aaab";
    private const string TagHex = "eaf38005227d69cbcfef9dade5c8c66a";

    private const string ExpectedPlaintext =
        "{\"n\":\"Administrator\",\"t\":\"1d9d9f0c3e0d9a0\",\"p\":\"Lab-LAPSv2-Passw0rd!xK\"}";

    // Standalone SP800-108 HMAC-SHA512 vector (impacket dpapi_ng.kdf("SHA512", master, KDS_SERVICE_LABEL, ctx, 32)).
    private const string KdfMasterAscii = "master-secret-32byte-master!!!xx";
    private const string KdfContextHex = "1122334455667788";
    private const string KdfExpectedHex = "cef041950c16986d501b600a70faee9a78b65457b10d4797327f54133072aff0";

    private static byte[] H(string hex) => Convert.FromHexString(hex);

    // ---- end-to-end against impacket (-root-key path) ----

    [Fact]
    public void Decrypt_WithRootKey_MatchesImpacketCleartext()
    {
        byte[] clear = DpapiNg.Decrypt(H(BlobHex), H(RootL2Hex));
        Assert.Equal(ExpectedPlaintext, Encoding.Unicode.GetString(clear));
    }

    [Fact]
    public void DecryptWithGroupKey_MatchesImpacketCleartext()
    {
        byte[] clear = DpapiNg.DecryptWithGroupKey(H(BlobHex), H(GkeHex));
        Assert.Equal(ExpectedPlaintext, Encoding.Unicode.GetString(clear));
    }

    // ---- KEK derivation KAT (SP800-108 chain via compute_kek) ----

    [Fact]
    public void ComputeKek_FromGroupKeyEnvelope_MatchesImpacket()
    {
        DpapiNg.EncryptedPasswordBlob epb = DpapiNg.EncryptedPasswordBlob.Parse(H(BlobHex));
        DpapiNg.CmsEnvelope cms = DpapiNg.ParseCms(epb.Blob);
        DpapiNg.KeyIdentifier keyId = DpapiNg.KeyIdentifier.Parse(cms.KeyIdentifier);
        DpapiNg.GroupKeyEnvelope gke = DpapiNg.GroupKeyEnvelope.Parse(H(GkeHex));

        byte[] kek = DpapiNg.ComputeKek(gke, keyId);
        Assert.Equal(KekHex, Convert.ToHexString(kek).ToLowerInvariant());
    }

    // ---- SP800-108 HMAC-SHA512 KAT ----

    [Fact]
    public void Sp800108CounterHmacSha512_MatchesImpacket()
    {
        byte[] derived = DpapiNg.Sp800108CounterHmacSha512(
            Encoding.ASCII.GetBytes(KdfMasterAscii), DpapiNg.KdsServiceLabel, H(KdfContextHex), 32);
        Assert.Equal(KdfExpectedHex, Convert.ToHexString(derived).ToLowerInvariant());
    }

    // ---- RFC 3394 AES key unwrap KAT ----

    [Fact]
    public void AesUnwrap_RecoversCek()
    {
        byte[] cek = DpapiNg.UnwrapCek(H(KekHex), H(WrappedHex));
        Assert.Equal(CekHex, Convert.ToHexString(cek).ToLowerInvariant());
    }

    [Fact]
    public void AesUnwrap_WrongKek_ReturnsNull()
    {
        byte[] wrongKek = new byte[32];
        Assert.Null(DpapiNg.AesUnwrap(wrongKek, H(WrappedHex)));
    }

    // ---- AES-256-GCM unwrap KAT ----

    [Fact]
    public void DecryptPlaintextGcm_MatchesImpacket()
    {
        DpapiNg.EncryptedPasswordBlob epb = DpapiNg.EncryptedPasswordBlob.Parse(H(BlobHex));
        DpapiNg.CmsEnvelope cms = DpapiNg.ParseCms(epb.Blob);
        byte[] clear = DpapiNg.DecryptPlaintextGcm(H(CekHex), cms.Nonce, cms.Ciphertext, cms.Tag);
        Assert.Equal(ExpectedPlaintext, Encoding.Unicode.GetString(clear));
    }

    // ---- structural parser round-trips ----

    [Fact]
    public void ParseCms_ExtractsFields()
    {
        DpapiNg.EncryptedPasswordBlob epb = DpapiNg.EncryptedPasswordBlob.Parse(H(BlobHex));
        DpapiNg.CmsEnvelope cms = DpapiNg.ParseCms(epb.Blob);

        Assert.Equal(NonceHex, Convert.ToHexString(cms.Nonce).ToLowerInvariant());
        Assert.Equal(WrappedHex, Convert.ToHexString(cms.EncryptedKey).ToLowerInvariant());
        Assert.Equal(TagHex, Convert.ToHexString(cms.Tag).ToLowerInvariant());
        Assert.Equal(16, cms.Tag.Length);
        // keyIdentifier embedded in the CMS equals the standalone KeyIdentifier structure.
        Assert.Equal(0x4b53444bu, DpapiNg.KeyIdentifier.Parse(cms.KeyIdentifier).Magic);
    }

    [Fact]
    public void KeyIdentifier_ParsesIndicesAndFlags()
    {
        DpapiNg.EncryptedPasswordBlob epb = DpapiNg.EncryptedPasswordBlob.Parse(H(BlobHex));
        DpapiNg.CmsEnvelope cms = DpapiNg.ParseCms(epb.Blob);
        DpapiNg.KeyIdentifier keyId = DpapiNg.KeyIdentifier.Parse(cms.KeyIdentifier);

        Assert.Equal(361, keyId.L0Index);
        Assert.Equal(10, keyId.L1Index);
        Assert.Equal(20, keyId.L2Index);
        Assert.False(keyId.IsPublicKey);
        Assert.Equal(H("1122334455667788"), keyId.Unknown);
        Assert.Equal(H("000102030405060708090a0b0c0d0e0f"), keyId.RootKeyId);
    }

    [Fact]
    public void GroupKeyEnvelope_ParsesSeedKeysAndHashName()
    {
        DpapiNg.GroupKeyEnvelope gke = DpapiNg.GroupKeyEnvelope.Parse(H(GkeHex));

        Assert.Equal(361, gke.L0Index);
        Assert.Equal(10, gke.L1Index);
        Assert.Equal(20, gke.L2Index);
        Assert.StartsWith("SHA512", gke.HashName);
        Assert.Equal(64, gke.L2Key.Length);
        Assert.Equal(RootL2Hex, Convert.ToHexString(gke.L2Key).ToLowerInvariant());
    }

    [Fact]
    public void PublicKeyKeyIdentifier_ThrowsNotSupported()
    {
        var keyId = new DpapiNg.KeyIdentifier { Flags = 1 }; // public-key => ECDH/FFC-DH path
        var gke = new DpapiNg.GroupKeyEnvelope { L2Key = new byte[64] };
        Assert.Throws<NotSupportedException>(() => DpapiNg.ComputeKek(gke, keyId));
    }
}

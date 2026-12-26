using System;
using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="CachedCredentialDecrypt"/> (secretsdump's
/// <c>LSASecrets.dumpCachedHashes</c> / NL$KM decrypt path). Both encrypted <c>NL_RECORD</c>
/// blobs were synthesized by impacket itself: a known DCC2 hash + username/domain/DNS name were
/// packed into impacket's own <c>NL_RECORD</c>, the modern record enciphered with
/// <c>CryptoCommon.encryptAES(NL$KM[16:32], plain, IV)</c> and the legacy record with
/// <c>RC4(HMAC-MD5(NL$KM, IV), plain)</c>, and impacket's own decrypt direction
/// (<c>decryptAES</c> / <c>__decryptHash</c>) was asserted to recover the known values before the
/// raw bytes were baked below. The DCC2 verifier is the canonical hashcat mode-2100 example hash
/// (<c>tom</c>/<c>hashcat</c>), re-used here under the sample account <c>user01</c>.
/// </summary>
public class CachedCredentialDecryptTests
{
    // 64-byte NL$KM key 00..3f (impacket oracle input).
    private const string NlkmHex =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";

    private const string ExpectedUser = "user01";
    private const string ExpectedNetbios = "LABNET";
    private const string ExpectedDns = "lab.test";
    private const string ExpectedHashHex = "e4e938d12fe5974dc42a90120bd9c90f";
    private const string ExpectedLine = "$DCC2$10240#user01#e4e938d12fe5974dc42a90120bd9c90f";

    // Modern (Vista+) NL_RECORD: AES-128-CBC(NL$KM[16:32], IV) over the plaintext. Packed by impacket's NL_RECORD.
    private const string RecordAesHex =
        "0c000c000c0000000000000000000000e90300000102000001000000000000000000000000000000100000000000000001000000000000000000000010000000101112131415161718191a1b1c1d1e1fababababababababababababababababe16cc15e31ce6f1cd7a2c67b48a77201801f447c69498dbd50c30cb08e7395880d3a7423ccdac3efaa83d323f2aa8877a1d8f91c43fe5bbc654377265544aef08e0140dceaed340813ea9c5be62115a0b285adc28505a85f45a3c5d88f71cd12090993c8094bd0cbd341a254bb4edb6c88654e0e4c238510f24447234e3f506f";

    // Legacy (pre-Vista) NL_RECORD: RC4(HMAC-MD5(NL$KM, IV)) over the same plaintext.
    private const string RecordRc4Hex =
        "0c000c000c0000000000000000000000e90300000102000001000000000000000000000000000000100000000000000001000000000000000000000010000000101112131415161718191a1b1c1d1e1fabababababababababababababababab0879192fbeacf62aaeaa73038f01979b8b98c6a8b4748147908de42db0662c9bc2d31a71df52a3869d6885d5e5ecdf263b953ba9b9599fcfa3df0986d64ab95f41e4947e1b5b9d9e45f211431173be9375ce5fdfa9c7cf973b133e2baeae08ae25b5608243da40106a828d5853aa9fb2";

    [Fact]
    public void Decrypt_Modern_RecoversAllFields()
    {
        byte[] nlkm = Convert.FromHexString(NlkmHex);
        byte[] record = Convert.FromHexString(RecordAesHex);

        CachedCredentialDecrypt.CachedEntry entry = CachedCredentialDecrypt.Decrypt(nlkm, record);

        Assert.Equal(ExpectedUser, entry.Username);
        Assert.Equal(ExpectedNetbios, entry.DomainName);
        Assert.Equal(ExpectedDns, entry.DnsDomainName);
        Assert.Equal(ExpectedHashHex, entry.HashHex);
        Assert.Equal(ExpectedLine, entry.Dcc2Line);
        Assert.Equal(10240, entry.Iterations);
        Assert.True(entry.Record.IsEncrypted);
    }

    [Fact]
    public void Decrypt_Legacy_RecoversAllFields()
    {
        byte[] nlkm = Convert.FromHexString(NlkmHex);
        byte[] record = Convert.FromHexString(RecordRc4Hex);

        CachedCredentialDecrypt.CachedEntry entry = CachedCredentialDecrypt.Decrypt(nlkm, record, legacy: true);

        Assert.Equal(ExpectedUser, entry.Username);
        Assert.Equal(ExpectedNetbios, entry.DomainName);
        Assert.Equal(ExpectedDns, entry.DnsDomainName);
        Assert.Equal(ExpectedHashHex, entry.HashHex);
        Assert.Equal(ExpectedLine, entry.Dcc2Line);
    }

    [Fact]
    public void Decrypt_Modern_HonoursIterationCount()
    {
        byte[] nlkm = Convert.FromHexString(NlkmHex);
        byte[] record = Convert.FromHexString(RecordAesHex);

        CachedCredentialDecrypt.CachedEntry entry = CachedCredentialDecrypt.Decrypt(nlkm, record, iterations: 1024);

        Assert.Equal(1024, entry.Iterations);
        Assert.Equal("$DCC2$1024#user01#" + ExpectedHashHex, entry.Dcc2Line);
    }

    [Fact]
    public void Decrypt_Modern_ReturnsExactSixteenByteHash()
    {
        byte[] nlkm = Convert.FromHexString(NlkmHex);
        byte[] record = Convert.FromHexString(RecordAesHex);

        CachedCredentialDecrypt.CachedEntry entry = CachedCredentialDecrypt.Decrypt(nlkm, record);

        Assert.Equal(16, entry.Hash.Length);
    }
}

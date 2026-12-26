using System;
using System.Linq;
using DotNetPacket.Protocols.Krb5;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// UnPAC-the-hash tests for <see cref="PacCredential"/>. Every fixture is produced by stock impacket
/// v0.13.1 (scratchpad/swarm3/unpac/oracle.py): an NTLM_SUPPLEMENTAL_CREDENTIAL carrying a known NT hash
/// is NDR-encoded into a PAC_CREDENTIAL_DATA, encrypted at Kerberos key usage KERB_NON_KERB_SALT (16)
/// with a known key, and wrapped as a PAC_CREDENTIAL_INFO — exactly the impacket UnPAC decrypt path. A
/// pass proves our decrypt + NDR decode round-trips stock impacket byte-for-byte. Lab/sample values only:
/// the NT hash is the well-known empty-password hash and the keys are constant filler bytes.
/// </summary>
public class PacCredentialTests
{
    // Empty-password NT hash (public constant, not a secret) + all-zero LM hash — what the oracle baked.
    private const string ExpectedNt = "31d6cfe0d16ae931b73c59d7e0c089c0";
    private const string ExpectedLm = "00000000000000000000000000000000";

    // --- impacket-produced PAC_CREDENTIAL_INFO buffers (Version=0 + EncryptionType + encrypted PAC_CREDENTIAL_DATA) ---

    // etype 18 (aes256-cts-hmac-sha1-96), key = 0x11 * 32
    private const string PacInfoAes256 =
        "0000000012000000d0905c3f3d1c3442a378d8ce30e089e433f1fddb56342fa79fb97868a7c129a17896f0fa5ae04756ebab2e4e986379ac6fee40c664d4949ef94420d3af3ec9a48ca8ef51ef124aaf9ace8edc4f4de1353bb845841da34c737314a9367b28ec6010568d449d0f24ac0c64e1d2a53d79cdc26cc252";
    private const string KeyAes256 =
        "1111111111111111111111111111111111111111111111111111111111111111";

    // etype 23 (rc4-hmac), key = 0x22 * 16
    private const string PacInfoRc4 =
        "000000001700000033b80a804067f9d036b0948575e793798a75a29d30c5560f4c090ff547021f0ab0643038032edef7d786a01071f743cdcf1c3a8b63ca7a76f67638f9f2e538fb839b76ece044310912a9b57eee96f77fd69205bc9e26af14b0f3710c3d158f7d32ffd5046c49189eb8ee3ce97e9118d2";
    private const string KeyRc4 =
        "22222222222222222222222222222222";

    // etype 17 (aes128-cts-hmac-sha1-96), key = 0x33 * 16
    private const string PacInfoAes128 =
        "00000000110000004730e22a37a878e16f98ecea6d76c0369bb04cdd4b7a564483603c14595dc7401d6c074431d48ae9f06cf98621993382fa538abc76131097309142fe1bd62cf5bb6298617a58b1f2ee8b8dd85161431e0d9fc72b2178cd2cdf521b3bb861cb7f83ebdf9ce6345c5facfd777f66bd4dda27debc3d";
    private const string KeyAes128 =
        "33333333333333333333333333333333";

    [Fact]
    public void Decrypt_Aes256_RecoversNtAndLmHash()
    {
        PacCredentialResult res = PacCredential.Decrypt(
            Convert.FromHexString(PacInfoAes256), Convert.FromHexString(KeyAes256), 18);

        Assert.Equal(0u, res.Version);
        Assert.Equal(18, res.EncryptionType);
        Assert.NotNull(res.Ntlm);
        Assert.Equal(ExpectedNt, Convert.ToHexString(res.Ntlm!.NtHash).ToLowerInvariant());
        Assert.Equal(ExpectedLm, Convert.ToHexString(res.Ntlm!.LmHash).ToLowerInvariant());
    }

    [Fact]
    public void Decrypt_Rc4_RecoversNtHash()
    {
        PacCredentialResult res = PacCredential.Decrypt(
            Convert.FromHexString(PacInfoRc4), Convert.FromHexString(KeyRc4), 23);

        Assert.Equal(23, res.EncryptionType);
        Assert.NotNull(res.Ntlm);
        Assert.Equal(ExpectedNt, Convert.ToHexString(res.Ntlm!.NtHash).ToLowerInvariant());
    }

    [Fact]
    public void Decrypt_Aes128_RecoversNtHash()
    {
        PacCredentialResult res = PacCredential.Decrypt(
            Convert.FromHexString(PacInfoAes128), Convert.FromHexString(KeyAes128), 17);

        Assert.Equal(17, res.EncryptionType);
        Assert.NotNull(res.Ntlm);
        Assert.Equal(ExpectedNt, Convert.ToHexString(res.Ntlm!.NtHash).ToLowerInvariant());
    }

    [Fact]
    public void Decrypt_ExposesNtlmSupplementalCredentialPackage()
    {
        PacCredentialResult res = PacCredential.Decrypt(
            Convert.FromHexString(PacInfoAes256), Convert.FromHexString(KeyAes256), 18);

        SecpkgSupplementalCred cred = Assert.Single(res.Credentials);
        Assert.Equal("NTLM", cred.PackageName);
        Assert.Equal(40, cred.Credentials.Length);     // NTLM_SUPPLEMENTAL_CREDENTIAL is 4+4+16+16
        Assert.Equal(0u, res.Ntlm!.Version);
        Assert.Equal(2u, res.Ntlm!.Flags);             // N flag: NT password present
    }

    [Fact]
    public void Decrypt_WrongKey_ThrowsOnIntegrityCheck()
    {
        byte[] badKey = Enumerable.Repeat((byte)0xAB, 32).ToArray();
        Assert.ThrowsAny<Exception>(() =>
            PacCredential.Decrypt(Convert.FromHexString(PacInfoAes256), badKey, 18));
    }
}

using System;
using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer test for <see cref="DpapiCredential"/>. The credential file was built with impacket's
/// own <c>CredentialFile</c>/<c>CREDENTIAL_BLOB</c>/<c>DPAPI_BLOB</c> and verified to round-trip
/// through stock impacket (decrypt + parse) to the same fields — no Windows artifact needed.
/// </summary>
public class DpapiCredentialTests
{
    private static readonly byte[] MasterKey = Convert.FromHexString(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");

    private static readonly byte[] CredFile = Convert.FromHexString(
        "0100000074010000000000000100000000000000000000000000000000000000010000001111111111111111111111111111111100000000000000001066000000010000100000000f0e0d0c0b0a09080706050403020100000000000e800000000200001000000000000000000000000000000000000000c00000007c7bd56b630cc974347b6c601105cb345d8985a084771fd09269f9da5ffb68fb50395fc40526a5120c78e2fad3256bd9f96bbeeb62365f2400c12e2ef5ef984ee3c4b2337acb117809ddd4f84689efa482eeb1e2cd8e6be3c21cf67224bf32ab4585664734b426ed6ac454d6a1f6aee960af6ee436482f3370f7136b4cc2777766f6efb99ad1433ff4d5ac0acdc8e42d4cc35672c2b4bafccd978dd6c5fc595719d3790910736621e610c111331aabeaeb198f20940a874733db0a237aac609b40000000366037c3e057b19a7b1918fc763c7e57419956fd7644a6489a783c605bdc3d9a1c424afde7658ae80f85df39e7a2fcbed9ac1ceae7fce93ab7be26fbec8a0f52");

    [Fact]
    public void ParseCredentialFile_EndToEnd_MatchesImpacket()
    {
        byte[] blob = DpapiCredential.ExtractDpapiBlob(CredFile);
        byte[]? clear = DpapiBlob.Decrypt(blob, MasterKey);
        Assert.NotNull(clear);

        DpapiCredential.Credential cred = DpapiCredential.ParseCredentialBlob(clear!);
        Assert.Equal("LegacyGeneric:target=lab", cred.Target);
        Assert.Equal("LAB\\svc_app", cred.Username);
        Assert.Equal("lab cred", cred.Description);
        Assert.Equal("P@ssw0rdLab", cred.Secret);
        Assert.Equal(1u, cred.Type);
        Assert.Equal(2u, cred.Persist);
    }
}

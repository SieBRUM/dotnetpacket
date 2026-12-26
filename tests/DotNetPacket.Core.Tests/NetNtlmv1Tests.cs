using DotNetPacket.Protocols.Ntlm;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="NetNtlmv1"/> against stock impacket (v0.13.1):
/// expected bytes/lines were produced by <c>ntlm.computeResponseNTLMv1</c> and
/// <c>smbserver.outputToJohnFormat</c> over lab/sample values (NT hash of "password",
/// a fixed 8-byte server challenge and, for ESS, a fixed 8-byte client challenge).
/// </summary>
public class NetNtlmv1Tests
{
    // Sample values (lab only):
    //   NT hash  = 8846f7eaee8fb117ad06bdd830b7586c
    //   LM hash  = e52cac67419a9a224a3b108f3fa6cb6d
    //   server   = 1122334455667788
    //   client   = aaaaaaaaaaaaaaaa
    private static readonly byte[] NtHash = Convert.FromHexString("8846f7eaee8fb117ad06bdd830b7586c");
    private static readonly byte[] LmHash = Convert.FromHexString("e52cac67419a9a224a3b108f3fa6cb6d");
    private static readonly byte[] ServerChallenge = Convert.FromHexString("1122334455667788");
    private static readonly byte[] ClientChallenge = Convert.FromHexString("aaaaaaaaaaaaaaaa");

    // impacket-produced expected values (do not split across concatenated literals).
    private const string PlainNt = "727b4e35f947129ea52b9cdedae86934bb23ef89f50fc595";
    private const string PlainLm = "76365e2d142b5612980c67d057eb9efeee5ef6eb6ff6e04d";
    private const string PlainLine = "user::DOMAIN:76365e2d142b5612980c67d057eb9efeee5ef6eb6ff6e04d:727b4e35f947129ea52b9cdedae86934bb23ef89f50fc595:1122334455667788";

    private const string EssNt = "8c33dfcc3be710d47cfa1241a59b44e2f18a3b871f3f4a60";
    private const string EssLm = "aaaaaaaaaaaaaaaa00000000000000000000000000000000";
    private const string EssLine = "user::DOMAIN:aaaaaaaaaaaaaaaa00000000000000000000000000000000:8c33dfcc3be710d47cfa1241a59b44e2f18a3b871f3f4a60:1122334455667788";

    [Fact]
    public void PlainNtlmV1_ReproducesImpacketResponses()
    {
        NetNtlmv1.NetNtlmv1Response r = NetNtlmv1.Compute(NtHash, LmHash, ServerChallenge);

        Assert.Equal(PlainNt, Convert.ToHexString(r.NtResponse).ToLowerInvariant());
        Assert.Equal(PlainLm, Convert.ToHexString(r.LmResponse).ToLowerInvariant());
        Assert.Equal(24, r.NtResponse.Length);
        Assert.Equal(24, r.LmResponse.Length);
    }

    [Fact]
    public void PlainNtlmV1_ReproducesImpacketHashcatLine()
    {
        string line = NetNtlmv1.Format("user", "DOMAIN", ServerChallenge, NtHash, LmHash);
        Assert.Equal(PlainLine, line);
    }

    [Fact]
    public void EssNtlmV1_ReproducesImpacketResponses()
    {
        NetNtlmv1.NetNtlmv1Response r = NetNtlmv1.Compute(NtHash, LmHash, ServerChallenge, ClientChallenge);

        Assert.Equal(EssNt, Convert.ToHexString(r.NtResponse).ToLowerInvariant());
        Assert.Equal(EssLm, Convert.ToHexString(r.LmResponse).ToLowerInvariant());
        Assert.Equal(24, r.NtResponse.Length);
        Assert.Equal(24, r.LmResponse.Length);
    }

    [Fact]
    public void EssNtlmV1_ReproducesImpacketHashcatLine()
    {
        string line = NetNtlmv1.Format("user", "DOMAIN", ServerChallenge, NtHash, LmHash, ClientChallenge);
        Assert.Equal(EssLine, line);
    }

    [Fact]
    public void Ess_LmResponseIsClientChallengePlusZeros_AndIgnoresLmHash()
    {
        // The ESS LM response does not depend on the LM hash; omitting it must not change the result.
        NetNtlmv1.NetNtlmv1Response withLm = NetNtlmv1.Compute(NtHash, LmHash, ServerChallenge, ClientChallenge);
        NetNtlmv1.NetNtlmv1Response noLm = NetNtlmv1.Compute(NtHash, null, ServerChallenge, ClientChallenge);

        Assert.Equal(EssLm, Convert.ToHexString(withLm.LmResponse).ToLowerInvariant());
        Assert.Equal(withLm.LmResponse, noLm.LmResponse);
        Assert.Equal(withLm.NtResponse, noLm.NtResponse);
    }
}

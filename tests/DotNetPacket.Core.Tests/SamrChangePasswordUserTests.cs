using System;
using DotNetPacket.Protocols.Dcerpc;
using DotNetPacket.Protocols.Ntlm;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Layout + crypto checks for SamrChangePasswordUser (opnum 38) — the changepasswd hash path
/// (pass-the-hash password change), port of impacket's hSamrChangePasswordUser. The 108-byte request
/// layout matches a lab capture; the three MS-SAMR cross-encryption blobs match stock impacket's
/// crypto.SamEncryptNTLMHash for the same hashes; LMOWFv1 matches impacket's ntlm.LMOWFv1.
/// </summary>
public class SamrChangePasswordUserTests
{
    private static readonly byte[] Handle = Convert.FromHexString("020000000072a2997e508f49a0f125df3d2a7e1f");
    private static readonly byte[] OldNt = BuildRange(0, 16);
    private static readonly byte[] NewNt = BuildRange(16, 16);
    private static readonly byte[] NewLm = BuildRange(32, 16);

    [Fact]
    public void RequestIs108BytesWithCorrectPresenceFlags()
    {
        byte[] req = Samr.EncodeChangePasswordUser(Handle, OldNt, NewNt, NewLm);
        Assert.Equal(108, req.Length);
        Assert.Equal(Handle, req[..20]);
        Assert.Equal(0, req[20]);  // LmPresent = 0
        Assert.Equal(1, req[32]);  // NtPresent = 1
        Assert.Equal(0, req[76]);  // NtCrossEncryptionPresent = 0
        Assert.Equal(1, req[84]);  // LmCrossEncryptionPresent = 1
    }

    [Fact]
    public void CrossEncryptionBlobsMatchImpacket()
    {
        byte[] req = Samr.EncodeChangePasswordUser(Handle, OldNt, NewNt, NewLm);
        // Reference blobs from stock impacket crypto.SamEncryptNTLMHash for OldNt=0..15, NewNt=16..31,
        // NewLm=32..47 (see impacket probe).
        Assert.Equal("4876144bf9b81d1716280f8af27d6e49", Convert.ToHexString(req[40..56]).ToLowerInvariant()); // OldNtEncNewNt
        Assert.Equal("cfb364c8a911af866a4eb871e9d0f8b2", Convert.ToHexString(req[60..76]).ToLowerInvariant()); // NewNtEncOldNt
        Assert.Equal("4ee241326da0a086d825ca72ed52f518", Convert.ToHexString(req[92..108]).ToLowerInvariant()); // NewLmEncNewNt
    }

    [Fact]
    public void LmOwfV1MatchesImpacket()
    {
        Assert.Equal("153e55d7132546de7ba6e0cc07c18c8a",
            Convert.ToHexString(NtlmCrypto.LmOwfV1("NewP@ss456!Lab")).ToLowerInvariant());
    }

    private static byte[] BuildRange(int start, int count)
    {
        var b = new byte[count];
        for (int i = 0; i < count; i++) b[i] = (byte)(start + i);
        return b;
    }
}

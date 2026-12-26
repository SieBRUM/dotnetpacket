using System;
using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="DpapiCredhist"/>. Both CREDHIST files were built with impacket's
/// own <c>CREDHIST_FILE</c>/<c>CREDHIST_ENTRY</c> structures and key-derivation
/// (<c>deriveKeysFromUser</c>/<c>deriveKeysFromUserkey</c>), and verified to round-trip through stock
/// impacket 0.13.1 — it parses the bytes and chain-decrypts them back to these exact hashes. All
/// values are lab/sample (SID S-1-5-21-111111111-..., password "Passw0rd!") — no Windows artifact
/// and no real secret.
/// </summary>
public class DpapiCredhistTests
{
    private const string Sid = "S-1-5-21-111111111-222222222-333333333-1001";
    private const string Password = "Passw0rd!";

    // Single entry: 3DES + CALG_HMAC(SHA1 prf), Rounds=3, decrypts with key1 from the password.
    private static readonly byte[] SingleFile = Convert.FromHexString("03000000ffeeddccbbaa99887766554433221100000000000100000009800000030000001c0000000366000014000000100000000f1e2d3c4b5a69788796a5b4c3d2e1f0010500000000000515000000c76b9f068ed73e0d5543de13e9030000ca46054f7fdffeb196c156c79af3195f80517a854e114e666a0c657f0d69a9679dedce16ff8da9c0762f2aef7ac191fe0100000000112233445566778899aabbccddeeff90000000");

    // Two entries: index 0 (newer, AES-256 + CALG_SHA, Rounds=2) decrypts with the password; index 1
    // (older, 3DES + CALG_HMAC, Rounds=4) decrypts with a key chained off entry 0's recovered hash.
    private static readonly byte[] ChainFile = Convert.FromHexString("0300000012345678123456781234567812345678000000000100000009800000040000001c00000003660000140000001000000011112222333344445555666677778888010500000000000515000000c76b9f068ed73e0d5543de13e90300000e009c229ce2a3d0f47fae9793bbd568dd3b64cc2bae5e426680eacd52286cfc281b5652d7d9bdc2b3b6d4de6823830301000000eeee4444ffff55550000666611117777900000000100000004800000020000001c000000106600001400000010000000aaaaaaaabbbbbbbbccccccccdddddddd010500000000000515000000c76b9f068ed73e0d5543de13e9030000ee21c5c72be1ef292fa7d19d10a11b324d04a1a6e7492c17ce4267a19b29880a74bedf058624fe8422ce6a3ad97ea53701000000aaaa0000bbbb1111cccc2222dddd333390000000");

    [Fact]
    public void Parse_SingleEntry_MatchesImpacketFields()
    {
        DpapiCredhist.CredhistFile file = DpapiCredhist.Parse(SingleFile);

        Assert.Equal(3u, file.Version);
        Assert.Equal("ffeeddccbbaa99887766554433221100", Convert.ToHexString(file.CurrentGuid).ToLowerInvariant());
        Assert.Single(file.Entries);

        DpapiCredhist.Entry e = file.Entries[0];
        Assert.Equal(1u, e.Version);
        Assert.Equal(0x8009u, e.HashAlgo);
        Assert.Equal(3u, e.Rounds);
        Assert.Equal(28u, e.SidLen);
        Assert.Equal(0x6603u, e.CryptAlgo);
        Assert.Equal(20u, e.ShaHashLen);
        Assert.Equal(16u, e.NtHashLen);
        Assert.Equal(1u, e.Version2);
        Assert.Equal(Sid, e.Sid);
        Assert.Equal("0f1e2d3c4b5a69788796a5b4c3d2e1f0", Convert.ToHexString(e.Salt).ToLowerInvariant());
        Assert.Equal("00112233445566778899aabbccddeeff", Convert.ToHexString(e.Guid).ToLowerInvariant());
        Assert.Equal("ca46054f7fdffeb196c156c79af3195f80517a854e114e666a0c657f0d69a9679dedce16ff8da9c0762f2aef7ac191fe", Convert.ToHexString(e.Data).ToLowerInvariant());
    }

    [Fact]
    public void DecryptWithPassword_SingleEntry_RecoversHashes()
    {
        DpapiCredhist.CredhistFile file = DpapiCredhist.Parse(SingleFile);
        byte[]? key = DpapiCredhist.DecryptWithPassword(file, Password);

        Assert.NotNull(key);
        // key1 = HMAC-SHA1(SHA1(password), sid) per impacket deriveKeysFromUser.
        Assert.Equal("016feb457c545fea5d43d0769d1c08ea2829f96d", Convert.ToHexString(key!).ToLowerInvariant());
        Assert.Equal("a1b2c3d4e5f600112233445566778899aabbccdd", Convert.ToHexString(file.Entries[0].PwdHash!).ToLowerInvariant());
        Assert.Equal("31d6cfe0d16ae931b73c59d7e0c089c0", Convert.ToHexString(file.Entries[0].NtHash!).ToLowerInvariant());
    }

    [Fact]
    public void DecryptEntry_WithRawKey_RecoversHashes()
    {
        DpapiCredhist.CredhistFile file = DpapiCredhist.Parse(SingleFile);
        byte[] key = Convert.FromHexString("016feb457c545fea5d43d0769d1c08ea2829f96d");

        Assert.True(DpapiCredhist.DecryptEntry(file.Entries[0], key));
        Assert.Equal("a1b2c3d4e5f600112233445566778899aabbccdd", Convert.ToHexString(file.Entries[0].PwdHash!).ToLowerInvariant());
        Assert.Equal("31d6cfe0d16ae931b73c59d7e0c089c0", Convert.ToHexString(file.Entries[0].NtHash!).ToLowerInvariant());
    }

    [Fact]
    public void DecryptEntry_WrongKey_Fails()
    {
        DpapiCredhist.CredhistFile file = DpapiCredhist.Parse(SingleFile);
        byte[] wrong = new byte[20]; // all-zero pre-key

        Assert.False(DpapiCredhist.DecryptEntry(file.Entries[0], wrong));
        Assert.Null(file.Entries[0].PwdHash);
        Assert.Null(file.Entries[0].NtHash);
    }

    [Fact]
    public void Parse_TwoEntries_MatchesImpacketFields()
    {
        DpapiCredhist.CredhistFile file = DpapiCredhist.Parse(ChainFile);

        Assert.Equal(3u, file.Version);
        Assert.Equal("12345678123456781234567812345678", Convert.ToHexString(file.CurrentGuid).ToLowerInvariant());
        Assert.Equal(2, file.Entries.Count);

        // Index 0 is the newest entry (impacket walks the file from the end).
        Assert.Equal(0x8004u, file.Entries[0].HashAlgo);
        Assert.Equal(0x6610u, file.Entries[0].CryptAlgo);
        Assert.Equal(2u, file.Entries[0].Rounds);

        Assert.Equal(0x8009u, file.Entries[1].HashAlgo);
        Assert.Equal(0x6603u, file.Entries[1].CryptAlgo);
        Assert.Equal(4u, file.Entries[1].Rounds);

        Assert.Equal(Sid, file.Entries[0].Sid);
        Assert.Equal(Sid, file.Entries[1].Sid);
    }

    [Fact]
    public void DecryptChain_TwoEntries_WalksAllPreviousCredentials()
    {
        DpapiCredhist.CredhistFile file = DpapiCredhist.Parse(ChainFile);
        byte[]? key = DpapiCredhist.DecryptWithPassword(file, Password);

        Assert.NotNull(key);

        // Newest credential recovered directly from the password.
        Assert.Equal("a1b2c3d4e5f600112233445566778899aabbccdd", Convert.ToHexString(file.Entries[0].PwdHash!).ToLowerInvariant());
        Assert.Equal("31d6cfe0d16ae931b73c59d7e0c089c0", Convert.ToHexString(file.Entries[0].NtHash!).ToLowerInvariant());

        // Older credential recovered by chaining off entry 0's hash (deriveKeysFromUserkey).
        Assert.Equal("1111222233334444555566667777888899990000", Convert.ToHexString(file.Entries[1].PwdHash!).ToLowerInvariant());
        Assert.Equal("aad3b435b51404eeaad3b435b51404ee", Convert.ToHexString(file.Entries[1].NtHash!).ToLowerInvariant());
    }

    [Fact]
    public void FormatSid_MatchesImpacketCanonical()
    {
        DpapiCredhist.CredhistFile file = DpapiCredhist.Parse(SingleFile);
        Assert.Equal(Sid, DpapiCredhist.FormatSid(file.Entries[0].SidBytes));
    }
}

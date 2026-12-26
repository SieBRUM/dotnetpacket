using System;
using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="CachedCredential"/> (MS-CACHE v2 / DCC2 / mscash2).
/// The DCC2 vectors were reproduced with impacket's own MD4 primitive plus hashlib's
/// PBKDF2-HMAC-SHA1 (the exact algorithm impacket's secretsdump decrypts to) and the
/// <c>$DCC2$</c> line uses secretsdump.py's exact format string
/// (<c>"$DCC2$%s#%s#%s" % (iterations, userName, hash)</c>). The <c>tom</c>/<c>hashcat</c>
/// vector is the canonical public hashcat mode-2100 example hash, confirming the algorithm
/// independently. The NL_RECORD vector is a blob packed by impacket's own <c>NL_RECORD</c>.
/// </summary>
public class CachedCredentialTests
{
    // Canonical hashcat mode 2100 example: username "tom", password "hashcat", 10240 iterations.
    private const string TomUser = "tom";
    private const string TomPass = "hashcat";
    private const string TomDcc1 = "1642fe8bb57ea7702bc6ab2dbdac9b57";
    private const string TomDcc2 = "e4e938d12fe5974dc42a90120bd9c90f";
    private const string TomLine = "$DCC2$10240#tom#e4e938d12fe5974dc42a90120bd9c90f";

    // Lab sample vector produced via impacket MD4 + hashlib PBKDF2 (default 10240 iterations).
    private const string AdminUser = "Administrator";
    private const string AdminPass = "Passw0rd!";
    private const string AdminDcc2 = "e82d48bcd598cafade91e02c44001bcb";
    private const string AdminLine = "$DCC2$10240#Administrator#e82d48bcd598cafade91e02c44001bcb";

    // Same lab sample at a non-default iteration count (1024).
    private const int AltIterations = 1024;
    private const string AdminDcc2Alt = "702a084784fd3544d60dde4fdfeae79e";
    private const string AdminLineAlt = "$DCC2$1024#Administrator#702a084784fd3544d60dde4fdfeae79e";

    [Fact]
    public void Dcc1_HashcatVector_Matches()
    {
        byte[] dcc1 = CachedCredential.ComputeDcc1(TomUser, TomPass);
        Assert.Equal(TomDcc1, Convert.ToHexString(dcc1).ToLowerInvariant());
    }

    [Fact]
    public void Dcc2_HashcatVector_Matches()
    {
        byte[] dcc2 = CachedCredential.ComputeDcc2(TomUser, TomPass);
        Assert.Equal(TomDcc2, Convert.ToHexString(dcc2).ToLowerInvariant());
    }

    [Fact]
    public void Dcc2_FromDcc1_MatchesDirectCompute()
    {
        byte[] dcc1 = CachedCredential.ComputeDcc1(TomUser, TomPass);
        byte[] viaDcc1 = CachedCredential.ComputeDcc2FromDcc1(dcc1, TomUser);
        Assert.Equal(TomDcc2, Convert.ToHexString(viaDcc1).ToLowerInvariant());
    }

    [Fact]
    public void Format_HashcatVector_MatchesSecretsdumpFormat()
    {
        Assert.Equal(TomLine, CachedCredential.FormatFromPassword(TomUser, TomPass));
    }

    [Fact]
    public void Dcc2_LabSampleVector_Matches()
    {
        byte[] dcc2 = CachedCredential.ComputeDcc2(AdminUser, AdminPass);
        Assert.Equal(AdminDcc2, Convert.ToHexString(dcc2).ToLowerInvariant());
        Assert.Equal(AdminLine, CachedCredential.FormatFromPassword(AdminUser, AdminPass));
    }

    [Fact]
    public void Dcc2_AltIterationCount_Matches()
    {
        byte[] dcc2 = CachedCredential.ComputeDcc2(AdminUser, AdminPass, AltIterations);
        Assert.Equal(AdminDcc2Alt, Convert.ToHexString(dcc2).ToLowerInvariant());
        Assert.Equal(AdminLineAlt, CachedCredential.FormatFromPassword(AdminUser, AdminPass, AltIterations));
    }

    [Fact]
    public void Username_IsLowercasedForSaltButShownAsSupplied()
    {
        // Mixed-case and lower-case usernames must produce the SAME verifier (salt is lowercased),
        // but the displayed username in the $DCC2$ line is preserved as supplied.
        byte[] mixed = CachedCredential.ComputeDcc2("ADMINISTRATOR", AdminPass);
        Assert.Equal(AdminDcc2, Convert.ToHexString(mixed).ToLowerInvariant());
        Assert.Equal("$DCC2$10240#ADMINISTRATOR#" + AdminDcc2,
            CachedCredential.FormatFromPassword("ADMINISTRATOR", AdminPass));
    }

    [Fact]
    public void IterationCountFromRegistry_MatchesImpacket()
    {
        // impacket: record > 10240 -> record & 0xfffffc00 ; else record * 1024.
        Assert.Equal(10240, CachedCredential.IterationCountFromRegistry(10));
        Assert.Equal(1024, CachedCredential.IterationCountFromRegistry(1));
        Assert.Equal((int)(20000u & 0xfffffc00), CachedCredential.IterationCountFromRegistry(20000));
    }

    // NL_RECORD blob packed by impacket's own NL_RECORD structure (secretsdump.py):
    //   UserLength=26 DomainNameLength=24 EffectiveNameLength=26 DnsDomainNameLength=22
    //   UserId=1001 PrimaryGroupId=513 GroupCount=1 Revision=0x10 Flags=1
    //   IV=00..0f  CH=aa*16  EncryptedData=cc*32
    private const string NlRecordHex =
        "1a0018001a0000000000000000000000e90300000102000001000000000000000000000000000000" +
        "100000000000000001000000000000000000000016000000000102030405060708090a0b0c0d0e0f" +
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaacccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    [Fact]
    public void ParseNlRecord_MatchesImpacketPackedBlob()
    {
        byte[] blob = Convert.FromHexString(NlRecordHex);
        CachedCredential.NlRecord r = CachedCredential.ParseNlRecord(blob);

        Assert.Equal((ushort)26, r.UserLength);
        Assert.Equal((ushort)24, r.DomainNameLength);
        Assert.Equal((ushort)26, r.EffectiveNameLength);
        Assert.Equal((ushort)22, r.DnsDomainNameLength);
        Assert.Equal(1001u, r.UserId);
        Assert.Equal(513u, r.PrimaryGroupId);
        Assert.Equal(1u, r.GroupCount);
        Assert.Equal(0x10u, r.Revision);
        Assert.Equal(1u, r.Flags);
        Assert.True(r.IsEncrypted);
        Assert.Equal("000102030405060708090a0b0c0d0e0f", Convert.ToHexString(r.Iv).ToLowerInvariant());
        Assert.Equal("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Convert.ToHexString(r.Ch).ToLowerInvariant());
        Assert.Equal(new string('c', 64), Convert.ToHexString(r.EncryptedData).ToLowerInvariant());
    }
}

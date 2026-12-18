using DotNetPacket.Protocols.Krb5;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// MIT ccache (v4) read/write tests. The format is validated structurally and by round-trip; it is
/// also validated live against impacket's <c>describeTicket.py</c> (which parses a DotNetPacket-written
/// ccache — session key, principals and ticket flags — see docs/PORTING_STATUS.md).
/// </summary>
public class CcacheTests
{
    private static CcacheCredential SampleTgt() => new(
        ClientName: "Administrator", ClientRealm: "LAB.LOCAL",
        ServerName: "krbtgt/LAB.LOCAL", ServerRealm: "LAB.LOCAL",
        KeyType: 18, Key: Enumerable.Range(1, 32).Select(i => (byte)i).ToArray(),
        AuthTime: DateTimeOffset.FromUnixTimeSeconds(1_700_000_000),
        StartTime: DateTimeOffset.FromUnixTimeSeconds(1_700_000_010),
        EndTime: DateTimeOffset.FromUnixTimeSeconds(1_700_036_000),
        RenewTill: DateTimeOffset.FromUnixTimeSeconds(1_700_600_000),
        Flags: new byte[] { 0x50, 0xe1, 0x00, 0x00 },
        Ticket: Convert.FromHexString("6182010030820100a003020105"));

    [Fact]
    public void Build_StartsWithV4HeaderAndDeltaTime()
    {
        byte[] data = CCache.Build("Administrator", "LAB.LOCAL", new[] { SampleTgt() });
        // file_format_version 0x0504, headerlen 0x000c, tag 0x0001, taglen 0x0008, DeltaTime ffffffff 00000000.
        Assert.Equal("0504000c00010008ffffffff00000000",
            Convert.ToHexString(data.AsSpan(0, 16).ToArray()).ToLowerInvariant());
    }

    [Fact]
    public void BuildThenParse_RoundTrips()
    {
        CcacheCredential c = SampleTgt();
        byte[] data = CCache.Build("Administrator", "LAB.LOCAL", new[] { c });

        CCacheFile parsed = CCache.Parse(data);
        Assert.Equal("Administrator", parsed.DefaultClient);
        Assert.Equal("LAB.LOCAL", parsed.DefaultRealm);
        Assert.Single(parsed.Credentials);

        CcacheCredential r = parsed.Credentials[0];
        Assert.Equal(c.ClientName, r.ClientName);
        Assert.Equal(c.ServerName, r.ServerName);
        Assert.Equal(c.ServerRealm, r.ServerRealm);
        Assert.Equal(c.KeyType, r.KeyType);
        Assert.Equal(c.Key, r.Key);
        Assert.Equal(c.EndTime, r.EndTime);
        Assert.Equal(c.RenewTill, r.RenewTill);
        Assert.Equal(c.Flags, r.Flags);
        Assert.Equal(c.Ticket, r.Ticket);
    }

    [Fact]
    public void ToTgt_RecoversTheTgtCredential()
    {
        // A ccache with a service ticket and the TGT; ToTgt must pick the krbtgt credential.
        CcacheCredential st = SampleTgt() with { ServerName = "cifs/vm.lab.local", Ticket = new byte[] { 0x61, 0x00 } };
        byte[] data = CCache.Build("Administrator", "LAB.LOCAL", new[] { st, SampleTgt() });

        Tgt tgt = CCache.ToTgt(CCache.Parse(data));
        Assert.Equal("krbtgt/LAB.LOCAL", tgt.ServiceName);
        Assert.Equal(18, tgt.SessionKeyEtype);
        Assert.Equal(SampleTgt().Key, tgt.SessionKey);
        Assert.Equal("Administrator", tgt.User);
        Assert.Equal("LAB.LOCAL", tgt.Realm);
    }

    [Fact]
    public void FromTgt_UsesTheTgtFieldsIncludingFlags()
    {
        var tgt = new Tgt(
            Ticket: new byte[] { 1, 2, 3 }, SessionKeyEtype: 18, SessionKey: new byte[32],
            EndTime: DateTimeOffset.FromUnixTimeSeconds(1_700_036_000), Realm: "LAB.LOCAL", User: "svc",
            ServiceName: "krbtgt/LAB.LOCAL", TicketFlags: new byte[] { 0x40, 0x81, 0x00, 0x00 });

        CcacheCredential c = CCache.FromTgt(tgt);
        Assert.Equal("svc", c.ClientName);
        Assert.Equal("krbtgt/LAB.LOCAL", c.ServerName);
        Assert.Equal(new byte[] { 0x40, 0x81, 0x00, 0x00 }, c.Flags);
        Assert.Equal(tgt.Ticket, c.Ticket);
    }

    // --- kirbi (KRB-CRED) <-> ccache (ticket-converter / describe-ticket) ------------------------

    // A kirbi embeds the Ticket as a single DER value (KrbCred.Build validates it), so the kirbi
    // tests use a complete [APPLICATION 1] { INTEGER } rather than the deliberately-truncated
    // SampleTgt ticket fragment (the ccache format never re-parses the ticket bytes).
    private static CcacheCredential SampleTgtWithValidTicket() =>
        SampleTgt() with { Ticket = Convert.FromHexString("6103020105") };

    [Fact]
    public void KrbCred_BuildStartsWithTheKirbiApplicationTag()
    {
        byte[] kirbi = KrbCred.Build(new[] { SampleTgtWithValidTicket() });
        Assert.True(KrbCred.IsKirbi(kirbi));         // first byte 0x76 ([APPLICATION 22])
        Assert.False(KrbCred.IsCcache(kirbi));
        Assert.Equal(KrbCred.KirbiFileId, kirbi[0]);
    }

    [Fact]
    public void KrbCred_BuildThenParse_RoundTripsEveryField()
    {
        CcacheCredential c = SampleTgtWithValidTicket();
        byte[] kirbi = KrbCred.Build(new[] { c });

        IReadOnlyList<CcacheCredential> parsed = KrbCred.Parse(kirbi);
        Assert.Single(parsed);
        CcacheCredential r = parsed[0];
        Assert.Equal(c.ClientName, r.ClientName);
        Assert.Equal(c.ClientRealm, r.ClientRealm);
        Assert.Equal(c.ServerName, r.ServerName);
        Assert.Equal(c.ServerRealm, r.ServerRealm);
        Assert.Equal(c.KeyType, r.KeyType);
        Assert.Equal(c.Key, r.Key);
        Assert.Equal(c.Flags, r.Flags);
        Assert.Equal(c.Ticket, r.Ticket);
        // GeneralizedTime is whole-second, so the sample's exact-second times round-trip.
        Assert.Equal(c.AuthTime, r.AuthTime);
        Assert.Equal(c.StartTime, r.StartTime);
        Assert.Equal(c.EndTime, r.EndTime);
        Assert.Equal(c.RenewTill, r.RenewTill);
    }

    [Fact]
    public void CcacheToKirbiToCcache_PreservesTheTicketAndKeyExactly()
    {
        // The ticket-converter ccache->kirbi->ccache round trip must preserve the ticket DER and key
        // byte-for-byte (the correctness property validated live against impacket's ticketConverter).
        byte[] ccache = CCache.Build("Administrator", "LAB.LOCAL", new[] { SampleTgtWithValidTicket() });

        IReadOnlyList<CcacheCredential> viaKirbi = KrbCred.Parse(KrbCred.Build(CCache.Parse(ccache).Credentials));
        byte[] ccache2 = CCache.Build(viaKirbi[0].ClientName, viaKirbi[0].ClientRealm, viaKirbi);

        CcacheCredential orig = CCache.Parse(ccache).Credentials[0];
        CcacheCredential round = CCache.Parse(ccache2).Credentials[0];
        Assert.Equal(orig.Ticket, round.Ticket);
        Assert.Equal(orig.Key, round.Key);
        Assert.Equal(orig.ServerName, round.ServerName);
        Assert.Equal(orig.Flags, round.Flags);
    }

    [Fact]
    public void KrbCred_MultipleCredentials_PairEachTicketWithItsInfoByIndex()
    {
        CcacheCredential tgt = SampleTgtWithValidTicket();
        CcacheCredential st = SampleTgtWithValidTicket() with
        {
            ServerName = "cifs/vm.lab.local",
            Ticket = Convert.FromHexString("61030201ff"),
        };

        IReadOnlyList<CcacheCredential> parsed = KrbCred.Parse(KrbCred.Build(new[] { tgt, st }));
        Assert.Equal(2, parsed.Count);
        Assert.Equal("krbtgt/LAB.LOCAL", parsed[0].ServerName);
        Assert.Equal(tgt.Ticket, parsed[0].Ticket);
        Assert.Equal("cifs/vm.lab.local", parsed[1].ServerName);
        Assert.Equal(st.Ticket, parsed[1].Ticket);
    }
}

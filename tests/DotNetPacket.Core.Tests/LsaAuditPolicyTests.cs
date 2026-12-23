using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Offline parse checks for lsarpc LsarQueryInformationPolicy2 / PolicyAuditEventsInformation
/// (<see cref="Lsarpc.ParseAuditEvents"/>). The first stub is a real Samba DC reply captured in the
/// lab (auditing off, clean 0x00020000 referent + zero pad like Windows); the second is the same
/// union marshalled by stock impacket, which leaks uninitialized-memory low words/padding
/// (0x58dd / 0xbdbd / 0xbfbfbf). Both must decode identically — a correct walk tolerates either the
/// clean or the junk filler while reading AuditingMode (UCHAR, 4-byte realigned) and
/// MaximumAuditEventCount. Also validated live against the lab. No divergence — read-only recon.
/// </summary>
public class LsaAuditPolicyTests
{
    [Fact]
    public void ParsesSambaAuditingDisabled()
    {
        // Real Samba lab reply: referent, tag 2, AuditingMode 0, options NULL, count 0, ErrorCode 0.
        byte[] stub = Convert.FromHexString(
            "000002000200000000000000000000000000000000000000");

        LsaAuditPolicy audit = Lsarpc.ParseAuditEvents(stub);

        Assert.True(audit.Success);
        Assert.False(audit.AuditingEnabled);
        Assert.Equal(0u, audit.MaximumAuditEventCount);
        Assert.Empty(audit.CategoryOptions);
    }

    [Fact]
    public void ParsesImpacketJunkFillerReply()
    {
        // Stock impacket marshalling of the same union with AuditingMode=1, options NULL,
        // MaximumAuditEventCount=0x44 — note the 0x58dd/0xbdbd/0xbfbfbf uninitialized filler.
        byte[] stub = Convert.FromHexString(
            "dd5800000200bdbd01bfbfbf000000004400000000000000");

        LsaAuditPolicy audit = Lsarpc.ParseAuditEvents(stub);

        Assert.True(audit.Success);
        Assert.True(audit.AuditingEnabled);
        Assert.Equal(0x44u, audit.MaximumAuditEventCount);
        Assert.Empty(audit.CategoryOptions);
    }
}

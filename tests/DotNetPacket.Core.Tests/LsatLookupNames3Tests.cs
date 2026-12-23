using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Offline parse check for lsat LsarLookupNames3 (opnum 68), the name->SID call current Windows
/// clients use (<see cref="Lsat.ParseLookupNames3"/>). The stub is a real Samba DC reply captured in
/// the lab for a single-name lookup of "Administrator". It exercises the EX2 translated-SID path,
/// which returns a complete PRPC_SID per entry (S-1-5-21-...-500) rather than a domain index + RID.
/// Also validated live via rpc-lookupnames3. Faithful read-only recon; no divergence.
/// </summary>
public class LsatLookupNames3Tests
{
    [Fact]
    public void ParsesFullSidFromEx2Record()
    {
        // ReferencedDomains (LAB, S-1-5-21-903105593-1417118696-3764561777) + one EX2 entry whose
        // full SID is that domain SID with RID 500 (Administrator), SID_NAME_USE = User.
        // Verbatim 148-byte Samba lab reply (RefDomains LAB + one EX2 entry = Administrator RID 500).
        byte[] stub = Convert.FromHexString(
            "0400020001000000080002002000000001000000060008000c00020010" +
            "0002000400000000000000030000004c004100420000000400000001040000" +
            "00000005" + "15000000394cd435e883775471a762e0" +
            "0100000014000200010000000100000018000200000000000000000005000000" +
            "010500000000000515000000394cd435e883775471a762e0f4010000" +
            "0100000000000000");

        var resolved = Lsat.ParseLookupNames3(stub, new[] { "Administrator" });

        Assert.Single(resolved);
        Assert.Equal("Administrator", resolved[0].InputName);
        Assert.Equal(SidNameUse.User, resolved[0].Use);
        Assert.Equal("S-1-5-21-903105593-1417118696-3764561777-500", resolved[0].Sid);
    }
}

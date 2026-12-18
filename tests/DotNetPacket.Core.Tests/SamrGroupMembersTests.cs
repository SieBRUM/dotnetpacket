using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// SamrGetMembersInGroup (opnum 25) response parsing for the <c>net group &lt;name&gt;</c> path.
/// Asserted against the verbatim stub captured from the Samba AD DC lab for Domain Admins (RID 512).
/// </summary>
public class SamrGroupMembersTests
{
    // SAMPR_GET_MEMBERS_BUFFER referent, MemberCount=1, Members + Attributes array referents,
    // Members[MaxCount=1]=RID 500 (Administrator), Attributes[MaxCount=1]=0x7, then NTSTATUS 0.
    private const string MembersResp =
        "0000020001000000040002000800020001000000f4010000010000000700000000000000";

    [Fact]
    public void ParseMembersInGroup_PinsTheCapturedDomainAdminsMembers()
    {
        IReadOnlyList<SamrGroupMembership> members = Samr.ParseMembersInGroup(Convert.FromHexString(MembersResp));

        Assert.Single(members);
        Assert.Equal(500u, members[0].Rid);
        Assert.Equal(0x7u, members[0].Attributes);
    }

    [Fact]
    public void ParseMembersInGroup_NullBufferYieldsNoMembers()
    {
        // A NULL SAMPR_GET_MEMBERS_BUFFER pointer (referent 0) followed by NTSTATUS 0.
        IReadOnlyList<SamrGroupMembership> members = Samr.ParseMembersInGroup(Convert.FromHexString("0000000000000000"));
        Assert.Empty(members);
    }

    [Fact]
    public void ParseMembersInGroup_HandlesSeveralMembers()
    {
        // Synthetic two-member buffer: RIDs 500 + 1104, attributes 0x7 each.
        const string stub =
            "00000200" +           // buffer referent
            "02000000" +           // MemberCount = 2
            "04000200" +           // Members array referent
            "08000200" +           // Attributes array referent
            "02000000f401000050040000" + // Members[MaxCount=2] = 500, 1104
            "020000000700000007000000" + // Attributes[MaxCount=2] = 7, 7
            "00000000";            // NTSTATUS 0
        IReadOnlyList<SamrGroupMembership> members = Samr.ParseMembersInGroup(Convert.FromHexString(stub));

        Assert.Equal(2, members.Count);
        Assert.Equal(500u, members[0].Rid);
        Assert.Equal(1104u, members[1].Rid);
        Assert.All(members, m => Assert.Equal(0x7u, m.Attributes));
    }
}

using DotNetPacket.Protocols.Ldap;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Offline parse check for the RFC 4532 LDAP "Who am I?" extended response
/// (<see cref="LdapConnection.ParseWhoAmI"/>). The message is a hand-encoded ExtendedResponse carrying
/// an authzId in responseValue [11]; a correct decode proves the parser skips the optional
/// matchedDN/diagnosticMessage and reaches the [11] field. Also validated live against the lab
/// (u:LAB\Administrator). Faithful read-only recon; no wire divergence.
/// </summary>
public class LdapWhoAmITests
{
    [Fact]
    public void ParsesAuthzIdFromResponseValue()
    {
        // LDAPMessage { messageID 2, ExtendedResponse [APPLICATION 24] { success, "", "",
        //   responseValue [11] "u:LAB\Administrator" } }
        byte[] message = Convert.FromHexString(
            "302102010278" + "1c" + "0a0100" + "0400" + "0400" + "8b13" +
            "753a4c41425c41646d696e6973747261746f72");

        string authzId = LdapConnection.ParseWhoAmI(message);

        Assert.Equal(@"u:LAB\Administrator", authzId);
    }

    [Fact]
    public void ReturnsEmptyWhenNoResponseValue()
    {
        // Same, but no responseValue [11] field at all.
        byte[] message = Convert.FromHexString("300c020103" + "7807" + "0a0100" + "0400" + "0400");
        Assert.Equal(string.Empty, LdapConnection.ParseWhoAmI(message));
    }
}

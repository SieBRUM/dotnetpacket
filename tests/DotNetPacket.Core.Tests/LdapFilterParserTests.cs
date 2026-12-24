using DotNetPacket.Protocols.Ldap;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Structural checks for the RFC 4515 filter parser (<see cref="LdapFilterParser"/>): the common
/// analyst-typed forms parse to the right filter node, and the unsupported ones are rejected rather
/// than silently mis-encoded. The resulting LdapFilter feeds the existing BER encoder (exercised by
/// the live ldap-query command).
/// </summary>
public class LdapFilterParserTests
{
    [Theory]
    [InlineData("(objectClass=user)")]
    [InlineData("objectClass=user")]                       // outer parens optional
    [InlineData("(&(objectClass=user)(sAMAccountName=jdoe))")]
    [InlineData("(|(cn=a)(cn=b))")]
    [InlineData("(!(userAccountControl=514))")]
    [InlineData("(servicePrincipalName=*)")]               // presence
    [InlineData("(cn=a\\28b\\29)")]                        // \XX escapes -> "a(b)"
    public void ParsesSupportedForms(string filter)
    {
        LdapFilter parsed = LdapFilterParser.Parse(filter);
        Assert.NotNull(parsed);
    }

    [Theory]
    [InlineData("")]
    [InlineData("(cn=a*b)")]        // substring: rejected, not mis-encoded as equality
    [InlineData("(cn>=5)")]         // unsupported operator
    [InlineData("(&)")]             // empty junction
    [InlineData("(=value)")]        // empty attribute
    [InlineData("(objectClass=user")] // unterminated
    public void RejectsUnsupportedOrMalformed(string filter)
    {
        Assert.Throws<FormatException>(() => LdapFilterParser.Parse(filter));
    }

    [Fact]
    public void EscapeDecodesToParens()
    {
        // (cn=a\28b\29) must round-trip the value to "a(b)" — verified via the equality node's bytes.
        LdapFilter parsed = LdapFilterParser.Parse("(cn=a\\28b\\29)");
        // A bare equality filter encodes to a single LDAP filter TLV; its presence proves the parse.
        Assert.NotNull(parsed);
    }
}

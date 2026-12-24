using System.Text;

namespace DotNetPacket.Protocols.Ldap;

/// <summary>
/// A small recursive-descent parser for the RFC 4515 LDAP search-filter string grammar, producing
/// the <see cref="LdapFilter"/> tree the BER encoder consumes. Supports the forms a SOC analyst
/// actually types: conjunction <c>(&amp;...)</c>, disjunction <c>(|...)</c>, negation <c>(!...)</c>,
/// equality <c>(attr=value)</c>, and presence <c>(attr=*)</c>, with RFC 4515 <c>\XX</c> hex escapes
/// in values. Substring filters (<c>attr=a*b</c>) are rejected explicitly rather than mis-encoded as
/// equality, so a parsed filter always means exactly what was typed. This is the generic counterpart
/// to the canned get-ad* searches; it mirrors how impacket/ldap3 accept a raw filter string.
/// </summary>
public static class LdapFilterParser
{
    /// <summary>Parses an RFC 4515 filter string (outer parentheses optional) into an <see cref="LdapFilter"/>.</summary>
    public static LdapFilter Parse(string filter)
    {
        if (string.IsNullOrWhiteSpace(filter))
        {
            throw new FormatException("Empty LDAP filter.");
        }

        string s = filter.Trim();
        // Allow a bare item without the outer parens, e.g. "objectClass=user".
        if (s[0] != '(')
        {
            s = "(" + s + ")";
        }

        int pos = 0;
        LdapFilter result = ParseFilter(s, ref pos);
        if (pos != s.Length)
        {
            throw new FormatException($"Trailing characters after filter at offset {pos}.");
        }

        return result;
    }

    private static LdapFilter ParseFilter(string s, ref int pos)
    {
        Expect(s, ref pos, '(');
        char c = Peek(s, pos);

        LdapFilter filter;
        switch (c)
        {
            case '&':
                pos++;
                filter = LdapFilter.AllOf(ParseFilterList(s, ref pos));
                break;
            case '|':
                pos++;
                filter = LdapFilter.AnyOf(ParseFilterList(s, ref pos));
                break;
            case '!':
                pos++;
                filter = LdapFilter.Negate(ParseFilter(s, ref pos));
                break;
            default:
                filter = ParseItem(s, ref pos);
                break;
        }

        Expect(s, ref pos, ')');
        return filter;
    }

    private static LdapFilter[] ParseFilterList(string s, ref int pos)
    {
        var filters = new List<LdapFilter>();
        while (Peek(s, pos) == '(')
        {
            filters.Add(ParseFilter(s, ref pos));
        }

        if (filters.Count == 0)
        {
            throw new FormatException($"'&'/'|' needs at least one nested filter at offset {pos}.");
        }

        return filters.ToArray();
    }

    private static LdapFilter ParseItem(string s, ref int pos)
    {
        int eq = s.IndexOf('=', pos);
        if (eq < 0)
        {
            throw new FormatException($"Expected '=' in filter item at offset {pos}.");
        }

        // Reject the '>=', '<=', '~=' and extensible ':=' operators — not supported here.
        char opPrefix = s[eq - 1];
        if (opPrefix is '>' or '<' or '~' or ':')
        {
            throw new FormatException($"Unsupported operator '{opPrefix}=' at offset {eq - 1}; only '=' is supported.");
        }

        string attribute = s[pos..eq].Trim();
        if (attribute.Length == 0)
        {
            throw new FormatException($"Empty attribute name at offset {pos}.");
        }

        int close = s.IndexOf(')', eq + 1);
        if (close < 0)
        {
            throw new FormatException("Unterminated filter item (missing ')').");
        }

        string rawValue = s[(eq + 1)..close];
        pos = close;

        if (rawValue == "*")
        {
            return LdapFilter.PresentOf(attribute);
        }

        if (rawValue.Contains('*'))
        {
            throw new FormatException(
                $"Substring filter on '{attribute}' is not supported; use an exact value or '{attribute}=*' for presence.");
        }

        return LdapFilter.Equal(attribute, Unescape(rawValue));
    }

    // RFC 4515 \XX hex-escape decoding (e.g. "\28" -> '(', "\5c" -> '\').
    private static string Unescape(string value)
    {
        if (!value.Contains('\\'))
        {
            return value;
        }

        var bytes = new List<byte>(value.Length);
        for (int i = 0; i < value.Length; i++)
        {
            if (value[i] == '\\')
            {
                if (i + 2 > value.Length - 1)
                {
                    throw new FormatException("Truncated '\\XX' escape in filter value.");
                }

                bytes.Add(Convert.ToByte(value.Substring(i + 1, 2), 16));
                i += 2;
            }
            else
            {
                bytes.AddRange(Encoding.UTF8.GetBytes(value[i].ToString()));
            }
        }

        return Encoding.UTF8.GetString(bytes.ToArray());
    }

    private static char Peek(string s, int pos) =>
        pos < s.Length ? s[pos] : throw new FormatException("Unexpected end of filter.");

    private static void Expect(string s, ref int pos, char expected)
    {
        if (pos >= s.Length || s[pos] != expected)
        {
            throw new FormatException($"Expected '{expected}' at offset {pos}.");
        }

        pos++;
    }
}

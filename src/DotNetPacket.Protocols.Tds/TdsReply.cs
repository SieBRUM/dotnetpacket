using System.Text;
using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Tds;

/// <summary>One ERROR (0xAA) or INFO (0xAB) token from a TDS response (MS-TDS 2.2.7.10/2.2.7.14).</summary>
public sealed record TdsMessageToken(uint Number, byte Class, byte State, string Message, bool IsError);

/// <summary>
/// The parsed token stream from a LOGIN response (MS-TDS 2.2.7): whether a LOGINACK (0xAD) token was
/// present (login succeeded) and any ERROR/INFO messages. Port of the token walk in impacket's
/// <c>MSSQL.parseReply</c>, trimmed to what <c>login()</c> needs to decide success.
/// </summary>
public sealed class TdsReply
{
    public bool LoginAck { get; private init; }
    public IReadOnlyList<TdsMessageToken> Messages { get; private init; } = Array.Empty<TdsMessageToken>();

    /// <summary>True when the server accepted the login (a LOGINACK token was seen).</summary>
    public bool Success => LoginAck;

    /// <summary>The first ERROR token's message, if any (e.g. "Login failed for user '…'.").</summary>
    public string? FirstError => Messages.FirstOrDefault(m => m.IsError)?.Message;

    /// <summary>
    /// Walks the response payload's token stream. Length-prefixed tokens (ERROR/INFO/LOGINACK/ENVCHANGE)
    /// carry a 16-bit little-endian length; DONE tokens are fixed 12 bytes; an unrecognized token stops
    /// the walk (its length is unknown).
    /// </summary>
    public static TdsReply Parse(byte[] payload)
    {
        bool loginAck = false;
        var messages = new List<TdsMessageToken>();
        var r = new ByteReader(payload, ByteOrder.Little);

        while (r.Remaining >= 1)
        {
            byte token = r.ReadByte();
            switch (token)
            {
                case TdsConstants.TokenError:
                case TdsConstants.TokenInfo:
                {
                    if (r.Remaining < 2) { return Build(); }
                    ushort length = r.ReadUInt16();
                    if (r.Remaining < length) { return Build(); }
                    byte[] bodyBytes = r.ReadBytes(length);
                    messages.Add(ParseMessage(bodyBytes, isError: token == TdsConstants.TokenError));
                    break;
                }

                case TdsConstants.TokenLoginAck:
                {
                    loginAck = true;
                    if (r.Remaining < 2) { return Build(); }
                    ushort length = r.ReadUInt16();
                    if (r.Remaining < length) { return Build(); }
                    r.ReadBytes(length); // contents (interface/version/progname) not needed for success
                    break;
                }

                case TdsConstants.TokenEnvChange:
                {
                    if (r.Remaining < 2) { return Build(); }
                    ushort length = r.ReadUInt16();
                    if (r.Remaining < length) { return Build(); }
                    r.ReadBytes(length);
                    break;
                }

                case TdsConstants.TokenDone:
                case TdsConstants.TokenDoneProc:
                case TdsConstants.TokenDoneInProc:
                {
                    // DONE: Status(2) + CurCmd(2) + DoneRowCount(8) for TDS 7.2+.
                    if (r.Remaining < 12) { return Build(); }
                    r.ReadBytes(12);
                    break;
                }

                default:
                    // Unknown token: we can't know its length, so stop here.
                    return Build();
            }
        }

        return Build();

        TdsReply Build() => new() { LoginAck = loginAck, Messages = messages };
    }

    private static TdsMessageToken ParseMessage(byte[] body, bool isError)
    {
        var r = new ByteReader(body, ByteOrder.Little);
        uint number = r.ReadUInt32();
        byte state = r.ReadByte();
        byte cls = r.ReadByte();
        ushort msgTextLen = r.ReadUInt16(); // in UTF-16 characters
        int msgBytes = Math.Min(msgTextLen * 2, r.Remaining);
        string message = Encoding.Unicode.GetString(r.ReadBytes(msgBytes));
        return new TdsMessageToken(number, cls, state, message, isError);
    }
}

using System.Text;
using DotNetPacket.Protocols.Tds;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Byte-exact checks for the TDS LOGIN7 builder (<see cref="TdsLogin7"/>). Reference vectors are
/// produced by stock impacket (<c>tds.TDS_LOGIN.getData()</c>) with identical inputs, so a match
/// proves the fixed-header layout, the offset/length table, and the password obfuscation are faithful.
/// The CLI's realistic divergences (TDS 7.4, a non-static ClientId) are exercised separately.
/// </summary>
public class TdsLogin7Tests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    private static TdsLogin7 ImpacketShaped() => new()
    {
        TdsVersion = TdsConstants.Login7Version71, // impacket default 7.1
        PacketSize = 32763,
        ClientProgVer = 7,
        ClientPid = 123,
        OptionFlags1 = 0xE0,
        OptionFlags3 = 0x00,
        ClientId = Hex("010203040506"), // impacket's static fake MAC
        HostName = "WIN-CLIENT",
        AppName = "DotNetPacketLab",
        CltIntName = "DotNetPacketLab",
        ServerName = "sqlhost",
        Database = "master",
    };

    [Fact]
    public void SqlAuth_Login7_MatchesImpacketBytes()
    {
        TdsLogin7 login = ImpacketShaped();
        login.OptionFlags2 = (byte)(TdsOptionFlags2.InitLangFatal | TdsOptionFlags2.OdbcOn); // 0x03
        login.UserName = "sa";
        login.Password = "Passw0rd!";

        byte[] expected = Hex("de00000000000071fb7f0000000000077b00000000000000e003000000000000000000005e000a00720002007600090088000f00a600070000000000b4000f00d2000000d2000600010203040506de000000de000000de00000000000000570049004e002d0043004c00490045004e00540073006100a0a5b3a592a592a5d2a5a6a582a5e3a5b7a544006f0074004e00650074005000610063006b00650074004c0061006200730071006c0068006f007300740044006f0074004e00650074005000610063006b00650074004c00610062006d0061007300740065007200");

        Assert.Equal(expected, login.Build());
    }

    [Fact]
    public void IntegratedAuth_Login7_WithSspi_MatchesImpacketBytes()
    {
        TdsLogin7 login = ImpacketShaped();
        login.OptionFlags2 = (byte)(TdsOptionFlags2.InitLangFatal | TdsOptionFlags2.OdbcOn | TdsOptionFlags2.IntegratedSecurityOn); // 0x83
        // The exact NTLMSSP NEGOTIATE blob impacket places in SSPI (NtlmClient is tested elsewhere).
        login.Sspi = Hex("4e544c4d5353500001000000050288a2000000000000000000000000000000000a007c4f0000000f");

        byte[] expected = Hex("f000000000000071fb7f0000000000077b00000000000000e083000000000000000000005e000a00000000000000000072000f0090000700000000009e000f00bc000000bc000600010203040506c8002800f0000000f000000000000000570049004e002d0043004c00490045004e00540044006f0074004e00650074005000610063006b00650074004c0061006200730071006c0068006f007300740044006f0074004e00650074005000610063006b00650074004c00610062006d00610073007400650072004e544c4d5353500001000000050288a2000000000000000000000000000000000a007c4f0000000f");

        Assert.Equal(expected, login.Build());
    }

    [Fact]
    public void EncryptPassword_MatchesImpacketObfuscation()
    {
        // impacket MSSQL.encryptPassword("Passw0rd!".encode("utf-16le"))
        byte[] expected = Hex("a0a5b3a592a592a5d2a5a6a582a5e3a5b7a5");
        byte[] actual = TdsLogin7.EncryptPassword(Encoding.Unicode.GetBytes("Passw0rd!"));
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void ForClient_UsesRealisticDivergentDefaults()
    {
        TdsLogin7 login = TdsLogin7.ForClient("WS01", ".Net SqlClient Data Provider", "sqlhost", "master");

        Assert.Equal(TdsConstants.Login7Version74, login.TdsVersion); // 7.4, not impacket's 7.1
        Assert.Equal(0x08, login.OptionFlags3);                        // UNKNOWN_COLLATION_HANDLING for 7.4+

        // ClientId is not impacket's static 01:02:03:04:05:06, and is a unicast locally-administered MAC.
        Assert.NotEqual(Hex("010203040506"), login.ClientId);
        Assert.Equal(6, login.ClientId.Length);
        Assert.Equal(0x02, login.ClientId[0] & 0x03); // locally-administered set, multicast clear

        // Stable across calls on one host.
        Assert.Equal(login.ClientId, TdsLogin7.ForClient("x", "y", "z", null).ClientId);
    }

    [Fact]
    public void Reply_ParsesErrorToken()
    {
        // impacket tds.TDS_INFO_ERROR for "Login failed for user 'sa'." (number 18456, class 14).
        byte[] payload = Hex("aa500018480000010e1b004c006f00670069006e0020006600610069006c0065006400200066006f00720020007500730065007200200027007300610027002e0007530051004c0048004f0053005400000100");

        TdsReply reply = TdsReply.Parse(payload);

        Assert.False(reply.Success);
        Assert.Single(reply.Messages);
        Assert.Equal(18456u, reply.Messages[0].Number);
        Assert.Equal(14, reply.Messages[0].Class);
        Assert.True(reply.Messages[0].IsError);
        Assert.Equal("Login failed for user 'sa'.", reply.FirstError);
    }
}

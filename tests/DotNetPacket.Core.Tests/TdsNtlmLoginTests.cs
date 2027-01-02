using DotNetPacket.Protocols.Ntlm;
using DotNetPacket.Protocols.Tds;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Byte-exact checks for the TDS integrated / Windows-auth (NTLM) login path
/// (<see cref="TdsNtlmLogin"/>), the port of impacket's <c>tds.MSSQL.login(useWindowsAuth=True)</c>.
///
/// <para>The main vector is produced by stock impacket (<c>tds.TDS_LOGIN.getData()</c>) with the exact
/// fields impacket's windows-auth branch sets, and — crucially — with the <c>SSPI</c> field pinned to a
/// FIXED NTLMSSP NEGOTIATE (Type 1) blob. Our <c>NtlmClient.CreateNegotiate()</c> is deterministic (no
/// timestamp/random in a Type 1), so the same blob is reproduced on both sides; the test asserts that
/// first, then asserts the whole LOGIN7 is byte-identical. The match therefore proves the LOGIN7
/// offset/length framing around the SSPI field (the tricky part) matches impacket, with the SSPI payload
/// held constant. The repo's realistic LOGIN7 divergences (TDS 7.4, stable ClientId) are
/// <see cref="TdsLogin7"/>'s and are covered by its own tests; here ClientId is pinned to impacket's
/// static MAC so the vector is reproducible.</para>
///
/// <para>Reference vectors were generated offline with impacket 0.13.1 using the Python snippets quoted
/// beside each literal. Sample/lab values only (host "LABSQL", app ".Net SqlClient Data Provider").</para>
/// </summary>
public class TdsNtlmLoginTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    // The deterministic NTLMSSP NEGOTIATE (Type 1) our NtlmClient emits (flags 0xA2088297 + Win11
    // 24H2 version block). Pinned here and fed to impacket as login["SSPI"] so the KAT is reproducible.
    private const string Type1Hex =
        "4e544c4d5353500001000000978208a2000000002800000000000000280000000a00f4650000000f";

    // impacket windows-auth LOGIN7 for host "LABSQL", app ".Net SqlClient Data Provider",
    // server "sqlhost", db "master", TDS 7.4, PacketSize 32763, ClientPID 0, ClientID 01..06,
    // OptionFlags2 = TDS_INIT_LANG_FATAL|TDS_ODBC_ON|TDS_INTEGRATED_SECURITY_ON (0x83), SSPI = Type1Hex.
    //
    //   from impacket import tds; import binascii
    //   t1 = binascii.unhexlify("4e544c4d5353500001000000178288a2...0a00614a0000000f")
    //   login = tds.TDS_LOGIN()
    //   login["TDSVersion"]=0x04000074; login["PacketSize"]=32763; login["ClientProgVer"]=7
    //   login["ClientPID"]=0; login["OptionFlags1"]=0xE0
    //   login["OptionFlags2"]=tds.TDS_INIT_LANG_FATAL|tds.TDS_ODBC_ON|tds.TDS_INTEGRATED_SECURITY_ON
    //   login["HostName"]="LABSQL".encode("utf-16le")
    //   login["AppName"]=".Net SqlClient Data Provider".encode("utf-16le")
    //   login["CltIntName"]=login["AppName"]; login["ServerName"]="sqlhost".encode("utf-16le")
    //   login["Database"]="master".encode("utf-16le"); login["UserName"]=""; login["Password"]=""
    //   login["SSPI"]=t1; login["Length"]=len(login.getData()); print(login.getData().hex())
    private const string ImpacketLogin7Hex =
        "1c01000004000074fb7f0000000000070000000000000000e083000800000000000000005e00060000000000000000006a001c00a200070000000000b0001c00e8000000e8000600010203040506f40028001c0100001c010000000000004c0041004200530051004c002e004e00650074002000530071006c0043006c00690065006e007400200044006100740061002000500072006f0076006900640065007200730071006c0068006f00730074002e004e00650074002000530071006c0043006c00690065006e007400200044006100740061002000500072006f00760069006400650072006d00610073007400650072004e544c4d5353500001000000978208a2000000002800000000000000280000000a00f4650000000f";

    // A deterministic NTLMSSP CHALLENGE (Type 2) (server challenge 1122334455667788, target info =
    // DnsComputerName "labsql.lab.local" + Timestamp + EOL), and that same blob wrapped in a server
    // SSPI reply: struct.pack('<BH', 0xED, len(blob)) + blob  (TDS_SSPI_TOKEN + <H length>).
    private const string ChallengeHex =
        "4e544c4d5353500002000000000000000000000001028800112233445566778800000000000000003400340030000000030020006c0061006200730071006c002e006c00610062002e006c006f00630061006c000700080000005af64cf5d40100000000";
    private const string ServerReplyHex =
        "ed64004e544c4d5353500002000000000000000000000001028800112233445566778800000000000000003400340030000000030020006c0061006200730071006c002e006c00610062002e006c006f00630061006c000700080000005af64cf5d40100000000";

    private static byte[] FixedType1()
    {
        byte[] t1 = new NtlmClient().CreateNegotiate();
        // Pin the Type 1 so the LOGIN7 vector stays reproducible; a change here localises the failure.
        Assert.Equal(Hex(Type1Hex), t1);
        return t1;
    }

    [Fact]
    public void WindowsAuthLogin7_MatchesImpacketBytes()
    {
        byte[] type1 = FixedType1();

        TdsLogin7 login = TdsNtlmLogin.BuildLogin7(
            "LABSQL", ".Net SqlClient Data Provider", "sqlhost", "master", type1);
        login.ClientId = Hex("010203040506"); // pin to impacket's static MAC for a reproducible vector

        Assert.Equal(Hex(ImpacketLogin7Hex), login.Build());
    }

    [Fact]
    public void WindowsAuthLogin7_SetsIntegratedSecurityAndEmptyCredentials()
    {
        TdsLogin7 login = TdsNtlmLogin.BuildLogin7(
            "LABSQL", ".Net SqlClient Data Provider", "sqlhost", "master", FixedType1());

        // INTEGRATED_SECURITY_ON (0x80) set, alongside impacket's INIT_LANG_FATAL|ODBC_ON -> 0x83.
        Assert.Equal(TdsOptionFlags2.IntegratedSecurityOn,
            (byte)(login.OptionFlags2 & TdsOptionFlags2.IntegratedSecurityOn));
        Assert.Equal(
            (byte)(TdsOptionFlags2.InitLangFatal | TdsOptionFlags2.OdbcOn | TdsOptionFlags2.IntegratedSecurityOn),
            login.OptionFlags2);

        // Username/password empty (credentials ride in the NTLM exchange); SSPI carries the Type 1.
        Assert.Equal(string.Empty, login.UserName);
        Assert.Equal(string.Empty, login.Password);
        Assert.Equal(Hex(Type1Hex), login.Sspi);

        // Realistic client defaults from TdsLogin7.ForClient are preserved.
        Assert.Equal(TdsConstants.Login7Version74, login.TdsVersion);
        Assert.Equal(0x08, login.OptionFlags3);
    }

    [Fact]
    public void BuildLogin7_ZeroLengthUserAndPasswordInOffsetTable()
    {
        byte[] data = TdsNtlmLogin
            .BuildLogin7("LABSQL", ".Net SqlClient Data Provider", "sqlhost", "master", FixedType1())
            .Build();

        // LOGIN7 fixed header: Length(4) then scalars up to ClientLCID at offset 36; the offset/length
        // table begins at 36. HostName off/len (36..39), then UserName off/len (40..43), Password (44..47).
        ushort userNameLen = (ushort)(data[42] | (data[43] << 8));
        ushort passwordLen = (ushort)(data[46] | (data[47] << 8));
        Assert.Equal(0, userNameLen);
        Assert.Equal(0, passwordLen);

        // UserNameOffset / PasswordOffset are forced to 0 when empty (impacket getData()).
        ushort userNameOff = (ushort)(data[40] | (data[41] << 8));
        ushort passwordOff = (ushort)(data[44] | (data[45] << 8));
        Assert.Equal(0, userNameOff);
        Assert.Equal(0, passwordOff);
    }

    [Fact]
    public void ExtractChallenge_StripsTdsSspiTokenHeader()
    {
        // The server reply (TDS_SSPI_TOKEN 0xED + <H length> + blob) yields just the NTLM CHALLENGE.
        Assert.Equal(Hex(ChallengeHex), TdsNtlmLogin.ExtractChallenge(Hex(ServerReplyHex)));

        // A bare NTLMSSP token (no TDS token wrapper) is passed through unchanged.
        Assert.Equal(Hex(ChallengeHex), TdsNtlmLogin.ExtractChallenge(Hex(ChallengeHex)));
    }

    [Fact]
    public void BuildSspiAuthenticate_ExtractsChallengeThenDelegates()
    {
        byte[] seen = Array.Empty<byte>();
        byte[] marker = { 0xDE, 0xAD, 0xBE, 0xEF };

        byte[] result = TdsNtlmLogin.BuildSspiAuthenticate(Hex(ServerReplyHex), ch =>
        {
            seen = ch;
            return marker;
        });

        Assert.Equal(Hex(ChallengeHex), seen);   // delegate receives the stripped Type 2 challenge
        Assert.Equal(marker, result);            // and its Type 3 output is returned verbatim
    }

    [Fact]
    public void BuildSspiAuthenticate_WithNtlmClient_ProducesNtlmAuthenticate()
    {
        var ntlm = new NtlmClient { TargetSpnService = TdsNtlmLogin.MssqlSpnService };
        ntlm.CreateNegotiate(); // the NEGOTIATE the LOGIN7 SSPI carried, remembered for the MIC

        byte[] type3 = TdsNtlmLogin.BuildSspiAuthenticate(
            Hex(ServerReplyHex),
            ch => ntlm.CreateAuthenticate(ch, "LAB", "sqluser", "Passw0rd!").Message);

        // The TDS_SSPI body is a well-formed NTLMSSP AUTHENTICATE (Type 3).
        Assert.Equal(Ntlm.Signature, type3[..8]);
        Assert.Equal(Ntlm.AuthenticateMessage, BitConverter.ToUInt32(type3, 8));
    }
}

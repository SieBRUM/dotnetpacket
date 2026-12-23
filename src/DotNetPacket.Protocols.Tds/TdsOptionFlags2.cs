namespace DotNetPacket.Protocols.Tds;

/// <summary>
/// LOGIN7 OptionFlags2 bit values (MS-TDS 2.2.6.4). Mirrors impacket's <c>tds</c> constants;
/// <c>MSSQL.login</c> sets INIT_LANG_FATAL | ODBC_ON, adding INTEGRATED_SECURITY_ON for Windows auth.
/// </summary>
public static class TdsOptionFlags2
{
    public const byte InitLangFatal = 0x01;
    public const byte OdbcOn = 0x02;
    public const byte IntegratedSecurityOn = 0x80;
}

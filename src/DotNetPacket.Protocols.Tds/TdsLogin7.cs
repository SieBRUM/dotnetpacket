using System.Security.Cryptography;
using System.Text;
using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Tds;

/// <summary>
/// The TDS7 LOGIN7 message (MS-TDS 2.2.6.4): a 94-byte fixed header of scalar fields and
/// offset/length descriptors, followed by a variable-length data block holding the UTF-16LE
/// host/user/password/app/server/library/language/database strings and the optional SSPI
/// (NTLM) blob. Port of impacket's <c>tds.TDS_LOGIN</c> (<c>MSSQL.login</c>/<c>kerberosLogin</c>),
/// the packet <c>mssqlclient.py</c> sends after PRELOGIN.
///
/// <para>Two authentication shapes are supported: local SQL auth (UserName + obfuscated Password,
/// empty SSPI) and integrated/Windows auth (empty UserName/Password, SSPI = an NTLMSSP token,
/// with <see cref="TdsOptionFlags2.IntegratedSecurityOn"/> set).</para>
/// </summary>
public sealed class TdsLogin7
{
    /// <summary>Fixed LOGIN7 header size (bytes) before the variable-length payload — impacket's index=94.</summary>
    public const int FixedHeaderSize = 94;

    /// <summary>TDSVersion, written big-endian like impacket's <c>&gt;L</c>. Default TDS 7.4 (modern Windows).</summary>
    public uint TdsVersion { get; set; } = TdsConstants.Login7Version74;

    /// <summary>Negotiated packet size (impacket default 32763).</summary>
    public uint PacketSize { get; set; } = 32763;

    /// <summary>Client program version, written big-endian (impacket's constant <c>7</c>).</summary>
    public uint ClientProgVer { get; set; } = 7;

    /// <summary>Client process id.</summary>
    public uint ClientPid { get; set; }

    /// <summary>Connection id (0 for a new connection).</summary>
    public uint ConnectionId { get; set; }

    public byte OptionFlags1 { get; set; } = 0xE0;
    public byte OptionFlags2 { get; set; }
    public byte TypeFlags { get; set; }
    public byte OptionFlags3 { get; set; }

    public int ClientTimeZone { get; set; }
    public uint ClientLcid { get; set; }

    /// <summary>6-byte client identifier (a NIC MAC on Windows). Impacket hardcodes 01:02:03:04:05:06.</summary>
    public byte[] ClientId { get; set; } = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 };

    public string HostName { get; set; } = string.Empty;
    public string UserName { get; set; } = string.Empty;

    /// <summary>Plaintext password; packed obfuscated via <see cref="EncryptPassword"/>. Empty for SSPI auth.</summary>
    public string Password { get; set; } = string.Empty;

    public string AppName { get; set; } = string.Empty;
    public string ServerName { get; set; } = string.Empty;
    public string CltIntName { get; set; } = string.Empty;
    public string Language { get; set; } = string.Empty;
    public string Database { get; set; } = string.Empty;

    /// <summary>The SSPI (NTLMSSP) token for integrated auth; empty for SQL auth.</summary>
    public byte[] Sspi { get; set; } = Array.Empty<byte>();

    /// <summary>
    /// MS-TDS password obfuscation (not encryption): swap each byte's nibbles then XOR 0xA5.
    /// Byte-identical to impacket's <c>MSSQL.encryptPassword</c>. The input is the UTF-16LE password.
    /// </summary>
    public static byte[] EncryptPassword(ReadOnlySpan<byte> utf16lePassword)
    {
        var outBytes = new byte[utf16lePassword.Length];
        for (int i = 0; i < utf16lePassword.Length; i++)
        {
            int x = utf16lePassword[i];
            outBytes[i] = (byte)((((x & 0x0F) << 4) + ((x & 0xF0) >> 4)) ^ 0xA5);
        }

        return outBytes;
    }

    /// <summary>Serializes the LOGIN7 message, computing every offset/length and the leading total Length.</summary>
    public byte[] Build()
    {
        if (ClientId.Length != 6)
        {
            throw new InvalidOperationException("ClientId must be 6 bytes.");
        }

        byte[] host = Encoding.Unicode.GetBytes(HostName);
        byte[] user = Encoding.Unicode.GetBytes(UserName);
        byte[] pwd = Password.Length == 0
            ? Array.Empty<byte>()
            : EncryptPassword(Encoding.Unicode.GetBytes(Password));
        byte[] app = Encoding.Unicode.GetBytes(AppName);
        byte[] server = Encoding.Unicode.GetBytes(ServerName);
        byte[] cltInt = Encoding.Unicode.GetBytes(CltIntName);
        byte[] lang = Encoding.Unicode.GetBytes(Language);
        byte[] db = Encoding.Unicode.GetBytes(Database);
        byte[] sspi = Sspi;

        // Offsets follow impacket's getData() layout exactly (fixed header first, then each blob).
        int index = FixedHeaderSize;
        int hostOffset = index; index += host.Length;
        int userOffset = user.Length != 0 ? index : 0; index += user.Length;
        int pwdOffset = pwd.Length != 0 ? index : 0; index += pwd.Length;
        int appOffset = index; index += app.Length;
        int serverOffset = index; index += server.Length;
        // ExtensionOffset/Length stay 0: impacket's _build_feature_ext() returns empty, so no FeatureExt block.
        int cltIntOffset = index; index += cltInt.Length;
        int langOffset = index; index += lang.Length;
        int dbOffset = index; index += db.Length;
        int sspiOffset = index; index += sspi.Length;
        int atchOffset = index; // AtchDBFile/ChangePassword are always empty here.
        int changePwOffset = index;

        var w = new ByteWriter(ByteOrder.Little);

        // Length is filled in after the body is known; reserve its slot by writing a placeholder.
        var body = new ByteWriter(ByteOrder.Little);
        body.WriteUInt32(TdsVersion, ByteOrder.Big);      // >L
        body.WriteUInt32(PacketSize);
        body.WriteUInt32(ClientProgVer, ByteOrder.Big);   // >L
        body.WriteUInt32(ClientPid);
        body.WriteUInt32(ConnectionId);
        body.WriteByte(OptionFlags1);
        body.WriteByte(OptionFlags2);
        body.WriteByte(TypeFlags);
        body.WriteByte(OptionFlags3);
        body.WriteUInt32((uint)ClientTimeZone);
        body.WriteUInt32(ClientLcid);

        void OffLen(int offset, int charCount)
        {
            body.WriteUInt16((ushort)offset);
            body.WriteUInt16((ushort)charCount);
        }

        OffLen(hostOffset, host.Length / 2);
        OffLen(userOffset, user.Length / 2);
        OffLen(pwdOffset, pwd.Length / 2);
        OffLen(appOffset, app.Length / 2);
        OffLen(serverOffset, server.Length / 2);
        OffLen(0, 0);                                     // Extension (unused)
        OffLen(cltIntOffset, cltInt.Length / 2);
        OffLen(langOffset, lang.Length / 2);
        OffLen(dbOffset, db.Length / 2);
        body.WriteBytes(ClientId);
        // SSPI length is a byte count (capped at 0xFFFF; the real length rides in SSPILongLength).
        body.WriteUInt16((ushort)sspiOffset);
        body.WriteUInt16((ushort)Math.Min(sspi.Length, 0xFFFF));
        OffLen(atchOffset, 0);                            // AtchDBFile (unused)
        OffLen(changePwOffset, 0);                        // ChangePassword (unused)
        body.WriteUInt32(sspi.Length > 0xFFFF ? (uint)sspi.Length : 0); // SSPILongLength

        body.WriteBytes(host);
        body.WriteBytes(user);
        body.WriteBytes(pwd);
        body.WriteBytes(app);
        body.WriteBytes(server);
        body.WriteBytes(cltInt);
        body.WriteBytes(lang);
        body.WriteBytes(db);
        body.WriteBytes(sspi);
        // AtchDBFile + ChangePassword are empty.

        byte[] bodyBytes = body.ToArray();
        uint totalLength = (uint)(bodyBytes.Length + 4); // + the leading Length field itself
        w.WriteUInt32(totalLength);
        w.WriteBytes(bodyBytes);
        return w.ToArray();
    }

    /// <summary>
    /// Builds a LOGIN7 with realistic modern-Windows-client defaults that are deliberately divergent
    /// from impacket's static tells (see docs/WIRE_DIFF.md): TDS 7.4 (not 7.1), a stable per-machine
    /// locally-administered <see cref="ClientId"/> MAC (not 01:02:03:04:05:06), and OptionFlags2 =
    /// INIT_LANG_FATAL | ODBC_ON as impacket's <c>login()</c> sets. Caller then fills the auth fields.
    /// </summary>
    public static TdsLogin7 ForClient(string hostName, string appName, string serverName, string? database)
    {
        var login = new TdsLogin7
        {
            TdsVersion = TdsConstants.Login7Version74,
            // TDS &gt;= 7.4 sets OptionFlags3 bit 0x08 (UNKNOWN_COLLATION_HANDLING), per impacket getData().
            OptionFlags3 = 0x08,
            OptionFlags2 = TdsOptionFlags2.InitLangFatal | TdsOptionFlags2.OdbcOn,
            HostName = hostName,
            AppName = appName,
            CltIntName = appName,
            ServerName = serverName,
            Database = database ?? string.Empty,
            ClientId = StableClientId(),
        };
        return login;
    }

    /// <summary>
    /// A stable-per-machine 6-byte client id with the locally-administered bit set and the multicast bit
    /// cleared — a realistic unicast MAC shape, unlike impacket's fixed 01:02:03:04:05:06. Derived from the
    /// machine id/hostname like <c>Smb2ClientIdentity</c>, so it persists across runs on one host.
    /// </summary>
    public static byte[] StableClientId()
    {
        string seed = Environment.MachineName;
        try
        {
            if (File.Exists("/etc/machine-id"))
            {
                seed = File.ReadAllText("/etc/machine-id").Trim();
            }
        }
        catch
        {
            // fall back to the hostname
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes("DotNetPacket-TdsClientId\0" + seed));
        var mac = new byte[6];
        Array.Copy(hash, mac, 6);
        mac[0] = (byte)((mac[0] & 0xFE) | 0x02); // clear multicast (bit0), set locally-administered (bit1)
        return mac;
    }
}

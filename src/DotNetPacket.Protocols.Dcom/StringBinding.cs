namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// STRINGBINDING (MS-DCOM 2.2.19.3): one network binding inside a DUALSTRINGARRAY — a tower id
/// (protocol sequence; 7 = ncacn_ip_tcp) and a UTF-16LE network address (host, optionally with a
/// <c>[port]</c> suffix). Port of impacket <c>dcomrt.STRINGBINDING</c>.
/// </summary>
public sealed record StringBinding(ushort TowerId, string NetworkAddr);

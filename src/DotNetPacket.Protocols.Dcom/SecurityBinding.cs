namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// SECURITYBINDING (MS-DCOM 2.2.19.4): one security binding inside a DUALSTRINGARRAY — an
/// authentication service id, a reserved word, and a UTF-16LE principal name. Port of impacket
/// <c>dcomrt.SECURITYBINDING</c>.
/// </summary>
public sealed record SecurityBinding(ushort AuthnSvc, ushort Reserved, string PrincipalName);

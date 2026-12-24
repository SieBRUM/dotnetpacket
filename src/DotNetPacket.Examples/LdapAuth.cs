using DotNetPacket.Protocols.Krb5;
using DotNetPacket.Protocols.Ldap;
using DotNetPacket.Protocols.Ntlm;
using DotNetPacket.Protocols.Smb;

namespace DotNetPacket.Examples;

/// <summary>
/// Shared authentication for the LDAP examples (GetADUsers, GetADComputers, findDelegation,
/// GetLAPSPassword, …). Honors the impacket-style global options: a simple bind by default, or a
/// Kerberos GSS-SPNEGO bind when <c>-k</c> is set (ticket for <c>ldap/&lt;host&gt;</c>, same AP-REQ
/// token the SMB path uses), with <c>-target-ip</c> separating the connect address from the SPN host.
/// </summary>
internal static class LdapAuth
{
    /// <summary>
    /// Connects to the DC (connecting to <c>-target-ip</c> when set, else <paramref name="host"/>) and
    /// binds. With <c>-k</c> it performs a Kerberos GSS-SPNEGO bind; otherwise a simple bind of
    /// <c>user@domain</c>. The caller inspects <paramref name="bind"/> for success.
    /// </summary>
    public static LdapConnection ConnectAndBind(
        string host, int port, string bindName, string password, string domainFqdn, out LdapBindResponse bind)
    {
        string connectHost = Smb2Client.TargetIpOverride ?? host;

        // -ldaps: connect over TLS. If the caller left the default 389, use the LDAPS port 636.
        bool ldaps = GlobalOptions.UseLdaps;
        LdapConnection ldap = ldaps
            ? LdapConnection.ConnectTls(connectHost, port == 389 ? 636 : port, host)
            : LdapConnection.Connect(connectHost, port);

        if (Smb2Client.UseKerberos)
        {
            string user = bindName.Contains('@') ? bindName[..bindName.IndexOf('@')] : bindName;
            // The Kerberos SPN uses the DC's registered name (ldap/<fqdn>), not the connect IP, so
            // -dc-host overrides the host for the SPN when connecting by address. The KDC/TGT traffic
            // still goes to a reachable address (connectHost / -dc-ip).
            string spnHost = Smb2Client.DcHostOverride ?? host;
            string kdcHost = Smb2Client.KerberosKdc ?? connectHost;
            // Over TLS the channel is already sealed, so don't stack a GSS seal on top of it.
            bind = KerberosBind(ldap, spnHost, kdcHost, domainFqdn, user, password, seal: !ldaps);
        }
        else if (ldaps || GlobalOptions.LdapSimpleBind)
        {
            // Under TLS the channel already protects the password, and -ldap-simple-bind forces the
            // cleartext path explicitly; otherwise we never send a bare password over plaintext 389.
            bind = ldap.SimpleBind(bindName, password);
        }
        else
        {
            // Default on plaintext 389: a GSS-SPNEGO (NTLM) sign-and-seal bind, as a real Windows LDAP
            // client and impacket (signing=True) do — the password never crosses the wire in cleartext
            // and the DC's LDAP-signing policy is satisfied. The NTLMv2 domain is the FQDN, exactly as
            // the validated SMB login path passes it (Samba accepts it). user/domain split off bindName.
            string user = bindName.Contains('@') ? bindName[..bindName.IndexOf('@')] : bindName;
            bind = ldap.NtlmBind(user, password, domainFqdn);
        }

        // After a successful bind, a real Windows LDAP client issues a RootDSE query for
        // defaultNamingContext to discover the domain DN before it enumerates (MS-ADTS 3.1.1.3.2.1).
        // impacket's recon examples never send this probe. Emit it too (observable + divergent); it
        // rides the bound/sealed channel like every other search. Best-effort: a failure here must not
        // break the command — the callers derive their search base from the supplied domain regardless.
        if (bind.Success)
        {
            try
            {
                string? dn = ldap.ProbeDefaultNamingContext();
                if (dn is not null)
                {
                    Console.Error.WriteLine($"[ldap] RootDSE defaultNamingContext = {dn}");
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[ldap] RootDSE probe skipped: {ex.Message}");
            }
        }

        return ldap;
    }

    private static LdapBindResponse KerberosBind(
        LdapConnection ldap, string spnHost, string kdcHost, string domainFqdn, string user, string password, bool seal = true)
    {
        string realm = domainFqdn.ToUpperInvariant();
        string kdc = kdcHost;

        // A service ticket for ldap/<host>, then a mutual-auth GSS AP-REQ wrapped in SPNEGO (MS KRB5).
        // Mutual auth makes the DC return an AP-REP carrying an acceptor subkey, which (per [MS-KILE]
        // 3.1.1.2) is the GSS context key the sealed LDAP traffic keys on. Overpass-the-hash via
        // -hashes (RC4) / -aesKey (AES).
        ServiceTicket st = KerberosClient.GetServiceTicketForSpn(
            kdc, realm, user, password, NtlmClient.NtHashOverride, Smb2Client.KerberosAesKey, $"ldap/{spnHost}");

        KerberosApReq apReq = KerberosGss.BuildApReqToken(st, mutualAuth: true, gssFlags: KerberosGss.LdapGssFlags | 0x02);
        byte[] token = Spnego.WrapKerberosInitialToken(apReq.GssToken);

        LdapBindResponse r = ldap.SaslBind("GSS-SPNEGO", token);
        if (r.SaslInProgress)
        {
            // The DC asked for another leg; complete the SASL handshake with an empty continuation token.
            r = ldap.SaslBind("GSS-SPNEGO", Array.Empty<byte>());
        }

        if (r.Success && seal)
        {
            // Recover the acceptor subkey from the AP-REP in the server's SASL creds and seal with it.
            byte[] responseToken = Spnego.ExtractResponseToken(r.ServerSaslCreds);
            KerberosSubkey? subkey = KerberosApRep.ExtractSubkey(responseToken, st.SessionKey, st.SessionKeyEtype);
            byte[] sealKey = subkey?.Key ?? st.SessionKey;
            int sealEtype = subkey?.Etype ?? st.SessionKeyEtype;
            ldap.EnableSealing(new KerberosLdapSealer(new KerberosGssContext(sealKey, sealEtype)));
        }

        return r;
    }

    /// <summary>Adapts <see cref="KerberosGssContext"/> to the LDAP seal layer (keeps Krb5 out of the Ldap project).</summary>
    private sealed class KerberosLdapSealer : ILdapSealer
    {
        private readonly KerberosGssContext _gss;

        public KerberosLdapSealer(KerberosGssContext gss) => _gss = gss;

        public byte[] Wrap(byte[] ldapMessage) => _gss.Wrap(ldapMessage);

        public byte[] Unwrap(byte[] token) => _gss.Unwrap(token);
    }
}

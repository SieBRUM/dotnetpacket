# Porting status

Tracker for the impacket → DotNetPacket port. Tick items as they land, add rows as
you discover more. Keep it honest: "done" means ported **and** tested.

Legend: `[x]` done · `[~]` in progress · `[ ]` not started

## Foundation (`DotNetPacket.Core`)

- [x] `ByteOrder`
- [x] `ByteReader` / `ByteWriter` (ints, blobs, ASCIIZ/UnicodeZ, seekable)
- [x] `FieldKind`, `FieldAttribute`
- [x] `NetStructure` (declarative + manual-override)
- [x] `Hex` dump helper
- [ ] Bit-field support (impacket `'B=...'` bit packing) — add when first needed
- [ ] NDR primitives for DCERPC (alignment, referents) — large; design before porting

## Transport (`DotNetPacket.Transport`)

- [x] `DirectTcpTransport` — SMB Direct TCP / NetBIOS 4-byte message framing
- [x] **Proxy support** (`DotNetPacket.Core.Net.ProxyConnector` / `ProxyEndpoint`) — every transport
      (SMB, LDAP, Kerberos-TCP, DCERPC-TCP, TDS) connects through one chokepoint that optionally
      tunnels via **SOCKS5 (+user/pass), SOCKS4a, SOCKS4 or HTTP CONNECT (+Basic)**. Driven by the
      global `-proxy <url>` option — the built-in `proxychains` equivalent — and compatible with
      Proxynator (connects by hostname so far-side DNS works). The target name is handed to the proxy
      (SOCKS5 domain / SOCKS4a / CONNECT host). Validated live: full SMB2 + DCERPC `rpc-shares` through
      an in-process/loopback SOCKS5 proxy (handshake visible in `dotnetpacket-proxy.pcap`), including
      combined with pass-the-hash. Unit-tested (URL parsing + an end-to-end SOCKS5 tunnel).
- [ ] Async variants / cancellation (add if a scenario needs it)

## Protocol structures

### SMB / NetBIOS (`DotNetPacket.Protocols.Smb`)

- [x] `Smb2Header` (SMB2/3, 64-byte) — impacket `smb3structs.SMB2Packet`
- [x] `Smb2NegotiateRequest` (+ 3.1.1 preauth & encryption contexts) — realistic Win10/11 defaults
- [x] `Smb2NegotiateResponse` (parse: dialect, caps, SPNEGO buffer)
- [x] `Smb2Client.Negotiate` — live NEGOTIATE over `DirectTcpTransport`
- [x] `SmbHeader` (SMBv1, legacy) — impacket `smb.SMB.SMBHeader`
- [x] `NetBiosSessionHeader` — RFC 1002 (16-bit length simplification)
- [x] SMB 3.1.1 negotiate contexts: compression, netname, signing (see REALISM.md) — a modern
      Windows 10/11 client sends five negotiate contexts; `Smb2NegotiateRequest` now emits all five
      (Preauth + Encryption + **Compression** 0x3 [LZNT1/LZ77/LZ77+Huffman/Pattern_V1, CHAINED] +
      **Netname** 0x5 [the dialed host, UTF-16LE] + **Signing** 0x8 [AES-128-GMAC, AES-128-CMAC]) in
      Windows order, 8-byte aligned. **impacket sends only the first two** (Preauth + Encryption,
      AES-128-CCM only) — so this closes the realism gap *and* diverges from impacket (the exact
      research point). Validated live against Samba (tshark dissects all five contexts cleanly, no
      malformed fields, preauth hash computed; the signed login + sealed `smb2-ls sysvol` still work,
      proving the preauth-hash chain is correct through the new contexts). Context-walking +
      known-body unit tests. See the 2026-11-25 wire note + WIRE_DIFF.md for the pinned 5-vs-2 diff.
- [x] SMB2 SESSION_SETUP request/response + two-round NTLMv2 login (`Smb2Client.Login`)
- [x] SMB2 signing — 3.1.1 preauth integrity + SP800-108 KDF + AES-CMAC (`Smb2Crypto`)
- [x] SMB2 TREE_CONNECT / TREE_DISCONNECT, signed (`Smb2Client.TreeConnect`)
- [x] Comprehensive flag/enum coverage (`Smb2Flags.cs`, `Smb2CreateConstants.cs`:
      header/session/share flags, access mask, create disposition/options, file attributes)
- [x] SMB2 CREATE / READ / CLOSE (+ `Smb2Client.ReadFile`), signed
- [x] SMB2 WRITE (`Smb2Client.Write`), signed
- [x] SMB2 IOCTL + FSCTL_PIPE_TRANSCEIVE (`Smb2Client.Ioctl`), signed; async STATUS_PENDING handled
- [x] SMB2 QUERY_DIRECTORY (`Smb2Client.ListDirectory`) — the dir/ls behavior
- [x] SMB2 QUERY_INFO (`Smb2Client.QueryFileSystemInfo`) — volume label/serial, disk size
- [x] **SMB3 session encryption** (`Smb2Transform`, MS-SMB2 2.2.41 / 3.1.4.3): AES-128/256-CCM and
      AES-128/256-GCM TRANSFORM_HEADER wrap/unwrap, with C2S/S2C cipher keys derived from the session
      key + preauth hash (`Smb2Crypto.Smb311EncryptionKey`/`DecryptionKey`). The server's chosen cipher
      is parsed from the NEGOTIATE encryption context; the `-smb3-seal` flag turns it on. Round-trip +
      tamper-rejection unit tests; validated live against Samba with `smb encrypt = required` (AES-128-GCM
      session; `smb2-ls sysvol` works sealed, fails plaintext). (SMB 3.0/3.0.2 use different key-derivation
      labels — only the 3.1.1 derivation is implemented, matching the rest of the stack.)
- [x] CREATE contexts (MxAc / QFid / DH2Q) — a real client sends these on an open; `Smb2CreateRequest`
      now appends **MxAc** (SMB2_CREATE_QUERY_MAXIMAL_ACCESS_REQUEST) and **QFid**
      (SMB2_CREATE_QUERY_ON_DISK_ID) on every file open, 8-byte aligned, in Windows order, and parses
      the server's MxAc (effective access) / QFid (on-disk id) response contexts. **DH2Q**
      (SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2) is implemented but off by default (a real client only
      pairs it with a lease/oplock — see REALISM.md). impacket's examples send **no** create contexts.
      Named-pipe (DCERPC) opens opt out, keeping those bytes unchanged. Validated live against Samba
      (tshark dissects MxAc+QFid cleanly; the open returns MaximalAccess 0x001f01ff + an on-disk id).
      See the 2026-11-29 wire note.
- [x] CREATE **lease context (RqLs / SMB2_CREATE_REQUEST_LEASE_V2)** — a modern Windows client requests
      a lease on essentially every open (and sets RequestedOplockLevel = SMB2_OPLOCK_LEVEL_LEASE);
      impacket requests none. `Smb2CreateRequest` emits the RqLs v2 context first (Windows order: RqLs,
      MxAc, QFid) on file opens — read+handle+write (0x07) on a file, read+handle (0x03) on a directory
      (no write-caching on a directory) — and parses the granted lease from the response. The receive
      loop defensively skips an unsolicited OPLOCK_BREAK so a lease break can't desync it. Validated
      live against Samba: `smb2-cat` opens with Oplock=Lease + the RqLs v2 context (tshark), the server
      grants RWH, and the read succeeds; `smb2-ls` requests the R+H directory lease. See the 2026-11-30
      wire note. (DH2Q durable handle stays opt-in.)
- [x] SMB 3.1.1 **AES-128-GMAC signing** — implemented (`Smb2Crypto.AesGmac` + the MS-SMB2 3.1.4.1
      nonce), selected when the server picks AES-GMAC from our SMB2_SIGNING_CAPABILITIES context.
      **This also fixes a regression:** since v0.23.0 we advertised AES-GMAC first but signed with
      CMAC, so against a server that honours the signing context (this Samba build does) every signed
      operation failed with a bad signature. Now the negotiated algorithm is parsed from the response
      and signing dispatches to GMAC or CMAC. Validated live (GMAC-signed CREATE/READ/CLOSE and signed
      DCERPC-over-SMB both succeed against Samba). See the 2026-11-29 wire note.
- [ ] SMB 2.x / 3.0.x signing variants (HMAC-SHA256 / 3.0 KDF) — only the 3.1.1 signing keys
      (AES-CMAC + AES-GMAC) are implemented
- [x] **SMB2 credit model** (MS-SMB2 3.1.5.2 / 3.2.4.1) — `Smb2Client` tracks the granted credit window
      and, per request, sets **CreditCharge** = `1 + (payload-1)/65536` (multi-credit on large
      READ/WRITE/IOCTL; READ charges on the expected receive size) and a **CreditRequest** that tops the
      window up toward a target (128), ramping like a real client instead of a flat 1. MessageId advances
      by the charge; the window is seeded from NEGOTIATE and updated from every response. Reads now use
      up-to-1 MiB chunks (capped by the server's MaxReadSize), so a large read is a few multi-credit
      round-trips, not many 64 KiB ones. Validated live: a 2 MB read over Samba succeeds with
      CreditCharge 16/15 and the window ramping (NEGOTIATE req 1 → SESSION_SETUP req 127 → steady), and
      the DCERPC/IOCTL and encrypted paths still work. Charge-formula unit test. See the 2026-11-29 note.
- [x] Stable per-machine **ClientGuid** (`Smb2ClientIdentity`) — a real Windows client keeps one
      MachineGuid across connections; DotNetPacket (like impacket) used a fresh random GUID per
      connection, so a ClientGuid that changes every connection from one host was a tool tell. Now
      derived once from `/etc/machine-id` (fallback: hostname), v4-formatted, reused across
      connections, and pinnable with `-client-guid <guid>`. Validated live (two `smb2-negotiate` runs
      share the GUID; the flag pins an exact one). See the 2026-11-30 wire note.
- [ ] SMB1 command parameter/data blocks — only if studying legacy/SMB1 traffic

### NTLM (`DotNetPacket.Protocols.Ntlm`)

- [x] `Ntlm` constants, `SecurityBuffer`, `NtlmNegotiateFlags`, `NtlmAvId`
- [x] `NtlmNegotiate` (reference structure) — impacket `ntlm.NTLMAuthNegotiate`
- [x] `NtlmChallenge` parser (Type 2) — impacket `ntlm.NTLMAuthChallenge`
- [x] `AvPairs` — target-info AV_PAIR list parse/rebuild
- [x] `NtlmCrypto` — MD4, HMAC-MD5, RC4, NTOWFv2, NTLMv2 response, GSS signing (KATs + MS-NLMP vector)
- [x] `NtlmClient` — Type 1/Type 3 with Windows-like flags, version, NTLMv2, MIC
- [x] **Pass-the-hash** (`NtlmCrypto.NtowfV2FromNtHash` + `NtlmClient.NtHashOverride`) — NTOWFv2 from a
      supplied 16-byte NT hash instead of the password; impacket's `-hashes LMHASH:NTHASH` (NTHASH only
      for NTLMv2). Cryptographically identical to the password path (unit test); validated live against
      the lab DC (correct hash → AUTHENTICATED, wrong hash → STATUS_LOGON_FAILURE). Applies to every
      NTLM path (SMB, DCERPC-over-SMB, SMB-based examples).
- [x] `Spnego` — GSS/SPNEGO NegTokenInit/NegTokenResp + mechListMIC (System.Formats.Asn1)
- [x] **MsvAvTargetName in the NTLMv2 AUTHENTICATE** (`NtlmClient.IncludeTargetName`/`TargetSpnService`) —
      a real client (and impacket) adds an MsvAvTargetName (0x0009) AV pair = the server SPN
      `cifs/<server-dns-name>` (UTF-16LE), built from the DNS computer name echoed in the CHALLENGE;
      DotNetPacket previously omitted it, which was a DotNetPacket-specific tell and could trip server
      SPN target-name validation. On every NTLMv2 auth (SMB, DCERPC-over-SMB). Validated live
      (`smb2-login` still STATUS_SUCCESS; tshark shows `ntlmssp.ntlmv2_response.target_name =
      cifs/vm.lab.local`). Known-bytes test. MsvAvChannelBindings stays omitted on purpose (a TLS
      channel concept; not sent on plain SMB by Windows or impacket). See the 2026-11-29 wire note.
- [x] NEGOTIATE_KEY_EXCH + sealed GSS mechListMIC on the SMB login (2026-12-17; see dated note below)
- [ ] NTLM signing/sealing of subsequent SMB2 messages (SMB uses SMB3 signing/transform, not NTLM GSS, for these)

### DCERPC (`DotNetPacket.Protocols.Dcerpc`)

- [x] `DcerpcHeader` (16-byte common PDU header) — impacket `rpcrt.MSRPCHeader`
- [x] `DcerpcBind` / `DcerpcBindAck` (PDU types, presentation context, result)
- [x] ncacn_np transport (`DcerpcPipe`): open pipe on IPC$, FSCTL_PIPE_TRANSCEIVE
- [x] Well-known interfaces: srvsvc, wkssvc, lsarpc, samr, svcctl, winreg
- [x] REQUEST / RESPONSE / FAULT PDUs (`DcerpcRequest` / `DcerpcResponse`, `DcerpcPipe.Call`)
- [x] NDR encode/decode basics (`NdrWriter` / `NdrReader`): alignment, unique
      referents, conformant-varying strings
- [x] srvsvc `NetrShareEnum` level 1 (share enumeration) — `Srvsvc.NetrShareEnum`
- [x] srvsvc `NetrSessionEnum` level 1 (opnum 12) — enumerate the SMB sessions to a server
      (client host, user, open-file count, active/idle seconds): the `net session` / netview recon
      (`Srvsvc.NetrSessionEnum` / `ParseSessionEnumResponse`, `rpc-sessions` / `netview`). Checks the
      call's Win32 return value so a server error surfaces rather than a misleading "0 sessions".
      Validated live against the DC (returns the caller's own session, `127.0.0.1` / `LAB\Administrator`;
      byte-for-byte the same cname/user/opens as impacket's `hNetrSessionEnum` level 1). Wire finding:
      this Samba build implements only levels 0/1 and returns WERR_INVALID_LEVEL (0x7C) for 2/10/502,
      which Windows supports — a server-type discriminator (see WIRE_DIFF.md). Synthetic round-trip +
      error-path unit tests.
- [x] NDR context handles (20-byte) + top-level [ref]/[unique] strings (`NdrWriter`/`NdrReader`)
- [x] svcctl (`Svcctl`): OpenSCManagerW, OpenServiceW, CreateServiceW, StartServiceW,
      DeleteService, CloseServiceHandle — the psexec service-control surface
- [x] svcctl `REnumServicesStatusW` (services.py list): two-call buffer sizing + offset-packed ENUM_SERVICE_STATUSW parse
- [x] svcctl `RQueryServiceConfigW` (services.py per-service): binary path, start type, logon account (two-call sizing)
- [x] svcctl `RQueryServiceStatus` (opnum 6): live SERVICE_STATUS — run state, accepted control
      codes, exit codes (`Svcctl.QueryServiceStatus`, `rpc-svcstatus`). Request is just the
      service handle (SERVICE_QUERY_STATUS access); response is the inline 7-ULONG SERVICE_STATUS.
      Validated live against the DC (Spooler RUNNING/accepts STOP, NETLOGON/RemoteRegistry).
- [x] Level-union → struct → deferred unique-string-pointer NDR (host-info parsers)
- [x] wkssvc `NetrWkstaGetInfo` (level 100) + srvsvc `NetrServerGetInfo` (level 101) — host/OS recon
- [x] srvsvc `NetrServerGetInfo` level 102 — the 101 fields plus the server announce/session
      tunables (user limit, auto-disconnect, hidden, announce interval + delta, license count,
      user path) (`Srvsvc.NetrServerGetInfo102` / `ParseServerInfo102`, `rpc-srvinfo`). Validated
      live against the DC (name VM, 6.1, comment "vm server (Samba, Ubuntu)", users unlimited,
      disc 15, announce 240/3000, licenses 100000, path C:\). Known-bytes test pins the stub.
- [x] NDR `RPC_UNICODE_STRING`, `RPC_SID`, enum-switched union (lsarpc parser)
- [x] lsarpc `LsarOpenPolicy2` + `LsarQueryInformationPolicy` (account domain + SID) — `Lsarpc`
- [x] lsarpc `LsarQueryInformationPolicy` class 3 (PolicyPrimaryDomainInformation) — the primary
      domain the host belongs to, name + SID (`Lsarpc.QueryPrimaryDomain`; `rpc-lsa` prints it).
      Same Name+Sid wire shape as the account-domain class, so it reuses `ParseAccountDomain`.
      Validated live against the DC (primary domain LAB + SID). Known-bytes test pins the stub.
- [x] lsarpc `LsarEnumeratePrivileges` (list LSA privileges: name + LUID) — `Lsarpc`
- [x] lsarpc `LsarLookupPrivilegeValue` (opnum 31) + `LsarLookupPrivilegeName` (opnum 32) — the
      privilege name<->LUID resolver pair (`Lsarpc.LookupPrivilegeValue` / `LookupPrivilegeName`,
      `rpc-privlookup`). Name goes out as an RPC_UNICODE_STRING (exact-count, no NUL — same
      marshalling as the lsat name lookups); the name response is a referenced RPC_UNICODE_STRING.
      Validated live against the DC (SeDebugPrivilege<->20, SeBackupPrivilege<->17, round-trips
      agree; an unknown name returns STATUS_NO_SUCH_PRIVILEGE). Both responses pinned by known-bytes tests.
- [x] lsarpc `LsarLookupPrivilegeDisplayName` (opnum 33) — the localized human-readable privilege
      description (`Lsarpc.LookupPrivilegeDisplayName` / `ParsePrivilegeDisplayName`; `rpc-privlookup`
      also prints it). Request is the name (RPC_UNICODE_STRING) + client/system LANGIDs; response is
      a referenced RPC_UNICODE_STRING + a UCHAR LanguageReturned. Validated live against the DC
      (SeDebugPrivilege -> "Debug processes", SeBackupPrivilege -> "Back up files and directories").
      Known-bytes test pins the stub.
- [x] lsarpc `LsarEnumerateAccountRights` (opnum 36) — rights/privileges granted to one account SID
      (`Lsarpc.EnumerateAccountRights`, `rpc-accountrights`). Request is handle + an embedded
      conformant RPC_SID (no referent, no discretionary fields); response is an
      LSAPR_USER_RIGHT_SET (RPC_UNICODE_STRING array). Validated live against the DC
      (S-1-5-32-550 → 3 rights, S-1-5-32-544 → 24 incl. SeDebugPrivilege; an account with no
      LSA object reports STATUS_OBJECT_NAME_NOT_FOUND cleanly).
- [x] lsarpc `LsarQueryInformationPolicy2` level 12 (DNS domain: NetBIOS/DNS/forest names, domain GUID + SID)
- [x] NDR conformant arrays of structs (SID array in; referenced-domains + translated-names out)
- [x] lsat `LsarLookupNames2` (opnum 58) — the name->SID call modern Windows clients use
      (`Lsat.LookupNames2`, `rpc-lookupnames2`). Adds LookupOptions + ClientRevision(=2, Windows)
      and parses the EX translated-SID records (extra per-entry Flags). Validated live against
      the DC (Administrator/Guest/Domain Admins resolve, an unknown name reports unresolved).
- [x] lsat `LsarLookupSids2` (opnum 57) — the SID->name call modern Windows clients use
      (`Lsat.LookupSids2`, `rpc-lookupsid2`). Adds LookupOptions + ClientRevision and parses the
      EX translated-name records (extra per-entry Flags). Sent with ClientRevision=2 (Windows),
      not impacket's 1 — see WIRE_DIFF.md. Validated live against the DC.
- [x] lsat `LsarLookupSids` (SID -> domain\name) + `LsarLookupNames` (name -> SID) — `Lsat`
- [x] samr enumeration (`Samr`): Connect, EnumerateDomains, LookupDomain, OpenDomain,
      EnumerateUsersInDomain, OpenUser, QueryInformationUser2 (general info), CloseHandle
      — the full samrdump behavior (enumerate + per-user attributes)
- [x] samr `SamrQueryInformationDomain` levels 1 (password info) + 12 (lockout info) — domain password policy
- [x] samr `SamrQueryInformationDomain` level 2 (DomainGeneralInformation) — domain name, server
      role/state, UAS-compat flag, and live user/group/alias counts (`Samr.QueryDomainGeneralInfo`
      / `ParseDomainGeneral`, `rpc-domaininfo`). Validated live against the DC (role Primary, 4
      users / 12 groups / 5 aliases, Oem "Provisioned by SAMBA 4.19.5-Ubuntu"; Samba returns a
      non-standard DomainServerState 0, surfaced as the raw value). Known-bytes test pins the stub.
- [x] samr `SamrEnumerateGroupsInDomain` (opnum 11) + `SamrEnumerateAliasesInDomain` (opnum 15) — group/alias enum (reuses the RID-enumeration parser)
- [x] samr `SamrOpenAlias` (opnum 27) + `SamrGetMembersInAlias` (opnum 33) — open an alias (local
      group) by RID and list its member SIDs (`Samr.OpenAlias` / `GetMembersInAlias` /
      `ParseMembersInAlias`, `rpc-aliasmem`). Response is a SAMPR_PSID_ARRAY_OUT (conformant SID
      array), parsed with the existing `ReadSid`. The example opens the BUILTIN domain (S-1-5-32)
      and resolves the member SIDs to names via lsat. Validated live against the DC
      (BUILTIN\Administrators → Domain Admins/Enterprise Admins/Administrator; BUILTIN\Users →
      NT AUTHORITY\INTERACTIVE, Authenticated Users, LAB\Domain Users; an empty alias → 0 members).
      Known-bytes test pins the verbatim response.
- [x] samr `SamrGetGroupsForUser` (opnum 39) — a user's domain group memberships
      (`Samr.GetGroupsForUser`; `rpc-userinfo` now lists them). Request is just the user handle;
      response is a SAMPR_GET_GROUPS_BUFFER (count + conformant GROUP_MEMBERSHIP array of
      RID + SE_GROUP_* attributes). Well-known RIDs named, flag bits decoded. Validated live
      against the DC (Administrator -> Domain Users/Admins, Enterprise/Schema Admins, GPO Creators).
- [x] samr `SamrLookupIdsInDomain` (opnum 18) — RID->name resolution (`Samr.LookupIds`,
      `rpc-lookupid`; `rpc-userinfo` uses it to name the groups from GetGroupsForUser, custom
      groups included). RelativeIds go out as a conformant-varying ULONG array (size_is(1000));
      the response is a SAMPR_RETURNED_USTRING_ARRAY of names + a SAMPR_ULONG_ARRAY of
      SID_NAME_USE, read positionally. Validated live against the DC (500/513/512/519 -> names,
      an unknown RID reports unresolved).
- [x] samr `SamrLookupNamesInDomain` (opnum 17) — name->RID resolution (`Samr.LookupNames`,
      `rpc-lookuprid`; `rpc-userinfo` now resolves its target through it). Names go out as a
      conformant-varying RPC_UNICODE_STRING array with the IDL size_is(1000) bound; the response
      is two SAMPR_ULONG_ARRAYs (RelativeIds + SID_NAME_USE) read positionally so partial
      mappings line up. Validated live against the DC (500/501/502 + an unresolved name). Request
      shows the already-documented NDR pad-fill / referent-id diffs vs impacket.
- [x] samr `SamrQueryInformationUser2` level 21 (SAMPR_USER_ALL_INFORMATION) — per-user detail
      samrdump prints: account-control flags, FILETIME timestamps, bad-password / logon counters
      (`Samr.QueryUserAllInfo` / `ParseUserAll`, `rpc-userinfo`). Parses the full fixed arm then
      the deferred string buffers; password-blob / SD / logon-hours arrays are left undecoded
      (the SAM returns the blobs NULL for this call). Validated live against the DC (RID 500).
- [x] samr `SamrQueryDisplayInformation` level 1 / DomainDisplayUser (opnum 40) — the samrdump
      display enumeration: RID + USER_ACCOUNT_* flags + name/description/full name for every user
      in one pass, no per-user OpenUser round-trips (`Samr.QueryDisplayUsers` / `ParseDisplayUsers`,
      `rpc-dispinfo`). Pages across STATUS_MORE_ENTRIES (resuming from the last Index); on this lab
      the server returns everything in one call with status 0. Validated live against the DC
      (krbtgt/502, Guest/501, Administrator/500 with descriptions).
- [x] samr `SamrQueryDisplayInformation` level 3 / DomainDisplayGroup (opnum 40) — the domain
      group display list: RID + SE_GROUP_* attributes + name/description per group, one pass
      (`Samr.QueryDisplayGroups` / `ParseDisplayGroups`, `rpc-dispgroups`). Same call as the user
      display path with a different information class; the per-entry record is a
      SAMPR_DOMAIN_DISPLAY_GROUP (no FullName). Validated live against the DC (12 groups: Domain
      Admins/512, Enterprise Admins/519, Domain Users/513, …). Known-bytes test pins the verbatim
      2424-byte DC response.
- [x] NDR `RRP_UNICODE_STRING` (NUL counted in Length/MaxLength + buffer) — `NdrWriter.WriteRrpUnicodeString`
- [x] winreg / remote registry (`Winreg`, MS-RRP): OpenHKLM, BaseRegGetVersion,
      BaseRegOpenKey, BaseRegCloseKey — the reg.py recon surface
- [x] winreg `BaseRegQueryValue` (opnum 17): read a named value (type + data) via two-call sizing
- [x] winreg `BaseRegEnumValue` (opnum 10): enumerate a key's values (pre-allocated name + data buffers)
- [x] winreg `BaseRegEnumKey` (opnum 9): enumerate a key's subkeys (`Winreg.EnumerateKeys`,
      `rpc-regkeys`) — pre-sized lpNameIn (1024-byte buffer) + lpClassIn (64 spaces) like reg.exe,
      loop dwIndex until ERROR_NO_MORE_ITEMS. Validated live against the DC (HKLM\SOFTWARE ->
      Microsoft/Samba/Policies; ...\Microsoft -> Windows NT/Windows). Faults on standalone Samba.
- [ ] Fuller NDR: [v1_enum], multi-level pointers
- [ ] winreg BaseRegQueryInfoKey (pre-allocated buffers; faults on standalone Samba)
- [x] DCERPC auth (NTLMSSP sign/seal): authenticated BIND + AUTH3, per-PDU packet
      integrity + privacy with NTLM key exchange — `NtlmSecurityContext`, `Rc4State`,
      `DcerpcAuth3`, `DcerpcSecTrailer`, `DcerpcRequest.PackAuthenticated` /
      `DcerpcPipe.BindAuthenticated`
- [x] mgmt `rpc_mgmt_inq_if_ids` (`Mgmt`): enumerate the interface ids registered on an endpoint (rpcdump)
- [x] Multi-context BIND (offer a second transfer syntax) + per-context BIND_ACK result-list parse (getarch / NDR64 probe)
- [x] **Modern-Windows BIND contexts** (`DcerpcBind.OfferWindowsContexts`, on by default for the plain
      `DcerpcPipe.Bind`) — a real Windows RPC client offers three presentation contexts on a bind: the
      interface over NDR v2 (ctx 0, the one calls use), over NDR64 (ctx 1), and the **bind-time feature
      negotiation (BTFN)** pseudo-syntax (ctx 2, features 0x03). impacket offers only the NDR-v2 context,
      so a bind without NDR64/BTFN is a tool tell. We still transact over ctx 0 (NDR v2); the extra
      contexts are purely the realistic offer. Validated live: every plain-bind rpc-* command still works
      and tshark shows the 3-context bind, with Samba accepting ctx 0, rejecting NDR64 (no 64-bit
      runtime) and negotiate-ACKing BTFN (see the 2026-12-01 wire note). **The authenticated (NTLMSSP
      sign/seal) and Kerberos DCE-style sealed binds now offer the same three contexts** (2026-12-01):
      `OfferWindowsContexts` is set on `BindAuthenticated` and `BindKerberos` (and on the Kerberos
      `ALTER_CONTEXT` third leg, so it repeats the BIND's context list, as Windows does). The body stays
      `12 + N*44` bytes (8-aligned for N=3), so the sec_trailer position and `auth_pad_length=0` are
      unchanged. Validated live: `rpc-shares-sealed` (NTLM privacy), NTLM `dcsync`, and Kerberos `dcsync-k`
      (full replication) all succeed, and tshark shows both the BIND and the ALTER_CONTEXT at
      `n_context_elem = 3` (ids 0,1,2).
- [ ] Fragmented request/response reassembly for signed/sealed PDUs over MaxXmitFrag
- [x] ncacn_ip_tcp transport (DCERPC directly over TCP/135) — `IDcerpcTransport` +
      `TcpDcerpcTransport` (+ `SmbPipeTransport` for ncacn_np); bind/call/sign-seal is
      transport-agnostic in `DcerpcPipe`
- [x] epmapper `ept_map` (`Epm`): resolve an interface to its ncacn_ip_tcp dynamic port
      via DCE protocol towers (build request tower, parse the returned port)
- [ ] epmapper `ept_lookup` (enumerate ALL endpoints) — Samba returns ept_s_not_registered
      for the blanket query, so unvalidatable on this lab (needs a Windows host)

### LDAP (`DotNetPacket.Protocols.Ldap`)

- [x] LDAP bind path (RFC 4511) over TCP/389 — BER-encoded LDAPMessage/BindRequest via
      `System.Formats.Asn1`, BindResponse parser (result code + diagnostic + serverSaslCreds).
      `LdapConnection`.
- [x] GSS-SPNEGO (NTLM) SASL bind reusing the existing NTLM/SPNEGO stack; anonymous NTLM
      AUTHENTICATE (`NtlmClient.CreateAnonymousAuthenticate`) for credential-less probes.
- [x] LDAP **simple bind** (`SimpleBind`, name + password in the `simple [0]` CHOICE) — the lab
      auth path for the search examples (the DC rejects NTLM-over-LDAP with data 52e; see below).
- [x] LDAP **search** (`Search` / `EncodeSearchRequest` / `ParseSearchEntry`, `LdapFilter`,
      `SearchEntry`): SearchRequest (base/scope/deref/limits/typesOnly/filter/attrs), filters
      (and/or/equality/present/not/extensibleMatch — the last covers the AD
      `userAccountControl:1.2.840.113556.1.4.803:=` bit rule), SearchResultEntry/Done parsing,
      referral skip. Byte-validated via Wireshark + known-bytes tests.
- [ ] **NTLM-sealed LDAP bind** (impacket's default) — deferred. Would need the NTLM GSS SASL
      sign/seal layer wrapping post-bind PDUs. Cannot be validated on this lab anyway: the Samba DC
      answers an NTLM LDAP bind with `data 52e` even for stock impacket (SMB NTLMv2 works), so the
      examples use a simple bind instead.
- [x] **LDAPS (LDAP over TLS on 636)** — `LdapConnection.ConnectTls` wraps the socket in a .NET
      `SslStream` (server cert not validated, as ldap3/impacket default; DCs use self-signed/internal
      certs). The global `-ldaps` flag routes every LDAP tool over TLS, so a **simple bind works against
      a DC that enforces LDAP signing / channel binding** and refuses plaintext 389. Validated live: with
      the lab DC set to `ldap server require strong auth = yes`, plaintext bind is refused (result 8,
      "Transport encryption required") while `get-adusers -ldaps` returns the full set. The explicit
      **channel-binding/EPA probe** (bind with vs without a CBT to see if the server enforces EPA) is
      still deferred — LDAPS reachability + the TLS/cert posture are reported by `ldap-signing`.
- [x] **Paged results (SimplePagedResultsControl, OID 1.2.840.113556.1.4.319)** — `LdapConnection.Search`
      takes a `pageSize`; when set it issues one request per page (control criticality TRUE, as impacket
      sends it), follows the server's cookie, and concatenates every page, so an enumeration is complete
      past AD's MaxPageSize (1000) cap. Wired into `get-adusers`/`get-adcomputers`/`get-userspns`/
      `get-npusers`/`get-laps`/`find-delegation`. Known-bytes + round-trip tests; validated live against
      the lab (10 users returned across 5 pages at `pageSize=2`).

### GPP (`DotNetPacket.Protocols.Gpp`)

- [x] GPP `cpassword` decryption (MS-GPPREF): AES-256-CBC under Microsoft's published key +
      fixed zero IV, base64 re-padding, PKCS7 unpad, UTF-16LE. `GppCrypto`. Vectors cross-checked
      against impacket.
- [x] GPP XML parsing (`GppPreferences`): walks `<Properties cpassword=…>` across Groups /
      ScheduledTasks / Services / etc., reads userName/newName/runAs/name + parent `changed`.
      External-entity resolution disabled.

### LAPS (`DotNetPacket.Protocols.Laps`)

- [x] `msLAPS-Password` Windows LAPS cleartext JSON parse (`LapsPassword.ParseWindowsLapsCleartext`,
      `{"n","p","t"}` -> user/password). ms-Mcs-AdmPwd (LAPS v1) is a plain string handled in the
      example.
- [ ] `msLAPS-EncryptedPassword` DPAPI-NG decryption (compute_kek / unwrap_cek / MS-GKDI
      GetKey) — deferred; the blob is observed and reported, not decrypted.

### Kerberos (`DotNetPacket.Protocols.Krb5`)

ASN.1 via `System.Formats.Asn1` (AsnWriter/AsnReader, DER), with explicit context tags as
Kerberos uses; GeneralString (tag 0x1B, which AsnWriter can't emit) is hand-encoded in `Der.cs`.

- [x] **AS-REQ** builder (`AsReq.Build`): no-pre-auth request with PA-PAC-REQUEST, kdc-options,
      cname/sname/realm, till/rtime, nonce, etype list. Wireshark-validated against the live KDC.
- [x] **AS-REP / KRB-ERROR** parser (`KerberosResponse.Parse`): dispatch on the application tag,
      extract enc-part (etype + cipher) or the KRB-ERROR error-code.
- [x] **AS-REP roast** formatter (`AsRepRoast`): hashcat + john `$krb5asrep$` strings (RC4 and
      AES layouts), matching impacket's GetNPUsers format expressions.
- [x] **Kerberos-over-TCP** transport (`KerberosTcpClient`): 4-byte length-prefixed, port 88.
- [x] **RC4-HMAC** encryption profile (`Krb5Crypto`, RFC 4757): string-to-key (NT hash),
      encrypt/decrypt with the key-usage mapping. Byte-for-byte equal to impacket's `_RC4`.
- [x] **AES-CTS-HMAC-SHA1-96** encryption profiles (`AesCtsCrypto`, RFC 3962): aes128-cts (17) and
      aes256-cts (18). n-fold, DR/DK key derivation, PBKDF2 string-to-key, AES-CBC ciphertext
      stealing (CBC-CS3) and the HMAC-SHA1-96 integrity tag. **Byte-for-byte equal to impacket's
      `_AES128CTS`/`_AES256CTS`** (encrypt + checksum known-answer tests, fixed confounder) and to
      the **RFC 3962 Appendix B** string-to-key vectors; n-fold matches the MIT krb5 reference.
- [x] **Etype dispatch** (`Krb5Cipher`): one place selects RC4 / AES-128 / AES-256 for encrypt,
      decrypt, keyed checksum and string-to-key, so every Kerberos path is etype-agnostic and prefers
      AES-256 (impacket's default) when the KDC offers it.
- [x] **PA-ETYPE-INFO2** parse (`EtypeInfo2`): reads the KDC's supported etypes + the authoritative
      AES salt / s2kparams from the `KDC_ERR_PREAUTH_REQUIRED` error, as impacket does.
- [x] **PA-ENC-TIMESTAMP pre-auth + TGT** (`AsReq.BuildPreauth`, `EncKdcRepPart`, `KerberosClient.GetTgt`):
      the full getTGT path, validated live. TGT ticket bytes + session key are returned for reuse.
- [x] **TGS-REQ / TGS-REP** (`TgsReq`, `TgsRep`, `KerbTgsRoast`): AP-REQ + authenticator (key
      usage 7) with the **req-body checksum** (HMAC-MD5, key usage 6), service-ticket enc-part
      extraction, `$krb5tgs$` formatting. `KerberosClient.Kerberoast` orchestrates it.
- [x] **RC4-HMAC keyed checksum** (`Krb5Crypto.Rc4HmacChecksum`, cksumtype -138).
- [x] **Kerberos SMB authentication (`-k`), RC4 *and* AES** — the getST + AP-REQ path behind
      impacket's `-k`, now at full parity with impacket's default AES-256.
      - `KerberosClient.GetTgt` probes the KDC for its etypes + salt (PA-ETYPE-INFO2) and picks the
        strongest it offers (AES-256 → AES-128 → RC4), derives the client key and sends a
        PA-ENC-TIMESTAMP pre-auth; overpass-the-hash keeps the RC4 (`-hashes`) and AES (`-aesKey`) paths.
      - `KerberosClient.GetServiceTicket` (TGS for `cifs/<host>`, decrypt the TGS-REP enc-part → service
        session key) and `KerberosGss.BuildApReqToken` (port of `kerberosv5.getKerberosType1`: GSS
        checksum 0x8003 with the SMB flags, authenticator usage 11, `mutual-required` AP-REQ, GSS-framed
        `[APPLICATION 0]{krb5-OID, 0x0001, AP-REQ}`) are etype-aware via `Krb5Cipher`.
      - `KerberosApRep.ExtractSubkey` reads the **mutual-auth AP-REP** the server returns and recovers
        the **acceptor subkey** (EncAPRepPart, key usage 12). Per [MS-KILE] 3.1.1.2 this is the SMB
        session key when mutual auth is requested — and for AES it differs from the ticket session key,
        so SMB signing keys on it. (This also fixed RC4 signing, which used the wrong key before.)
      - `Smb2Client.LoginKerberos` runs the single-round SESSION_SETUP and derives the 3.1.1 signing key
        from the AP-REP subkey. Driven by `-k` / `-dc-ip` / `-target-ip` / `-aesKey`.
      - **Validated live against the lab DC:** the capture (`dotnetpacket-kerberos-aes256.pcap`) dissects
        as AS probe (etype 18,17,23) → `KDC_ERR_PREAUTH_REQUIRED` (+ETYPE-INFO2 salt) → AES-256
        PA-ENC-TIMESTAMP AS-REQ/REP → TGS-REQ/REP (`cifs/vm.lab.local`) → SPNEGO(MS KRB5) AP-REQ →
        AP-REP → **STATUS_SUCCESS**, and a **signed `srvsvc NetrShareEnum` succeeds** (full authorization:
        the earlier privileged-access denial was a wrong SMB signing key, *not* a PAC/RC4 limitation —
        Samba logged "Bad SMB2 signature"; keying on the AP-REP subkey resolves it for RC4 and AES). The
        `DCE_STYLE` flag is omitted (it makes Samba demand a second SPNEGO leg) so auth completes in one
        round.
- [x] **Kerberos LDAP bind + GSS sealing (`-k` for the LDAP tools)** — `LdapAuth.ConnectAndBind`
      routes every LDAP example (GetADUsers, GetADComputers, findDelegation, GetLAPSPassword,
      dacledit/owneredit/rbcd, …) through a GSS-SPNEGO Kerberos bind for `ldap/<host>` when `-k` is
      set, then **seals the connection**: each LDAP PDU is GSS-wrapped (`KerberosGssContext`, RFC 4121
      CFX AES Wrap tokens, key usage 24/22, 4-byte SASL length framing), as a modern DC requires.
      - The GSS Wrap/Unwrap crypto is **byte-for-byte equal to impacket's `GSSAPI_AES.GSS_Wrap_LDAP`**
        (known-answer tests, fixed confounder).
      - **Validated live against the lab DC:** the capture (`dotnetpacket-ldap-kerberos-sealed.pcap`)
        shows the GSS-SPNEGO bind in the clear, then every search as "SASL GSS-API Privacy" (sealed);
        `get-adusers all -k` returns all five accounts and `find-delegation -k` the delegation config.
      - **Divergence vs impacket (and a lab finding):** impacket's native `ldap.py` sends a *non-mutual*
        AP-REQ and seals with the *ticket session key*; that is tolerated by real Windows AD but this
        Samba 4.19 DC rejects it (it `FIN`s the first sealed PDU). Per [MS-KILE] 3.1.1.2 the GSS key is
        the acceptor subkey, so DotNetPacket requests mutual auth, reads the AP-REP subkey and seals
        with it — more MS-KILE-correct, and it works against Samba.
      - **RC4 sealing too (RFC 1964 / RFC 4757):** `KerberosGssContext` also implements the RC4-HMAC
        GSS Wrap token (`GSSAPI_RC4.GSS_Wrap_LDAP`: the MechIndepToken GSS framing, the `signaturekey`
        MD5/HMAC chain, the `Klocal = key ^ 0xF0` seal key and the RC4-encrypted sequence/confounder),
        byte-for-byte vs impacket. So LDAP `-k` now completes the matrix — it works with `-hashes` (RC4
        overpass-the-hash), validated live (`-k -hashes` → sealed `get-adusers` returns all accounts),
        not only with an AES ticket.
      - Lab note: the throwaway DC account had only `HOST/*` SPNs (Samba's HOST alias covers `cifs` but
        not `ldap`), so an `ldap/vm.lab.local` SPN was added to match a real DC before validating.
- [~] **Golden ticket (`ticketer`, ticketer.py)** — forge a TGT from the krbtgt key. `PacBuilder` mints
      + signs the PAC (KERB_VALIDATION_INFO NDR, PAC_ATTRIBUTES_INFO/PAC_REQUESTOR, SERVER+KDC checksums);
      `GoldenTicket` builds the EncTicketPart/Ticket and a ccache. Component-validated (forge → decrypt →
      `Pac.Verify` both sigs → `Pac.Parse` identity; cross-checked vs impacket). End-to-end KDC acceptance
      not shown on this Samba build (rejects golden tickets with INAPP_CKSUM — impacket's reference fails
      identically). See the changelog entry.
- [x] **S4U / constrained delegation (`get-st`, getST.py)** — the abuse of the delegation that
      `find-delegation` enumerates. `S4uReq.BuildS4u2Self` (a service, holding its own TGT, asks the
      KDC for a ticket to itself on behalf of a user via a **PA-FOR-USER** pa-data) and
      `S4uReq.BuildS4u2Proxy` (that ticket as an **additional-ticket** + the **cname-in-addl-tkt** KDC
      option + a **PA-PAC-OPTIONS** RBCD flag, for a ticket to a target SPN); `KerberosClient` chains
      them (`GetConstrainedDelegationTicket`).
      - The PA-FOR-USER checksum rule is the MS-SFU special case: **KERB_CHECKSUM_HMAC_MD5 keyed with
        the TGT session key, key usage 17, regardless of the TGT etype** (even AES). Pinned
        byte-for-byte to impacket's `_HMACMD5.checksum` (known-answer test); the TGS-REQ shapes are
        checked structurally.
      - **Validated live against the lab DC:** the capture (`dotnetpacket-s4u.pcap`) shows AS (TGT for
        `deleg$`, AES-256) → S4U2self TGS-REQ with PA-FOR-USER(`Administrator`) → a reply whose ticket
        cname is now `Administrator` → S4U2proxy TGS-REQ (PA-PAC-OPTIONS `10000000`, cname-in-addl-tkt,
        the S4U2self ticket as additional-ticket, sname `HOST/target.lab.local`) → a service ticket to
        the target **as Administrator**. Lab setup: a `deleg$` computer account with
        `msDS-AllowedToDelegateTo = HOST/target.lab.local` and the `TRUSTED_TO_AUTH_FOR_DELEGATION` UAC
        flag (classic constrained delegation); this Samba 4.19 restricts
        `msDS-AllowedToActOnBehalfOfOtherIdentity` to SYSTEM, so RBCD could not be configured here —
        the request carries the PA-PAC-OPTIONS RBCD flag regardless, as impacket's getST does.
      - Dogfooding note: the `rbcd write` that set up the attribute ran over DotNetPacket's own sealed
        Kerberos (`-k`) LDAP, since impacket's `rbcd.py` was reset by the DC's LDAP sealing.
- [x] **ccache read/write (`KRB5CCNAME`)** — the MIT credential-cache v4 format that drives impacket's
      `-k`. `CCache.Build`/`Parse` (port of `impacket.krb5.ccache.CCache`): the 0x0504 mini-header, a
      DeltaTime header, the default principal and a sequence of credentials (principals, keyblock,
      times, flags, ticket), all big-endian. `kerb-tgt` / `get-st` save one with `-save-ccache`; `-k`
      loads a TGT from `-ccache <file>` or `KRB5CCNAME` and uses it instead of a fresh AS exchange —
      true impacket `-k` parity, and the interop substrate for feeding tickets between DotNetPacket and
      the MIT/impacket toolchain (the "diff against stock impacket" workflow).
      - **Validated cross-tool:** `kerb-tgt -save-ccache` → **impacket's `describeTicket.py` parses it**
        fully (session key, principals, flags `0x50e10000` = forwardable/renewable/initial/pre_authent/…);
        and that ccache loaded via `-k -ccache` / `KRB5CCNAME` drives a sealed SMB `srvsvc` and a sealed
        LDAP `get-adusers` with no AS exchange. (impacket's own ccache *writer* is broken on this box's
        pyasn1 — `__str__` on an ASN.1 schema object — so the impacket-write → our-read direction could
        not be exercised here; our-write → impacket-read proves the format.)
      - Round-trip + structural known-answer unit tests pin the format.

## Examples (`DotNetPacket.Examples`)

Porting impacket's `examples/` top to bottom (as listed on GitHub):

- [~] `CheckLDAPStatus.py` → `ldap-signing` — the **LDAP signing** probe is done (unsigned
      GSS-SPNEGO anonymous NTLM bind on 389; a signing-required DC answers strongerAuthRequired).
      The command now also reports the **LDAPS/TLS posture**: it opens a TLS connection to 636 and prints
      the negotiated protocol + cipher and the server certificate subject/issuer. The LDAPS **transport**
      (and the `-ldaps` flag on the other LDAP tools) is implemented; only the explicit
      **channel-binding/EPA** probe (comparing a bind with vs without a CBT) remains deferred.
      Validated live against the DC (signing required = True, result 8; LDAPS Tls13 reported). Known-bytes
      tests pin the captured saslBindInProgress + strongerAuthRequired BindResponses.

- [x] `DumpNTLMInfo.py` → `smb-ntlminfo <host> [port]` — credential-less host recon from the NTLM
      handshake over SMB2. SMB2 NEGOTIATE (dialect, signing mode, max read/write, system/boot time)
      + an anonymous SESSION_SETUP whose NTLM CHALLENGE discloses NetBIOS/DNS names and the OS
      version block, then a true anonymous (null-session) AUTHENTICATE to test whether null
      sessions are allowed. Also probes SMBv1 (`Smb1NegotiateProbe`). Validated live against the
      DC — every field matches impacket (VM / LAB / lab.local / vm.lab.local, Windows NT 6.1
      Build 0, null session = True) except the negotiated dialect (see WIRE_DIFF). Known-bytes
      tests pin the captured NTLM CHALLENGE and assert the decoded host/OS/DNS fields.
      The **RPC (ncacn_ip_tcp:135) transport** variant of this tool is deferred — the SMB path
      is the default and covers the same disclosure; the RPC path adds a bind-ack challenge route.

- [x] `Get-GPPPassword.py` → `gpp-passwords <[domain/]user[:password]@host> [share=SYSVOL] [port]`
      — authenticated SMB2 crawl of a share (default SYSVOL) for Group Policy Preferences XML,
      carving every `cpassword` and decrypting it with Microsoft's published GPP key
      (AES-256-CBC, fixed zero IV; MS14-025 made this a misconfiguration signal, not a secret).
      Breadth-first QUERY_DIRECTORY recursion + READ of each `*.xml`; decrypt + XML parse in
      `DotNetPacket.Protocols.Gpp`. Validated live against the lab DC with a planted Groups.xml:
      recovered `Passw0rd!Lab`, byte-identical plaintext to impacket. Known-bytes tests pin four
      authentic cpassword vectors (incl. the canonical published one) cross-checked against
      impacket, plus Groups.xml parsing. Note: our crawl is cleartext+signed where impacket uses
      SMB3 encryption (see WIRE_DIFF) — observable by design, and the known SMB3-encryption gap.
      `LOCAL` file-parse mode and the `-hashes`/Kerberos auth variants are not ported (lab uses
      password auth).

- [x] `GetADComputers.py` → `get-adcomputers <domain-fqdn/user[:password]@host> [port]`
      — LDAP-search a DC for computer objects (`(&(objectCategory=computer)(objectClass=computer))`)
      and print sAMAccountName / dNSHostName / operatingSystem / operatingSystemVersion. Added the
      LDAP **search** path (SearchRequest/SearchResultEntry/Done, filters, simple bind) to
      `DotNetPacket.Protocols.Ldap`. Validated live against the lab DC: found `VM$` /
      `vm.lab.local` / Samba-4.19.5-Ubuntu / 6.1 (7600). The request bytes are byte-identical to
      a Wireshark-decoded LDAP SearchRequest (filter + attributes exactly as intended); known-bytes
      tests pin both the encoded request and a captured SearchResultEntry.
      **Lab limitation / divergence:** this Samba DC rejects an NTLM-over-LDAP bind with `data 52e`
      *even for stock impacket* (SMB NTLMv2 works fine — an environment quirk), so the example
      binds **simple** over plaintext 389, which needed `ldap server require strong auth = no`
      (now set idempotently by `tools/lab-addc.sh`). The realistic NTLM-sealed LDAP bind and LDAPS
      are deferred (tracked under the Ldap area). Paged results (SimplePagedResultsControl) **are**
      implemented (`pageSize` on `LdapConnection.Search`; this command pages at 1000). `-resolveIP`
      (DNS A lookup per host) not ported.

- [x] `GetADUsers.py` → `get-adusers <domain-fqdn/user[:password]@host> [all] [port]`
      — LDAP-search a DC for user accounts and print Name / Email / PasswordLastSet / LastLogon
      (AD FILETIME attributes decoded; 0 = never). Default filter mirrors impacket
      `(&(sAMAccountName=*)(mail=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))` (enabled +
      mailbox); `all` uses `(&(sAMAccountName=*)(objectCategory=user))`. Added the `not` and
      `extensibleMatch` filter constructs to `LdapFilter`. Validated live against the lab DC:
      `all` listed krbtgt / Guest / Administrator with pwdLastSet decoded; both filters accepted
      (searchResDone resultCode 0). Known-bytes tests pin both request encodings (incl. the
      not/extensibleMatch filter) and a captured user SearchResultEntry. Same lab bind limitation
      as GetADComputers (simple bind; NTLM-over-LDAP fails even for impacket). `-resolveIP` not
      ported.

- [~] `GetLAPSPassword.py` → `get-laps <domain-fqdn/user[:password]@host> [computer] [port]`
      — LDAP-search a DC for computer objects carrying a LAPS password and print it. Filter
      `(&(objectCategory=computer)(|(msLAPS-EncryptedPassword=*)(ms-MCS-AdmPwd=*)(msLAPS-Password=*)))`
      (+ optional `(name=…)`). Reads **ms-Mcs-AdmPwd** (LAPS v1 cleartext) and **msLAPS-Password**
      (Windows LAPS cleartext JSON `{"n","p","t"}`) directly; **msLAPS-EncryptedPassword**
      (Windows LAPS, DPAPI-NG) is observed and reported but **not decrypted — deferred** (DPAPI-NG
      / MS-GKDI is a sizeable crypto build). Validated live against the lab DC: bind + search
      accepted (searchResDone resultCode 0), 0 entries (Samba has no LAPS schema populated); the
      nested and/or/present filter was confirmed via Wireshark. Known-bytes test pins the request
      encoding; the cleartext-JSON parse is unit-tested. Same simple-bind lab path as GetADUsers.

- [x] `findDelegation.py` → `find-delegation <domain-fqdn/user[:password]@host> [target-user] [port]`
      — LDAP-search a DC for the four Kerberos-delegation flavours an attacker hunts: **Unconstrained**
      (`userAccountControl & 0x80000`), **Constrained w/ Protocol Transition** (`& 0x1000000`),
      **Constrained** (`msDS-AllowedToDelegateTo` present), **Resource-Based Constrained**
      (`msDS-AllowedToActOnBehalfOfOtherIdentity` present). Reuses the LDAP search path + the
      `NtSecurityDescriptor` parser (to list the RBCD-allowed principals, resolved SID→name). The
      search **filter is the recon action**, so it stays faithful to impacket (not a divergent
      payload). **Validated live against the lab DC:** found the DC `VM$` (Unconstrained) out of the
      box, and — with throwaway `fdconstr` (msDS-AllowedToDelegateTo) + `fdpt` (TRUSTED_TO_AUTH +
      AllowedToDelegateTo) accounts, created and deleted — classified Constrained and Constrained w/
      Protocol Transition correctly; the RBCD branch reuses the SD parse already live-validated in
      `rbcd`. The filter encoding is pinned by a known-bytes test and the live `searchRequest`
      decodes to the same filter in Wireshark. **Lab divergence:** stock impacket findDelegation
      gets the same `data 52e` NTLM-over-LDAP bind rejection as the other LDAP tools here, so it
      can't run on this lab; DotNetPacket binds **simple** over 389 and completes. `-target-domain`
      and the SPN-exists cross-check are not ported.

- [x] `lookupsid.py` → `lookupsid <[domain/]user[:password]@host> [maxRid=1100] [port]` — **RID
      cycling**: open lsarpc, read the domain SID (LsarQueryInformationPolicy account-domain), then
      call **LsarLookupSids** over a run of consecutive `domainSid-<RID>` SIDs to enumerate accounts
      with no directory read. Reuses the existing `Lsarpc`/`Lsat` stack. The RID-cycling behaviour is
      the detectable signature and is faithful to impacket; the RID window / batch size are impl
      details (we sweep 0..maxRid in batches of 50; impacket 0..4000 in 1000s — a benign divergence).
      **Validated live, end-to-end** against the lab DC over SMB NTLMv2: resolved 19 accounts
      (Administrator/Guest/krbtgt/Domain Admins…/`VM$`), and **stock impacket lookupsid.py returns the
      identical domain SID + accounts + SID-type** (exact parity, incl. RID 498). The LsarLookupSids
      request NDR is covered by the existing lsat known-bytes tests. `-domain-sids` (brute both the
      account and primary domain) is not ported.

- [~] `GetNPUsers.py` → `get-npusers <domain-fqdn/[user[:password]]@host> [target-user] [port]`
      — AS-REP roasting. With a target user, send a Kerberos AS-REQ (no pre-auth) and format the
      AS-REP enc-part as a crackable `$krb5asrep$` hash; otherwise LDAP-search for accounts with
      `UF_DONT_REQUIRE_PREAUTH` (extensible-match filter) and roast each. New
      `DotNetPacket.Protocols.Krb5` area (AS exchange only). **Validated against the live lab KDC:**
      the AS-REQ is accepted and Wireshark decodes it exactly (krb-as-req, kdc-options 40810010
      — Windows logon set, see 2026-12-17 note; RC4, cname/sname/realm, PA-PAC-REQUEST); the
      KRB-ERROR is parsed (error 25); LDAP discovery
      found the roastable account. **Lab limitation:** this Samba 4.19 KDC does **not** honour
      `UF_DONT_REQUIRE_PREAUTH` — it returns `KDC_ERR_PREAUTH_REQUIRED` even for a flagged account,
      **and stock impacket gets the identical result** — so a real pre-auth-less AS-REP cannot be
      produced here. The AS-REP parser + roast formatter are therefore validated by oracle cross-
      check (roast strings match impacket's exact format expressions) and a synthetic AS-REP round-
      trip, not end-to-end. Scope: AS-REP roasting is a standard detection-research technique (the
      signal is the pre-auth-less AS-REQ); lab-only, see CLAUDE.md scope.

- [x] `getTGT.py` (core) → `kerb-tgt <domain-fqdn/user[:password]@host> [port]` — request a
      Kerberos TGT via an RC4-HMAC **PA-ENC-TIMESTAMP** AS exchange. Ported ahead of its list
      position because it is the prerequisite for the TGS examples (GetUserSPNs #8, getST). Proves
      the whole pre-auth + crypto chain: the AS-REP enc-part decrypts with the client key and yields
      the TGT session key. **Validated live against the lab KDC** (TGT obtained for Administrator,
      RC4 session key recovered; wrong password -> KDC_ERR_PREAUTH_FAILED), and **impacket getTGT.py
      obtains a TGT too**. RC4-HMAC crypto matches impacket byte-for-byte (known-answer tests); the
      pre-auth AS-REQ encoding is pinned and Wireshark-decoded. Writing a .ccache and the AES
      enctypes are not ported (RC4 only; the lab accepts it).
      **Next: `GetUserSPNs.py` #8** (Kerberoasting) builds the TGS-REQ on top of this TGT.

- [x] `GetUserSPNs.py` → `get-userspns <domain-fqdn/user[:password]@host> [target-user] [port]`
      — Kerberoasting. LDAP-search for accounts with a servicePrincipalName, then (with a TGT)
      request a service ticket per SPN via a TGS-REQ and format the service ticket's enc-part as a
      `$krb5tgs$` hash. Built the TGS layer on the TGT foundation: AP-REQ + authenticator (session-key
      encrypted, key usage 7) + the **authenticator checksum over the KDC-REQ-BODY** (HMAC-MD5, key
      usage 6). **Validated live, end-to-end**: roasted `svcroast` (SPN MSSQLSvc/db.lab.local:1433)
      and confirmed the hash decrypts with the known service password (ticket enc-part, key usage 2).
      Notable: this Heimdal/Samba KDC **rejects a TGS authenticator without the req-body checksum**
      (`KRB_AP_ERR_INAPP_CKSUM`) — **stock impacket omits it and fails here**, while DotNetPacket
      includes it (RFC 4120) and succeeds (see WIRE_DIFF). Known-bytes tests pin the TGS-REQ encoding,
      the `$krb5tgs$` format, and a captured TGS-REP parse. AES etypes / ccache output not ported.

- [~] `changepasswd.py` (SAMR NetUserChangePassword path) → `rpc-changepw <host> <user>
      <oldpassword> <newpassword> [domain] [port]` — a user changes their OWN password over SAMR via
      **SamrUnicodeChangePasswordUser2** (opnum 55), proving the old password (no admin, no handle).
      Benign. The new password is RC4-encrypted under the old NT hash; the old NT hash is
      DES-encrypted under the new NT hash (`NtlmCrypto.SamEncryptNtlmHash`, MS-SAMR 2.2.11.1.1).
      **Validated live** against the lab: changed a test user's password; the new password then
      authenticates where it failed before (the old one lingers only via NTLM's previous-password
      grace window). Crypto matches impacket byte-for-byte; known-bytes tests pin the NT hashes,
      SamEncrypt, and the request shape. Note: the lab's default **min password age = 1 day** returns
      STATUS_PASSWORD_RESTRICTION on a just-created account — validation used
      `samba-tool domain passwordsettings set --min-pwd-age=0`. The Kerberos (kpasswd) and LDAP
      change/reset paths, and the NTLM-hash (SamrChangePasswordUser) path, are not ported.

- [~] `badsuccessor.py` → `badsuccessor <search|add|delete|modify>
      <domain-fqdn/user[:password]@host> [dmsa] [target-ou] [target]` — the dMSA "BadSuccessor" technique (Server 2025).
      Owner-authorised for the research after being raised per the scope gate. Added the LDAP
      **write** path (Add/Modify/Delete) + a security-descriptor/ACL parser and `msDS-GroupMSAMembership`
      builder + SID conversion to `DotNetPacket.Protocols.Ldap`.
      **Validated against the lab:** `search` enumerates OUs, parses their real `nTSecurityDescriptor`,
      and reports identities with create/modify rights (Domain/Enterprise Admins correctly excluded
      via the domain SID, matching impacket → "(none)" on a default domain). LDAP Add/Modify/Delete
      succeed end-to-end on a real OU (result 0). The SID binary and the GroupMSAMembership SD are
      **byte-for-byte equal to impacket**; known-bytes tests pin them + the SD parse.
      **dMSA create/modify can't complete here** — the `msDS-DelegatedManagedServiceAccount` object
      class only exists on a Server-2025 schema (Samba returns "not a valid objectClass", which still
      proves the AddRequest was correctly encoded/parsed). The excluded-SID refinements and SID→name
      resolution are ported; the SDFlagsControl on the OU read is not sent (admin reads the DACL
      without it).

- [~] `ntlmrelayx.py` (SMB→SMB relay core) → `ntlmrelayx <target-host> [listen-port=4455] [victim-user victim-pass [domain]]`
      — an SMB2 **relay server**: it accepts a victim SMB connection, carries the NTLM SPNEGO
      handshake, and relays each token to a target SMB server so the victim's AUTHENTICATE (computed
      against the **target's** relayed challenge) authenticates *us* to the target as the victim.
      New: `Smb2RelayServer` + `IRelayTarget`/`Smb2RelayClientTarget` (port of
      `ntlmrelayx/servers/smbrelayserver.py`'s NEGOTIATE/SESSION_SETUP hooks), server-side SPNEGO
      helpers (`Spnego.WrapServerNegotiateHint`/`WrapChallenge`/`WrapAcceptCompleted`/
      `ExtractInitialToken`/`ExtractResponseTokenWithMic`), `Smb2Client.RelayChallenge`/
      `RelayAuthenticate`, `Smb2SessionSetupRequest.ParseSecurityBuffer`, and
      `DirectTcpTransport.FromAccepted`.
      **Scope-gated and OWNER-AUTHORISED.** This is the one example the CLAUDE.md scope gate names
      (a live-relay MITM tool); it was raised with the owner, who authorised the full working relay
      for the research. Built lab-first: loopback-bound listener, observable (prints the relayed
      challenge + outcome), **no evasion or targeting enhancements** over stock impacket.
      **Validated end-to-end against the lab DC**: a loopback victim (`Administrator`) relayed to the
      Samba DC → target returns STATUS_SUCCESS; the capture shows the **same NTLM server challenge in
      both concurrent sessions** (victim :4455 and target :445) — the canonical relay detection
      signal. Round-trip/known-structure tests cover the SPNEGO server helpers and the request parser.
      **NetNTLMv2 hash capture (added 2026-11-10):** `NtlmAuthenticate` (Type 3 / AUTHENTICATE parser)
      + `NetNtlmv2.Format` (port of `impacket.smbserver.outputToJohnFormat`) harvest the crackable
      hashcat line from every relayed authentication. The parse and the `user::domain:chal:ntproof:blob`
      format are **byte-for-byte equal to impacket** (known-bytes test pinned to a deterministic Type 3
      + its outputToJohnFormat line), and the live demo prints the captured NetNTLMv2 for the relayed
      victim.
      **HTTP relay server (added 2026-11-10):** `HttpRelayServer` in a new `DotNetPacket.Protocols.Http`
      project — an HTTP/1.1 server that coerces NTLM (`WWW-Authenticate: NTLM`, RFC 4559 style) and
      relays the victim to the same SMB target via `IRelayTarget` (now lifted into the Ntlm project so
      the SMB and HTTP servers share the outbound bridge). Port of
      `ntlmrelayx/servers/httprelayserver.py`. HTTP carries **bare base64 NTLMSSP** in the
      `Authorization` header (no SPNEGO), and the relay re-wraps for SMB. **Validated end-to-end against
      the lab DC** (`ntlmrelayx-http`): an HTTP victim is relayed to Samba SMB → STATUS_SUCCESS, the same
      server challenge appears in both the HTTP (:8081) and SMB (:445) sessions, and the NetNTLMv2 hash
      is captured. Instructive detail, documented in WIRE_DIFF: a bare-HTTP victim must **not** assert an
      NTLM MIC (`IncludeMic=false`) — the relay cannot forge the SPNEGO mechListMIC a MIC-asserting Type 3
      would require, which is exactly why MIC enforcement mitigates cross-protocol relay. In-process
      socket test drives the full 401→401→200 handshake against a fake target.
      **LDAP attack module (added 2026-11-12):** `LdapRelayClientTarget` (an `IRelayTarget` that drives
      an `LdapConnection` GSS-SPNEGO SASL bind) + `LdapConnection.RelayBindChallenge`/
      `RelayBindAuthenticate` relay a victim's NTLM to the DC's LDAP and bind as the victim — the core
      of `ntlmrelayx/attacks/ldapattack.py`; once bound, the existing rbcd/dacledit/addcomputer write
      primitives run over that channel. `ntlmrelayx-ldap` wires the SMB relay server to this target.
      **Validated live against the lab DC:** the capture shows `bindResponse saslBindInProgress`
      (NTLMSSP_CHALLENGE) then `bindResponse success` as `LAB\Administrator` — the relayed LDAP bind
      authenticated as the victim. The follow-on unsigned `searchRequest` is **reset by the DC**: the
      NTLM bind negotiated signing/sealing and the DC enforces LDAP integrity on operations, which the
      relay cannot satisfy without the session key — the mitigation, captured faithfully and reported
      as such. In-process test (fake LDAP server) pins both bind legs. An attack over a non-integrity
      LDAP endpoint (e.g. relaying to LDAPS or a DC without signing) is the remaining case.
      **Deferred increments:** the other relay servers (MSSQL/RPC/WinRM/WCF/RDP/raw), the remaining
      attack modules (DCSync/SMB exec/shadow-credentials), and the SOCKS session reuse.
      The SMB server downgrades to SMB 2.1 so it holds no 3.1.1
      preauth/signing state (the relay never has the session key — by design). Tracked here as a
      multi-part port; see `docs/WIRE_DIFF.md` for the challenge-reuse artifact.

- [~] `smbexec.py` → `smbexec <[domain/]user[:password]@host> <command> [share=C$] [port]`
      — remote command execution via a one-shot **svcctl service** (the psexec-without-RemComSvc
      technique). Creates a service whose `lpBinaryPathName` is a `%COMSPEC% /Q /c …` line that
      writes the command to a throwaway temp script, runs it, redirects output to a file on a
      readable share, then deletes the script; the caller reads that output file back off the share
      and removes it. New `SmbExecCommand` builds the interpreter binary path; it reuses the
      existing `Svcctl.CreateService`/`StartService`/`DeleteService` surface and a new
      `Smb2Client.DeleteFile`. Lab-only exec primitive, observable by design (prints the binPath +
      the random names + every SCM return code) and self-cleaning (service deleted immediately;
      output file removed after read).
      **Signature divergence is deliberate (the research point).** This is the one place where a
      *faithful* port would be counter-productive: smbexec's command line is a heavily-signatured
      tool IOC, not a protocol structure, so `SmbExecCommand` keeps the **behaviour** identical
      (svcctl CreateService → interpreter echoes a redirecting line into a temp script, runs it,
      deletes it; output to `\\%COMPUTERNAME%\<share>\<name>`; service deleted at once) while the
      **surface tokens differ** from impacket: `cmd.exe /c` vs `%COMSPEC% /Q /c`, `%TEMP%\<rand>.cmd`
      vs `%SYSTEMROOT%\<rand>.bat`, a plain random output name vs `__output_<rand>`, and
      10/16-char **alphanumeric** random names vs impacket's 8-char letters-only. Not evasion
      (no obfuscation/encoding/per-call dodging) — a fixed, documented alternative construction so a
      brittle string IOC misses this port while a behavioural detection still catches it. See
      `docs/WIRE_DIFF.md` for the token-by-token table and the behavioural invariants to key on.
      **Validated live against the lab DC:** the capture (`dotnetpacket-smbexec.pcap`) shows the
      `RCreateServiceW` (opnum 12) carrying our 10-char service name and the DotNetPacket-flavoured
      binPath, answered with DCERPC fault `0x1C010002` (`nca_s_op_rng_error`). **Samba's svcctl does
      not implement service creation** (same as the psexec `rpc-svcctl` demo), so the command cannot
      actually run here — and **stock impacket smbexec gets the identical `nca_s_op_rng_error`** on
      this lab; the execution + output-grab leg needs a Windows target. The `SERVER` mode (bind a
      local SMB server to catch output when no writable share exists), the semi-interactive
      `cmdloop`, and the `-shell-type powershell` encoder are not ported — the single-command SHARE
      path is the detection unit. Tests pin both sides of the divergence: the behaviour is present
      AND impacket's signature tokens (`%COMSPEC%`, `/Q /c`, `__output_`, `.bat`, `%SYSTEMROOT%`)
      are absent; the random-name helpers (alphanumeric alphabet, seed-determinism) are unit-tested.

- [~] `rbcd.py` → `rbcd <read|write|remove|flush> <domain-fqdn/user[:password]@host> <delegate-to> [delegate-from]`
      — read/edit **msDS-AllowedToActOnBehalfOfOtherIdentity** (Resource-Based Constrained Delegation).
      The attribute holds a security descriptor whose DACL lists the SIDs allowed to act on behalf of
      others against the target (S4U2Proxy). Reuses the `NtSecurityDescriptor`/`NtAce`/`NtAcl` model;
      `write` appends an ALLOW ACE (FullControl 0xF01FF) for the delegate-from SID, `remove` drops it,
      `flush` clears the attribute. **No SD-flags control** here — it is a plain attribute, not
      nTSecurityDescriptor.
      **Validated:** the empty SD `rbcd.create_empty_sd()` builds (Control 0x8004, owner
      BUILTIN\\Administrators, empty DACL) and the empty+ACE write SD are **byte-for-byte equal to
      impacket's getData()** (known-bytes tests). **`read` is validated live against the lab DC**: an
      attribute set through the system path with impacket's exact bytes is parsed back and the ACE SID
      resolved to its account name. **`write`/`flush` can't complete on Samba** — the DC answers the
      ModifyReplace with result 19 "attribute … can only be modified as system" (a Samba restriction
      on this attribute over LDAP, not an encoding bug: the DC parsed the modify and rejected it on a
      server rule, and stock impacket gets *less* far here — its NTLM bind is dropped by the lab).
      Wireshark shows our `modifyReplace` of the attribute on the wire. Kerberos/LDAPS out of scope
      (simple bind over 389).

- [x] `owneredit.py` → `owneredit <read|write> <domain-fqdn/user[:password]@host> <target> [new-owner]`
      — read or change the **Owner (OwnerSid)** of an object's security descriptor. Reuses the dacledit
      `NtSecurityDescriptor` model and the LDAP SD-flags control plumbing, here with
      **sdflags=0x01** (OWNER_SECURITY_INFORMATION) so the DC returns/replaces only the owner.
      **Fully validated against the lab DC:** `read` shows a target's owner (SID resolved to name);
      `write` sets the owner of a throwaway target to another principal — the DC accepts the
      ModifyReplace and a follow-up `read` confirms the change. The owner-only SD parse and the
      re-serialized write SD are **byte-for-byte equal to impacket's getData()** (known-bytes test),
      and the OWNER control value (`3003020101`) matches ldap3; Wireshark shows our search and modify
      carrying it. Kerberos/LDAPS out of scope (simple bind over 389, as the other LDAP ports).

- [x] `dacledit.py` → `dacledit <read|write|remove|backup|restore> <domain-fqdn/user[:password]@host> <target> [principal] [rights] [ace-type] [file]`
      — read and edit an object's DACL over LDAP. New round-trippable MS-DTYP model in
      `DotNetPacket.Protocols.Ldap`: `NtAce` / `NtAcl` / `NtSecurityDescriptor` (port of
      impacket's `ldaptypes` ACE/ACL/SR_SECURITY_DESCRIPTOR), plus LDAP **control** support on
      search and modify — the `LDAP_SERVER_SD_FLAGS` control (OID 1.2.840.113556.1.4.801,
      sdflags=0x04 → DACL only). `rights`: FullControl / ResetPassword / WriteMembers / DCSync /
      `0x<mask>`; `ace-type`: allowed / denied.
      **Fully validated against the lab DC:** `read` parses Administrator's 50-ACE DACL (types,
      masks, object GUIDs, trustees resolved to names); `write` grants a principal **DCSync** (two
      object ACEs, GUIDs 1131f6aa/1131f6ad) on a throwaway target — the DC accepts the
      ModifyReplace and a filtered `read` shows the two new ACEs (50→52); `remove` drops them
      (52→50). The ACE/SD bytes and the SD-flags control value are **byte-for-byte equal to
      impacket/ldap3** (known-bytes tests pin standard + object ACEs, the two-ACE build+append SD,
      a parse→reserialize identity, and the `3003020104` control value); Wireshark dissects our
      search and modify as carrying the SD-flags control identically to ldap3. `backup`/`restore`
      dump/restore the raw SD to a file. Kerberos (`-k`) and LDAPS are out of scope (the lab uses a
      simple bind over 389, as the other LDAP ports do).

- [~] `checkMSSQLStatus.py` → `mssql-cbt <host> [port]` — probe a SQL Server's TDS **PRELOGIN**
      encryption posture (the channel-binding precondition). New `DotNetPacket.Protocols.Tds`
      project: `TdsPreLogin` (option-table builder/parser, MS-TDS 2.2.6.5) + `TdsClient` (TDS packet
      framing over TCP/1433, port of `tds.MSSQL`). The example sends a PRELOGIN and reports the
      server's `ENCRYPTION` value: `ENCRYPT_REQ` means TLS is forced and channel binding / Extended
      Protection can be enforced; `ENCRYPT_OFF`/`ENCRYPT_NOT_SUP` means the login can go unencrypted
      and channel binding cannot bite. **Validated:** the PRELOGIN payload is **byte-for-byte equal
      to stock impacket's** (`tds.TDS_PRELOGIN`; known-bytes test pins it) and a live loopback
      capture dissects in Wireshark as a clean *TDS7 pre-login message* (Version 8.0.341, Encryption,
      ThreadID, Instance); our client reads the server's `ENCRYPT_REQ` back correctly.
      **Deferred:** the full LOGIN7/SSPI two-login channel-binding comparison impacket also performs
      (login once with CBT, once without, to see which the server accepts) — only the PRELOGIN
      encryption-posture leg is ported; see `docs/WIRE_DIFF.md`. No live SQL Server in the lab, so the
      end-to-end posture read was exercised against a loopback TDS responder.

- [~] `atexec.py` → `atexec <[domain/]user[:password]@host> <command> [port]` — remote command
      execution via the Task Scheduler (MS-TSCH / ITaskSchedulerService over `\atsvc`): register a
      hidden LocalSystem task that runs the command and redirects its output to a file under
      `%SystemRoot%\Temp`, run it, poll SchRpcGetLastRunInfo, read the output from ADMIN$\Temp over
      SMB, then delete the task + file. **Lab-only exec primitive.** New `Tsch` client
      (SchRpcRegisterTask/Run/Delete/GetLastRunInfo) + the task-XML builder.
      **Signature divergence is deliberate (2026-11-13).** Both the task XML and the command line are
      heavily-signatured tool IOCs, not protocol structures, so — as for smbexec — the **behaviour**
      is kept (a hidden, run-on-demand LocalSystem/HighestAvailable task spawning a command
      interpreter, output to a Temp file read back over ADMIN$) while the **signaturable constants
      differ** from impacket: the task XML's `StartBoundary` is `2019-05-02T14:00:00` not impacket's
      famous `2015-07-15T20:35:13.2757294`, `ExecutionTimeLimit` `PT72H` not `P3D`, `Priority` 5 not
      7, and the trailing-whitespace artifact after `</Task>` is dropped; the command line is
      `cmd.exe /c <cmd> 1> %SystemRoot%\Temp\<r12>.log 2>&1` not `/C … > %windir%\Temp\<r8>.tmp 2>&1`,
      with independent alphanumeric task/output names rather than one 8-letter name reused for both.
      Not evasion — a fixed, documented alternative, so a brittle XML/command IOC misses this port
      while a behavioural detection still catches it. The schema element order is kept so Windows Task
      Scheduler still accepts it. See `docs/WIRE_DIFF.md` for the token table.
      **Cannot be validated end-to-end on this lab — Samba does not implement MS-TSCH** (the `\atsvc`
      open returns STATUS_OBJECT_NAME_NOT_FOUND / 0xC0000034, which the example reports), so the task
      XML never reaches the wire here; the divergence is pinned by unit tests instead (impacket's IOC
      constants absent, behaviour present). The RegisterTask/Run/Delete request NDR is validated
      **structurally against impacket's tsch encoder** (known-bytes tests on synthetic inputs),
      matching except our documented referent-id scheme and zero-filled pad. End-to-end run needs a
      Windows target. The `-session-id` / Author-log tampering options are not ported.

- [~] `addcomputer.py` (SAMR method) → `rpc-addcomputer <[domain/]user[:password]@host> <computer-name> [port]`
      — create a machine account via **SamrCreateUser2InDomain** (WORKSTATION_TRUST_ACCOUNT) over
      the sealed SAMR-over-SMB pipe: the account-creation event a SOC detects (noPac / RBCD
      primitive). **First write example** — lab-first and **self-cleaning**: it creates the
      (disabled) account, reports the RID, then **deletes it** (SamrDeleteUser) so the DC is left
      unchanged. Validated live: created `PWNLAB01$` (RID 1105), deleted it, LDAP confirms it is
      gone; stock impacket's full SAMR addcomputer also works on the lab. Known-bytes test pins the
      CreateUser2 request NDR. **Deferred:** the password-set (SamrSetPasswordInternal4New, needs the
      big `SAMPR_USER_ALL_INFORMATION` NDR struct + the SMB session key threaded through for the RC4
      password buffer) and the enable (SamrSetInformationUser2 UserControl) — so this port creates
      and removes, it does not leave a usable account. The LDAPS add method needs a TLS transport
      (deferred, as for the other LDAP write paths).

- [x] `attrib.py` → `smb-attrib` (query) / `smb-attrib-set` (set) — read or change a file/directory's
      DOS attributes over pure SMB2 (QUERY_INFO / **SET_INFO** FileBasicInformation). Benign. Added
      SMB2 SET_INFO (`Smb2SetInfoRequest`, `Smb2Client.SetInfo`) and `FileBasicInformation`. Validated
      live against the lab SYSVOL: queried Normal, set ReadOnly+Hidden (0x3), re-queried to confirm,
      cleared back to Normal; a directory shows the Directory bit; impacket's attrib.py agrees.
      Known-bytes tests pin the SET_INFO body and the FileBasicInformation buffer.

- [x] `smb-header` — demo: build + hex-dump an SMBv1 header
- [x] `ntlm-negotiate` — demo: build + hex-dump an NTLMSSP NEGOTIATE
- [x] `smb2-negotiate <host> [port]` — live SMB2 NEGOTIATE, dumps both directions
- [x] `smb2-login <[domain/]user[:password]@host> [port]` — live NTLMv2 SESSION_SETUP
- [x] `smb2-connect <[domain/]user[:password]@host> <share> [port]` — signed TREE_CONNECT
- [x] `smb2-cat <[domain/]user[:password]@host> <share> <path> [port]` — read a file (CREATE/READ/CLOSE)
- [x] `smb2-ls <[domain/]user[:password]@host> <share> [path] [port]` — directory listing (QUERY_DIRECTORY)
- [x] `smb2-info <[domain/]user[:password]@host> <share> [port]` — filesystem info (QUERY_INFO)
- [x] `dcerpc-bind <[domain/]user[:password]@host> [interface] [port]` — DCERPC bind over IPC$
- [x] `rpc-shares <[domain/]user[:password]@host> [port]` — srvsvc NetrShareEnum (share recon)
- [x] `rpc-shares-sealed <[domain/]user[:password]@host> [seal|sign] [port]` — NetrShareEnum over NTLMSSP sign/seal
- [x] `rpc-dump <[domain/]user[:password]@host> [port]` — mgmt inq_if_ids interface enumeration (rpcdump, over SMB)
- [x] `rpc-dump-tcp <host> [port]` — same over ncacn_ip_tcp to the endpoint mapper (DCERPC over TCP, no SMB)
- [x] `rpcmap <host> [port=135]` — map which interfaces are reachable at an endpoint (rpcmap): mgmt inq_if_ids list + a brute-bind scan of the well-known UUIDs reporting BIND_ACK vs provider-reject per interface
- [x] `rpc-getarch <host> [port]` — target architecture via an NDR+NDR64 two-context bind (getarch)
- [x] `rpc-epm-map <host> [interface] [port]` — resolve an interface's dynamic TCP port via epm ept_map
- [x] `rpc-samr-tcp <[domain/]user[:password]@host> [epm-port=135]` — full RPC-over-TCP flow: ept_map samr, connect, sealed bind, enumerate
- [x] `rpc-services <[domain/]user[:password]@host> [port]` — svcctl service enumeration (services.py list)
- [x] `rpc-svcconfig <[domain/]user[:password]@host> <service> [port]` — svcctl per-service config (QueryServiceConfigW)
- [x] `rpc-svcstatus <[domain/]user[:password]@host> <service> [port]` — svcctl live service status (RQueryServiceStatus)
- [x] `rpc-svcctl <[domain/]user[:password]@host> [port]` — svcctl service-control (psexec signature, lab/benign)
- [x] `rpc-hostinfo <[domain/]user[:password]@host> [port]` — wkssvc/srvsvc host & OS recon
- [x] `rpc-srvinfo <[domain/]user[:password]@host> [port]` — srvsvc NetrServerGetInfo level 102
- [x] `rpc-lsa <[domain/]user[:password]@host> [port]` — lsarpc account domain + SID (+ DNS/forest info on a DC)
- [x] `rpc-privs <[domain/]user[:password]@host> [port]` — lsarpc LSA privilege enumeration
- [x] `rpc-accountrights <[domain/]user[:password]@host> <sid> [port]` — lsarpc rights granted to a SID
- [x] `rpc-privlookup <[domain/]user[:password]@host> <privilege-name|luid> [port]` — lsarpc privilege name<->LUID
- [x] `rpc-lookupsid <[domain/]user[:password]@host> [port]` — lsat SID->name (lookupsid)
- [x] `rpc-lookupsid2 <[domain/]user[:password]@host> [port]` — lsat SID->name via LookupSids2 (modern Windows)
- [x] `rpc-lookupnames2 <[domain/]user[:password]@host> [names-csv] [port]` — lsat name->SID via LookupNames2 (modern Windows)
- [x] `rpc-lookupnames <[domain/]user[:password]@host> [names-csv] [port]` — lsat name->SID
- [x] `rpc-enumusers <[domain/]user[:password]@host> [port]` — samr domain user enumeration
- [x] `rpc-dispinfo <[domain/]user[:password]@host> [port]` — samr display-info enumeration (samrdump)
- [x] `rpc-dispgroups <[domain/]user[:password]@host> [port]` — samr group display enumeration
- [x] `rpc-enumgroups <[domain/]user[:password]@host> [port]` — samr domain group + alias enumeration
- [x] `rpc-passpol <[domain/]user[:password]@host> [port]` — samr domain password + lockout policy
- [x] `rpc-domaininfo <[domain/]user[:password]@host> [port]` — samr domain general info (role + counts)
- [x] `rpc-samrdump <[domain/]user[:password]@host> [port]` — full samrdump.py-style SAMR dump
      (domain info + password/lockout policy + users + groups) chaining the validated SAMR calls
- [x] `rpc-aliasmem <[domain/]user[:password]@host> [alias-name|rid] [port]` — samr alias (local group) membership
- [x] `rpc-reg <[domain/]user[:password]@host> [subkey] [port]` — winreg remote-registry recon
- [x] `rpc-regquery <[domain/]user[:password]@host> <subkey> <value> [port]` — winreg read a named value
- [x] `rpc-regenum <[domain/]user[:password]@host> [subkey] [port]` — winreg enumerate a key's values
- [x] `rpc-regkeys <[domain/]user[:password]@host> [subkey] [port]` — winreg enumerate a key's subkeys
- [ ] Port of `examples/smbclient.py`
- [ ] Port of `examples/rpcdump.py`
- [ ] Port of `examples/rpcdump.py`
- [ ] (others — add as prioritized by the SOC's detection needs)

## Wire-compatibility notes

Record notable differences found when diffing DotNetPacket vs. stock impacket
captures here (what differs, why, and whether it is detection-relevant).

- **2026-10-29 — SMB2 NEGOTIATE validated against Samba 4.19 (SMB2-only).**
  `smb2-negotiate` negotiated SMB 3.1.1 successfully. Wireshark/tshark (`-O smb2`)
  dissects the request as a clean `Negotiate Protocol Request` with no malformed
  fields: StructureSize 0x24, 5 dialects (2.0.2–3.1.1), SecurityMode signing
  enabled, Capabilities 0x6f fully decoded, and both negotiate contexts parsed
  (Preauth Integrity SHA-512 + 32-byte salt; Encryption AES-128-GCM/CCM). tshark
  computes the Preauth Hash, confirming byte-perfect layout.
  - _Realism gaps vs. a real Win10/11 client:_ (1) the full five negotiate
    contexts are now sent (closed 2026-11-25); (2) ClientGuid is now a stable
    per-machine GUID (closed 2026-11-30), not random per connection; (3) the credit model is now
    implemented (closed 2026-11-29: CreditCharge 0 on NEGOTIATE, multi-credit on
    large READ/WRITE/IOCTL, a ramping CreditRequest that maintains a window).
    None are malformed, but each is a potential discriminator worth closing or
    studying.
- **2026-10-29 — NTLMv2 SMB2 SESSION_SETUP validated against Samba 4.19.**
  `smb2-login` completes the two-round handshake and the server returns
  STATUS_SUCCESS / SPNEGO `negResult: accept-completed`; a wrong password returns
  STATUS_LOGON_FAILURE, confirming real credential validation. tshark dissects
  the exchange as a normal NTLMSSP NEGOTIATE/CHALLENGE/AUTHENTICATE with the
  client mechListMIC accepted.
  - _Realism gaps vs. a real Win10/11 client:_ (1) NEGOTIATE_KEY_EXCH is not set
    and GSS signing is unsealed — a real client sets key exchange and RC4-seals
    the signature; dropping it keeps the mechListMIC deterministic but is a
    discriminator. (2) The AUTHENTICATE target info adds MsvAvTargetName as of
    2026-11-29 (cifs/<server>); MsvAvChannelBindings is still omitted (a TLS
    channel concept, not sent on plain SMB). (3) NTLM negotiate flags are a fixed
    set — confirm against a real client capture.
- **2026-10-29 — Signed SMB2 TREE_CONNECT validated against Samba (signing
  mandatory).** With `server signing = mandatory`, `smb2-connect` reaches
  `\\host\public`: SMB 3.1.1 preauth-integrity hash + SP800-108 KDF
  (`"SMBSigningKey\0"` + 0x00 separator — the double-NUL form) + AES-CMAC produce
  a signature Samba accepts (STATUS_SUCCESS), and the client verifies the
  server's signed responses (ServerSig OK). A wrong key is rejected with
  STATUS_ACCESS_DENIED ("Bad SMB2 signature" in the server log). tshark shows
  the Tree Connect as a normal signed SMB2 PDU.
  - _Implementation note:_ only the SMB 3.1.1 signing path is implemented
    (AES-CMAC). SMB 2.x (HMAC-SHA256) and 3.0.x (different KDF label/context)
    are not yet covered.
- **2026-10-29 — Signed file read (CREATE/READ/CLOSE) validated against Samba.**
  `smb2-cat` reads `\\host\public\readme.txt` end to end: signed CREATE opens the
  file (FileId + EndOfFile returned), signed READ returns the 59 bytes, signed
  CLOSE succeeds — all STATUS_SUCCESS, content byte-exact. tshark shows normal
  signed Create/Read/Close PDUs (Filename, FileId, Read Length all correct).
  - _Realism gap:_ CREATE sends no create contexts; Windows sends DHnQ (durable
    handle), MxAc (maximal access query), and QFid. Adding them is the next step
    toward a Windows-identical open.
- **2026-10-29 — DCERPC BIND over SMB named pipe validated against Samba.**
  `dcerpc-bind` connects IPC$, opens the pipe (CREATE), and binds via
  FSCTL_PIPE_TRANSCEIVE (IOCTL). srvsvc/wkssvc/lsarpc/svcctl all return BIND_ACK
  with result = acceptance; tshark dissects a clean Bind (abstract syntax +
  NDR v2 transfer syntax) and Bind_ack. The server answers the transceive with an
  async STATUS_PENDING interim first, which the client skips before reading the
  real reply. This is the transport every impacket DCE/RPC example sits on; a
  real call still needs the NDR layer + REQUEST/RESPONSE PDUs.
- **2026-10-29 — srvsvc NetrShareEnum (share recon) validated against Samba.**
  `rpc-shares` binds srvsvc and calls NetrShareEnum (opnum 15, level 1) with an
  NDR REQUEST stub, parses the NDR RESPONSE, and lists the real shares: `public`
  (DiskTree) and `IPC$` (Ipc, special, remark "IPC Service (DotNetPacket Lab)").
  tshark dissects it as `Operation: NetShareEnumAll (15)`, Level 1, TotalEntries 2.
  This is the first end-to-end impacket-style RPC call. NDR coverage is still
  minimal (referents + conformant-varying strings); richer calls need structs,
  scalar arrays, and non-string pointers.
- **2026-10-29 — svcctl service-control (psexec signature) exercised against Samba.**
  `rpc-svcctl` binds svcctl, opens the SCM (ALL_ACCESS -> ERROR_ACCESS_DENIED for a
  non-admin user; CONNECT -> ERROR_SUCCESS, a valid 20-byte context handle), then
  issues a benign CreateServiceW (cmd.exe echoing a lab marker) and closes the
  handle. tshark shows OpenSCManagerW / CreateServiceW / CloseServiceHandle with
  the service name + binary path intact. Context-handle in/out is validated by the
  SCM open+close round-trip.
  - _Behavioral artifact:_ Samba answers CreateServiceW (opnum 12) with DCERPC
    fault `nca_op_rng_error` (0x1c010002) — it does not implement remote service
    creation. impacket hits the same wall, confirming our stub is well-formed; the
    request-side signature matches a real psexec create. Against real Windows the
    call would instead proceed or return ERROR_ACCESS_DENIED — a server-type
    discriminator worth recording.
  - _Scope:_ lab/benign only. The example never leaves a service behind (it deletes
    on the success path, which Samba never reaches).
- **2026-10-29 — Host/OS recon (wkssvc + srvsvc GetInfo) validated against Samba.**
  `rpc-hostinfo` reads wkssvc NetrWkstaGetInfo(100) -> ComputerName LABSRV,
  Domain WORKGROUP, OS 6.1 (platform 500), and srvsvc NetrServerGetInfo(101) ->
  Name LABSRV, type 0x00809a03, comment "DotNetPacket Lab" — all matching the lab
  server config. Exercises the level-union -> struct -> deferred unique-string NDR
  decode path. (Samba reports itself as OS 6.1; real Windows reports its true
  build — an OS-version recon signal the SOC can diff.)
- **2026-10-29 — lsarpc account-domain + SID recon validated against Samba.**
  `rpc-lsa` does LsarOpenPolicy2 (MAXIMUM_ALLOWED) then LsarQueryInformationPolicy
  (opnum 7, PolicyAccountDomainInformation) -> domain LABSRV, SID
  S-1-5-21-2786383041-2443124272-643774106. Exercises RPC_UNICODE_STRING, RPC_SID
  (conformant), and a 4-byte-tag union. The byte layout was taken from an impacket
  capture and is pinned by a known-bytes test. Note: Samba implements opnum 7
  (QueryInformationPolicy) but not opnum 46 (QueryInformationPolicy2) — impacket's
  Policy2 call faults here, so we use opnum 7.
- **2026-10-29 — lsat LsarLookupSids (SID->name) validated against Samba.**
  `rpc-lookupsid` resolves well-known SIDs and account-domain RIDs:
  S-1-5-32-544 -> BUILTIN\Administrators (Alias), S-1-5-32-545 -> BUILTIN\Users,
  S-1-1-0 -> Everyone, S-1-5-18 -> NT Authority\SYSTEM, <domainSid>-501 ->
  LABSRV\nobody, -513 -> LABSRV\None; 500/512 come back unresolved on this
  standalone server. Exercises array-of-structs NDR both ways (input SID array;
  output referenced-domain list + translated-names array with enum16 Use + pad).
  Byte layout taken from an impacket capture; parser covered by a synthetic
  round-trip test and the live run.
- **2026-10-29 — samr domain user enumeration validated against Samba.**
  `rpc-enumusers` runs the full chain: SamrConnect -> EnumerateDomainsInSamServer
  (LABSRV, Builtin) -> LookupDomainInSamServer(LABSRV) -> domain SID
  S-1-5-21-2786383041-2443124272-643774106 -> OpenDomain -> EnumerateUsersInDomain
  -> RID 1000 labuser. Threads server/domain context handles through five calls and
  re-marshals the looked-up SID into OpenDomain. The two enumerate calls share one
  SAMPR_RID_ENUMERATION parser; covered by a synthetic round-trip test and the live run.
- **2026-10-29 — lsat LsarLookupNames (name->SID) validated against Samba.**
  `rpc-lookupnames` resolves names to full SIDs by combining each referenced-domain
  SID with the returned RID: labuser -> S-1-5-21-2786383041-2443124272-643774106-1000
  (User), Everyone -> S-1-1-0, nobody -> S-1-22-1-65534 (Samba's Unix-user SID
  mapping), Administrator -> unresolved. Completes the lsat SID<->name pair.
  Byte layout from an impacket capture; parser covered by a synthetic round-trip test.
  Samba groups/aliases enumeration (samr opnums 11/15) was also confirmed to work but
  returns empty on this standalone server, so it was left unported for now.
- **2026-10-30 — samr per-user detail query validated against Samba.**
  `rpc-enumusers` now opens each enumerated user (SamrOpenUser, opnum 34) and queries
  SamrQueryInformationUser2 (opnum 47, UserGeneralInformation / level 1): labuser ->
  PrimaryGroupId 513, FullName/comments empty. The SAMPR_USER_GENERAL_INFORMATION
  union (UserName, FullName, PrimaryGroupId, AdminComment, UserComment) has empty-but-
  allocated string buffers (non-null referent, actual=0), handled by the parser.
  Byte layout from an impacket capture; parser covered by a synthetic round-trip test.
- **2026-10-30 — First DotNetPacket-vs-impacket wire diff recorded (docs/WIRE_DIFF.md).**
  Using `tools/fingerprint.sh` on captures of both clients against the same Samba
  host: SMB2 NEGOTIATE Capabilities 0x6f (DotNetPacket) vs 0x40 (impacket), ciphers
  GCM+CCM vs CCM-only, and NTLM Type1/Type3 carry a 10.0.19041 Version block
  (DotNetPacket) vs none (impacket). These are concrete impacket fingerprints that a
  Windows-like .NET client breaks — the brittleness the project studies. A real
  Windows capture is still needed as the third column to confirm DotNetPacket matches
  Windows (not just differs from impacket).
- **2026-10-30 — SMB2 QUERY_DIRECTORY + QUERY_INFO validated against Samba.**
  `smb2-ls` lists \\host\public (., .., readme.txt 59B); `smb2-info` reads the
  file-system volume label (public), serial, and size via QUERY_INFO
  (FileFsVolumeInformation + FileFsSizeInformation). Completes the SMB2 verb set
  (CREATE/READ/WRITE/CLOSE/QUERY_DIRECTORY/QUERY_INFO/IOCTL).
- **2026-10-30 — winreg / remote registry (MS-RRP) validated against Samba.**
  `rpc-reg` binds winreg, OpenHKLM (opnum 2) -> HKEY, BaseRegGetVersion (opnum 26)
  -> 5, BaseRegOpenKey (opnum 15) "SOFTWARE\Microsoft\Windows NT\CurrentVersion" ->
  OK, then BaseRegCloseKey (opnum 5) on both handles. Wireshark's winreg dissector
  parses every PDU cleanly. The input strings are RRP_UNICODE_STRINGs (NUL counted
  in Length/MaxLength and the conformant buffer — unlike the RPC_UNICODE_STRINGs
  used by lsarpc/samr), encoded by `NdrWriter.WriteRrpUnicodeString` and pinned by a
  known-bytes test. dwOptions is sent as 0 (REG_OPTION_NON_VOLATILE, what Windows
  sends) rather than impacket's 1 — a candidate fingerprint for the WIRE_DIFF column.
  BaseRegEnumKey/QueryInfoKey left unported (QueryInfoKey faults on standalone Samba).
- **2026-10-30 — DCERPC NTLMSSP sign/seal validated against Samba.**
  `rpc-shares-sealed` performs an authenticated bind (BIND + NTLMSSP NEGOTIATE →
  BIND_ACK + CHALLENGE → AUTH3 + AUTHENTICATE) with NTLM key exchange, then runs
  srvsvc NetrShareEnum at both RPC_C_AUTHN_LEVEL_PKT_INTEGRITY (sign) and
  _PKT_PRIVACY (seal); Samba (mandatory signing) accepts both and the responses
  verify. The GSS sign/seal math is pinned to impacket byte-for-byte by golden
  vectors (`DcerpcAuthTests`): SIGNKEY/SEALKEY derivation, the RC4-encrypted 8-byte
  checksum, and the body-then-checksum keystream order. Two NTLM2 DCERPC quirks were
  essential: the signature covers the whole PDU minus the verifier (not just the
  stub), while only the stub is sealed; and the DCERPC AUTHENTICATE omits the MIC and
  version block that the SMB/SPNEGO path carries. This lets every ported RPC call ride
  the signed/sealed channel a modern Windows client negotiates by default.
- **2026-10-30 — mgmt rpc_mgmt_inq_if_ids (rpcdump) validated against Samba.**
  `rpc-dump` binds the mgmt interface over the srvsvc pipe and calls inq_if_ids
  (opnum 0); Samba returns srvsvc 3.0 and mgmt 1.0, matching stock impacket's
  rpcdump output. The response NDR — a unique pointer to a conformant
  rpc_if_id_vector_t (max_count, count, a unique pointer per entry), the deferred
  rpc_if_id_t structs (uuid + major + minor), then error_status — is pinned by a
  known-bytes test. mgmt has no pipe of its own; it is bound over an existing
  endpoint, so it is reached via DcerpcInterface.Mgmt.Pipe (srvsvc) rather than
  listed in WellKnown.
- **2026-10-30 — samr domain password policy (SamrQueryInformationDomain) validated against Samba.**
  `rpc-passpol` connects/enumerates/opens the account domain, then queries
  DomainPasswordInformation (level 1) and DomainLockoutInformation (level 12): Samba
  returns min password length 5, history 0, no complexity, no lockout threshold —
  matching its smb.conf. The union buffer (unique referent + 4-byte discriminant +
  level struct, with NT relative-time LARGE_INTEGERs for the age/duration fields) is
  pinned by known-bytes tests; `Samr.RelativeTimeToDays` converts the ages (null for
  the never sentinel). This is the enum4linux / samrdump password-policy dump.
- **2026-10-30 — lsarpc LsarEnumeratePrivileges validated against Samba.**
  `rpc-privs` opens the LSA policy and enumerates privileges (opnum 2); Samba
  returns 9 (SeMachineAccountPrivilege, SeTakeOwnershipPrivilege, SeBackupPrivilege,
  SeRestorePrivilege, SeRemoteShutdownPrivilege, SePrintOperatorPrivilege,
  SeAddUsersPrivilege, SeDiskOperatorPrivilege, SeSecurityPrivilege) with their
  LUIDs. The response — EnumerationContext, an LSAPR_PRIVILEGE_ENUM_BUFFER (count +
  conformant array of RPC_UNICODE_STRING-header + LUID, with deferred name buffers) —
  is pinned by a known-bytes test. srvsvc NetrSessionEnum and wkssvc NetrWkstaUserEnum
  were also probed but need admin on Samba (rpc_s_access_denied for a plain user), so
  they were left unported.
- **2026-10-30 — Samba AD DC lab stood up; DCERPC over ncacn_ip_tcp validated.**
  Standalone `smbd` serves no TCP/135, so to validate DCERPC-over-TCP a Samba Active
  Directory DC was provisioned in the lab (realm LAB.LOCAL; `samba` daemon bound to
  127.0.0.1, IPv4-only, winbind installed), which listens on 135 (epmapper), 445,
  389, 88 and 464. This setup is scripted and reproducible via `tools/lab-addc.sh`
  (`up` / `down` / `status` / `destroy`); the provisioned DC is ephemeral (lives under
  /tmp), so re-run it after a container reset. `rpc-dump-tcp` connects to 127.0.0.1:135 over raw TCP (no SMB),
  binds the mgmt interface anonymously, and calls inq_if_ids — returning the epm
  (e1af8308-…) and mgmt interfaces, matching an impacket ncacn_ip_tcp bind. The
  transport is now abstracted behind `IDcerpcTransport` (`SmbPipeTransport` for
  ncacn_np, `TcpDcerpcTransport` for ncacn_ip_tcp) so the bind/sign-seal/call logic is
  shared. Next over TCP: epmapper `ept_lookup` (full endpoint + dynamic-port
  enumeration via protocol towers).
- **2026-10-30 — epmapper ept_map validated against the Samba AD DC.**
  `rpc-epm-map` binds the epm interface over ncacn_ip_tcp:135 and calls ept_map
  (opnum 3) with a 5-floor request tower (interface UUID, NDR, RPC-CO, TCP, IP);
  the DC returns samr → 49154 and lsarpc → 49153, matching impacket's hept_map. The
  request-tower encoding and the returned-tower parse (port read big-endian from the
  TCP floor) are pinned by a known-bytes test. Note a fingerprint: Samba's returned
  host floor is 0.0.0.0, where Windows returns the server's actual address.
  `ept_lookup` (enumerate all endpoints) is not ported — Samba answers the blanket
  query with ept_s_not_registered (impacket hits the same wall), so it can't be
  validated here.
- **2026-10-31 — full RPC-over-TCP flow (ept_map -> sealed samr) validated against the DC.**
  `rpc-samr-tcp` chains the whole modern-Windows path with no SMB anywhere: bind the
  endpoint mapper on 135, ept_map samr to its dynamic port (49154), open a second TCP
  connection straight to it, NTLMSSP packet-privacy (sign+seal) bind as the domain
  Administrator, then SamrConnect/EnumerateDomains/LookupDomain/OpenDomain/
  EnumerateUsers — returning LAB + BUILTIN and RIDs 500/501/502. tshark shows two TCP
  sessions (EPM Map on 135, then SAMR bind+AUTH3+sealed calls on 49154), matching an
  impacket ncacn_ip_tcp samrdump. This confirms the NTLM sign/seal context works over
  `TcpDcerpcTransport` as well as the SMB pipe — the transport abstraction holds end to
  end. The feature composes already-tested parts (Epm, DcerpcPipe sign/seal, Samr), so
  it is covered by their unit tests plus this live run.
- **2026-10-31 — getarch (NDR64 two-context bind) validated against the Samba AD DC.**
  `rpc-getarch` binds the mgmt interface over ncacn_ip_tcp:135 offering two
  presentation contexts — NDR (ctx 0) and NDR64 (ctx 1) — and reads the per-context
  result list. Samba accepts ctx 0 (NDR) and rejects ctx 1 (NDR64) with
  provider_rejection / reason 2 (transfer syntaxes not supported), so the example
  reports "x86 or non-Windows (Samba)". A modern x64 Windows host instead accepts the
  NDR64 context — that is the whole detection trick. Required extending DcerpcBind to
  emit a second context and DcerpcBindAck to parse the full result list; the parse is
  pinned by a known-bytes test from the captured dual-context BIND_ACK. tshark confirms
  the two offered contexts (32-bit NDR + 64-bit NDR). The getarch "x64" branch itself
  can only be confirmed against a real Windows host (this lab shows the reject branch).
- **2026-10-31 — svcctl service enumeration (services.py list) validated against the DC.**
  `rpc-services` opens the SCM with ENUMERATE access and calls REnumServicesStatusW
  (opnum 14) using the SCM's two-call buffer-sizing dance: the first call (cbBufSize=0)
  returns WERR_MORE_DATA + pcbBytesNeeded, the second returns the packed buffer. That
  buffer is not ordinary NDR — it holds fixed 36-byte ENUM_SERVICE_STATUSW records (two
  name byte-offsets + a 7-DWORD SERVICE_STATUS) with the names stored at those offsets
  within the same buffer. Against the DC (as Administrator) it lists Spooler / NETLOGON
  / RemoteRegistry (RUNNING) and WINS (STOPPED) with display names, matching impacket's
  services.py. The offset-buffer parser is pinned by a known-bytes test from the
  captured buffer; tshark shows OpenSCManager -> EnumServicesStatusW (WERR_MORE_DATA) ->
  EnumServicesStatusW (data) -> Close. Needs admin: a non-admin Samba user gets access
  denied, so this is DC/admin-validated.
- **2026-10-31 — svcctl per-service config (QueryServiceConfigW) validated against the DC.**
  `rpc-svcconfig <service>` opens the service and calls RQueryServiceConfigW (opnum 17),
  again a two-call sizing dance (first returns WERR_INSUFFICIENT_BUFFER + pcbBytesNeeded).
  The QUERY_SERVICE_CONFIGW response is ordinary NDR (unlike the enum buffer): three
  DWORDs, five deferred string pointers and a tag DWORD, then the strings in field order.
  Against the DC it reports Spooler's binary path (/usr/.../samba/svcctl/smbd), start type
  DEMAND_START, and account LocalSystem — matching impacket's services.py; tshark shows
  OpenSCManager -> OpenService -> QueryServiceConfigW (WERR_INSUFFICIENT_BUFFER) ->
  QueryServiceConfigW (data) -> Close. Parser pinned by a known-bytes test. A nice
  fingerprint falls out: Samba reports a Unix smbd path where Windows reports a
  %SystemRoot% .exe.
- **2026-10-31 — samr group/alias enumeration (samrdump groups) validated against the DC.**
  `rpc-enumgroups` adds SamrEnumerateGroupsInDomain (opnum 11) and
  SamrEnumerateAliasesInDomain (opnum 15); both return a SAMPR_RID_ENUMERATION, the
  same structure the user-enum already parses, so they reuse ParseRidEnumeration with
  no new parser. Against the DC it lists 12 groups (Domain Admins, Schema Admins,
  Enterprise Admins, Protected Users, ...) and 5 aliases (Cert Publishers, DnsAdmins,
  ...), matching impacket's samrdump. tshark shows Connect -> ... -> OpenDomain ->
  EnumDomainGroups -> EnumDomainAliases. On a standalone (non-DC) Samba these return
  empty, which is why this was deferred until the DC lab existed.
- **2026-10-31 — winreg BaseRegQueryValue (reg.py value read) validated against the DC.**
  `rpc-regquery <subkey> <value>` opens HKLM, opens the subkey, and reads a named value
  (opnum 17): HKLM\...\CurrentVersion\SystemRoot = "c:\Windows" (REG_SZ), CurrentVersion
  = "6.1". A gotcha worth recording: the lpData [in,out] byte array is conformant-
  VARYING, and sending it empty (MaxCount=0) is rejected by Samba with nca_s_fault_ndr;
  so — like reg.exe and impacket — the client sends a non-empty buffer (512 bytes) and,
  on ERROR_MORE_DATA, re-queries at the returned size (sizing exactly on the retry).
  Parser pinned by a known-bytes test; tshark shows OpenHKLM -> OpenKey -> QueryValue ->
  CloseKey.
- **2026-11-01 — winreg BaseRegEnumValue (reg.py key-value listing) validated against the DC.**
  `rpc-regenum <subkey>` enumerates a key's values: calls BaseRegEnumValue (opnum 10)
  with an increasing index until WERR_NO_MORE_ITEMS. The request pre-allocates both an
  empty value-name RPC_UNICODE_STRING (Length 0, a sized MaximumLength + Buffer the
  server fills) and the same conformant-varying data buffer as QueryValue, re-querying
  larger on ERROR_MORE_DATA. Against the DC it lists CurrentVersion's SystemRoot
  ("c:\Windows") + CurrentVersion ("6.1") and Tcpip\Parameters' Hostname ("vm") +
  Domain (""). tshark shows OpenHKLM -> OpenKey -> EnumValue(0) -> EnumValue(1) ->
  EnumValue(2)=WERR_NO_MORE_ITEMS. Parser pinned by a known-bytes test. This closes the
  earlier "EnumValue has fiddly nested pre-allocated buffers" gap.
- **2026-11-01 — lsarpc DNS/forest domain info (QueryInformationPolicy2 L12) validated on the DC.**
  `rpc-lsa` now also calls LsarQueryInformationPolicy2 (opnum 46) with
  PolicyDnsDomainInformation (level 12): LSAPR_POLICY_DNS_DOMAIN_INFO = three
  RPC_UNICODE_STRINGs (NetBIOS/DNS-domain/DNS-forest), a 16-byte DomainGuid, and an
  RPC_SID pointer. Against the DC it reports NetBIOS LAB, DNS lab.local, forest
  lab.local, a domain GUID, and the domain SID. Note opnum 46 faults on standalone
  (non-DC) Samba, so the example wraps the call in a fault guard and falls back to the
  account-domain info; it is DC-validated. Parser pinned by a known-bytes test; tshark
  shows OpenPolicy2 -> QueryInfoPolicy -> QueryInfoPolicy2 -> Close.
- **2026-11-03 — lsarpc LsarEnumerateAccountRights (opnum 36) validated on the DC.**
  `rpc-accountrights` lists the LSA rights/privileges granted to one account SID. Request is
  the policy handle plus the account SID as an embedded conformant RPC_SID (no referent, no
  discretionary fields); response is an LSAPR_USER_RIGHT_SET (RPC_UNICODE_STRING array). Against
  the DC: S-1-5-32-550 -> 3 rights, S-1-5-32-544 -> 24 (incl. SeDebugPrivilege); an account with
  no LSA object reports STATUS_OBJECT_NAME_NOT_FOUND cleanly. Parser pinned by a known-bytes test.
- **2026-11-03 — samr SamrQueryDisplayInformation (opnum 40, DomainDisplayUser) validated on the DC.**
  `rpc-dispinfo` enumerates every user's RID, account-control flags, name, description and full
  name in one call (the samrdump display path — no per-user OpenUser round-trips). Response is a
  SAMPR_DISPLAY_INFO_BUFFER union (tag 1) wrapping a conformant SAMPR_DOMAIN_DISPLAY_USER array;
  parser pinned by a known-bytes test from the verbatim 596-byte DC response. Request matches
  impacket byte-for-byte (handle + class 1 + Index + EntryCount/PreferredMaximumLength =
  0xFFFFFFFF). Paging across STATUS_MORE_ENTRIES is implemented but untested on this lab (the DC
  returns everything in one call with status 0).
- **2026-11-03 — observed: these fault on this Samba AD DC build (not ported).** Both impacket
  *and* any faithful client get `rpc_x_bad_stub_data` from Samba for `LsarEnumerateAccounts`
  (lsad opnum 11, every SID with an LSA account object) and `NetrShareGetInfo` (srvsvc, all
  levels 0/1/2/501/502/503) — confirmed by running stock impacket's `hLsarEnumerateAccounts` /
  `hNetrShareGetInfo` against the lab, which fail identically regardless of access mask. These
  are server-side Samba limitations, so neither can be live-validated here; deferred until a
  Windows DC / file server is available as the capture target.
- **2026-11-04 — samr group display info (SamrQueryDisplayInformation level 3) validated on the DC.**
  `rpc-dispgroups` lists every domain group's RID, SE_GROUP_* attributes, name and description in
  one call (same opnum 40 as `rpc-dispinfo`, information class 3). Validated live against the DC
  (12 groups). Parser pinned by a known-bytes test from the verbatim 2424-byte response.
- **2026-11-04 — observed: samr SamrGetAliasMembership (opnum 16) faults on this Samba build (not ported).**
  Stock impacket's `hSamrGetAliasMembership` returns `rpc_x_bad_stub_data` against the lab DC for
  both the BUILTIN and account-domain handles (tried Administrator/Domain Admins/Enterprise Admins
  SIDs). Same class of Samba server-side limitation as LsarEnumerateAccounts / NetrShareGetInfo;
  can't be live-validated here, so deferred until a Windows capture target is available.
- **2026-11-04 — srvsvc NetrServerGetInfo level 102 validated on the DC.** `rpc-srvinfo` reads the
  101 fields plus the server's announce/session tunables. Clean single call (no Samba quirk).
- **2026-11-04 — observed: wkssvc NetrWkstaUserEnum (opnum 2) not implemented on this Samba build.**
  Stock impacket's `hNetrWkstaUserEnum` returns `nca_s_op_rng_error` (opnum out of range) at levels
  0 and 1 — Samba's wkssvc implements NetrWkstaGetInfo (opnum 0) but not the logged-on-user
  enumeration. Can't be live-validated here; deferred until a Windows capture target is available.
- **2026-11-05 — lsarpc PolicyPrimaryDomainInformation (class 3) validated on the DC.** `rpc-lsa`
  now also prints the primary domain name + SID. Clean reuse of the account-domain parser.
- **2026-11-05 — samrdump.py ported as `rpc-samrdump`.** One command runs the full SAMR recon
  dump (domain general info + password/lockout policy + display users + display groups) by
  chaining already-validated calls — the labelled end-to-end sequence for behavioral detection.
  Validated live against the DC. (The user count from DomainGeneralInformation (4) can exceed the
  DisplayInformation user list (3) because the display path omits certain accounts — faithful to
  impacket's samrdump behavior.)
- **2026-11-05 — observed: samr SamrQueryInformationUser2 level 5 (UserLogonInformation) diverges on
  this Samba build (not ported).** The server's response carries eight RPC_UNICODE_STRING fields
  (an extra AdminComment/description string) where the documented MS-SAMR
  SAMPR_USER_USER_LOGON_INFORMATION has seven, so a faithful port to the documented layout would
  not match this server and matching this server would be Samba-specific, not Windows-like.
  Deferred until a Windows capture confirms the real layout. (Levels 1/5 do return via impacket but
  the decode does not match the spec — not shipping a guessed parser. The home/script/profile
  fields are also empty for the lab accounts, so there is little to demonstrate here anyway.)- **2026-11-17 — secretsdump DCSync (DRSUAPI replication) ported as `dcsync`.** The MS-DRSR
  replication path from impacket's `examples/secretsdump.py` (NTDSHashes DRSUAPI method):
  `Drsuapi.cs` builds IDL_DRSBind (opnum 0, with the DRS_EXTENSIONS_INT capability blob),
  IDL_DRSDomainControllerInfo (opnum 16, for the DC's NtdsDsaObjectGuid), IDL_DRSCrackNames
  (opnum 12, NT4 account → objectGUID) and IDL_DRSGetNCChanges (opnum 3, `ulExtendedOp =
  EXOP_REPL_OBJ`, single-object replication), all over the existing sealed ncacn_ip_tcp path
  (ept_map → NTLMSSP packet-privacy bind, reusing the `rpc-samr-tcp` transport). `DrsCrypto.cs`
  removes the two secret-wrapping layers: the outer ENCRYPTED_PAYLOAD (`MD5(DCERPC seal session
  key ‖ salt)` → RC4 → CRC-32 verify) and the inner per-RID DES (MS-SAMR 2.2.11.1). **Validated
  live against the lab DC: Administrator decrypts to the known NT hash
  `ac8d0d3c9858659864b8493a51050efd` (RID 500) and krbtgt (RID 502) replicates cleanly** — the
  built-in correctness oracle. Captured pcap shows the full sealed sequence
  `DsBind → DsGetDomainControllerInfo → DsCrackNames → DsGetNCChanges → DsUnbind`, each decoded by
  Wireshark as a valid DRSUAPI operation (the GetNCChanges stub is sealed at packet-privacy, as
  real DCSync is). Crypto pinned by a known-answer test from impacket's `DecryptAttributeValue` +
  `removeDESLayer`; ATTRTYP/MakeAttid and the bind blob pinned byte-exact; the reply parser
  exercised end-to-end by a synthetic GETCHGREPLY_V6 known-answer test (248 tests total).
  - **Note — empty request prefix map, canonical attids.** Samba's `getncchanges.c` rejects a
    custom remote prefixMap ("Failed to decode remote prefixMap: WERR_INVALID_PARAMETER") and
    silently replicates 0 objects. The interoperable path (which Windows DCs also accept) is to
    send the partial attribute set as the well-known reply-side ATTRTYP ids (unicodePwd `0x9005A`,
    objectSid `0x90092`, …) with `PrefixCount = 0`, letting the DC resolve them through its own
    base schema prefix map. `PrefixTable.MakeAttid` (the on-the-fly prefix-table builder) is ported
    and unit-tested for fidelity but is not sent on the wire for this reason.
  - **Note — impacket's own DRSUAPI reply parser is broken on this box** (`byte indices must be
    integers or slices, not str`; its `DRS_MSG_GETCHGREPLY_V6` leaves `rgValues` as a stubbed
    DWORD). DotNetPacket's hand-written deferred-pointer walk of REPLENTINFLIST → ENTINF →
    ATTRBLOCK parses the real 4224-byte Samba reply where stock impacket cannot.
- **2026-11-17 — DCSync supplementalCredentials (Kerberos keys + cleartext) parsed (`dcsync`).**
  `SupplementalCredentials.cs` decodes the MS-SAMR USER_PROPERTIES blob that the supplementalCredentials
  attribute wraps (after the same ENCRYPTED_PAYLOAD decrypt as the hashes): the USER_PROPERTY entries,
  `Primary:Kerberos-Newer-Keys` (KERB_STORED_CREDENTIAL_NEW → KERB_KEY_DATA_NEW: aes256-cts/aes128-cts/
  des-cbc-md5/dec-cbc-crc keys) and `Primary:CLEARTEXT`. Ported from impacket's `samr` structures and
  secretsdump's `__decryptSupplementalInfo`. `dcsync` now prints the Kerberos keys and cleartext after
  the hash line. **Validated live: Administrator's replicated aes256/aes128 keys match the keys derived
  independently from the known password `LabAdm1n!Pass` + salt `LAB.LOCALAdministrator` via PBKDF2** (a
  second correctness oracle, over the NT-hash oracle). These are the directory's *stored* Kerberos keys —
  reusable for pass-the-key without cracking — so a DCSync that pulls them is the same high-value
  detection as the hash pull. Parser pinned by a synthetic USER_PROPERTIES known-answer test (250 tests).
- **2026-11-17 — whole-domain DCSync (`dcsync-all`) + DCERPC fragmented-response reassembly.**
  `dcsync-all` enumerates every account over sealed SAMR (SamrEnumerateUsersInDomain), then replicates
  each by SID via DRSGetNCChanges (EXOP_REPL_OBJ) — impacket's DRSGetNCChangesSid path, which skips the
  per-account DRSCrackNames round-trip. A new `Drsuapi.BuildGetNCChangesStubBySid` writes the DSNAME with
  the 28-byte NT4SID (SidLen=28, empty GUID) instead of an objectGUID. Validated live against the lab:
  all 5 accounts (Administrator/Guest/krbtgt/roastme/svcroast) dump their NT hash + Kerberos keys in one
  pass; Guest correctly shows the empty-password hash with no keys.
  - **Transport fix (affects every large RPC response over TCP, not just DCSync).** The DC fragments a
    large GetNCChanges reply into several DCERPC PDUs (PFC_FIRST_FRAG … PFC_LAST_FRAG). `TcpDcerpcTransport`
    read only the first fragment, leaving the continuation in the socket — which then desynced the *next*
    call (its reply came back as the previous account's trailing fragment: a 40-byte metadata record
    repeated, parseable by neither DotNetPacket nor impacket). Fixed by reassembling in `DcerpcPipe.Call`:
    read PDUs until PFC_LAST_FRAG, unseal/verify each fragment independently (sign/seal is per-PDU) and
    concatenate the stub bodies. `IDcerpcTransport` gains `Receive()` (TCP + SMB-pipe); pinned by a
    fake-transport reassembly test. 252 tests pass. This is why the single-account `dcsync` always worked
    (its reply fit in one fragment or the first fragment held the whole object) while the bulk dump did not.
- **2026-11-17 — Kerberos (-k) for the DRSUAPI bind: DCE-style GSS auth + seal (`dcsync-k`).**
  Added RPC_C_AUTHN_GSS_NEGOTIATE to the DCERPC stack so DCSync can authenticate with a Kerberos ticket
  instead of NTLM. `DcerpcPipe.BindKerberos` drives the MS-RPCE three-leg DCE-style handshake: BIND
  carries a DCE-style GSS AP-REQ (`KerberosGss.DcerpcGssFlags` = CONF|INTEG|SEQUENCE|REPLAY|MUTUAL|
  DCE_STYLE), the BIND_ACK returns the AP-REP, and an ALTER_CONTEXT returns the mutual-auth completion
  (`KerberosApRep.ProcessDceApRep` re-encodes EncAPRepPart under the ticket key) plus the SPNEGO
  mechListMIC. Per-PDU sealing is RFC 4121 AES CFX `GSS_Wrap`/`GSS_Unwrap` with the DCERPC RRC=28 split
  (`KerberosDcerpcSecurity`), keyed on the AP-REP acceptor subkey. **Validated live: `dcsync-k` replicates
  Administrator over a Kerberos-authenticated sealed DRSUAPI bind and recovers the known NT hash
  `ac8d0d3c9858659864b8493a51050efd` + the AES/DES Kerberos keys**; pcap shows the AS/TGS exchange then
  BIND → ALTER_CONTEXT → sealed GetNCChanges with no faults. Crypto pinned by a GSS MIC known-answer test
  and a Wrap self-consistency test (255 tests).
  - **Finding — Samba 4.19.5 strict SPNEGO requires a client mechListMIC that impacket never sends.**
    impacket's `getKerberosType3` returns only the AP-REP (no mechListMIC); against this Samba the sealed
    request then faults `nca_s_proto_error`, and the ALTER_CONTEXT's SPNEGO negState stays accept-INCOMPLETE
    — Samba waits for the client mechListMIC. Supplying it fixed the bind. Two sub-findings pinned by the
    Samba gensec log: (1) **impacket's `GSSAPI_AES.GSS_GetMIC` adds a `_calculateMICPad` that is wrong for a
    CFX MIC token** — a correct RFC 4121 MIC checksums `data || header16` with *no* pad (the pad is an
    impacket bug that is never exercised because real DCs don't require the mechListMIC); (2) the mechListMIC
    is computed over the **MS-KRB5** MechTypeList exactly as offered (`1.2.840.48018.1.2.2`), not the
    canonical KRB5 OID. The acceptor subkey extraction and the AES checksum were both confirmed correct by
    verifying Samba's own acceptor GetMic against the extracted subkey.

- **2026-11-18 — whole-domain DCSync over Kerberos (`dcsync-all-k`) + shared DRS driver.** The four
  DCSync commands (NTLM/Kerberos × single/whole-domain) now run on one replication driver in
  `DcSync.cs`, so the only thing that differs on the wire is the bind's authentication leg. `dcsync-all-k`
  enumerates the domain's accounts over a **Kerberos-sealed SAMR** bind, then replicates each by SID over
  a **Kerberos-sealed DRSUAPI** bind — a single `host/<dc-fqdn>` service ticket authenticates both (each
  `DcerpcPipe.BindKerberos` builds its own AP-REQ/authenticator and GSS context from the reusable ticket,
  so the one TGS-REP is spent once). **Validated live: `dcsync-all-k` replicated all 5 lab accounts over
  two Kerberos-authenticated sealed binds and recovered the known Administrator NT hash
  `ac8d0d3c9858659864b8493a51050efd` + every account's AES/DES Kerberos keys**; `dcsync-all-kerberos.pcap`
  shows AS-REQ/AS-REP → TGS-REQ/TGS-REP (one service ticket) → SAMR Bind/Alter_context/Enum* →
  DRSUAPI Bind/Alter_context → DsBind → 5× DsGetNCChanges → DsUnbind, all dissected clean with no faults.
  `GetServiceTicketForSpn` already honours a cached TGT (`-k` / `KRB5CCNAME`), so the Kerberos DCSync path
  consumes a saved ticket as well as deriving one from a password. 255 tests pass (no new wire crypto).

- **2026-11-19 — DCSync bind signature divergence (client DSA GUID + Pid).** Ran the DCSync family
  through the signature-divergence audit (docs/WIRE_DIFF.md). Two discretionary identifiers in the
  `IDL_DRSBind` request were tool fingerprints, not protocol structure, and now diverge toward what a
  real replicating DC sends: `puuidClientDsa` is a **fresh per-run GUID** instead of impacket/mimikatz/
  ntdsapi's hardcoded `e24d201a-4fd6-11d1-a3da-0000f875ae0d`, and `DRS_EXTENSIONS_INT.Pid` is the real
  process id instead of impacket's hardcoded `0`. Both make the bind look like a genuine DC replication
  partner rather than a tool; both are single protocol-valid fields (no obfuscation/encoding — not
  evasion), and the behavioral DCSync tell (EXOP_REPL_OBJ from a non-DC source) is unchanged. Validated
  live: `dcsync` still recovers Administrator's known NT hash `ac8d0d3c9858659864b8493a51050efd`. Pinned
  by two tests (the bind stub carries our GUID and **not** impacket's constant; the extensions blob equals
  impacket's except a non-zero Pid). 256 tests pass.

- **2026-11-19 — `BaseRegEnumKey` `lpClassIn` diverged to an empty class input.** impacket's
  `hBaseRegEnumKey` sends 64 literal space characters as the class *input* — a tool tell, since the class
  is an OUTPUT the server fills in. DotNetPacket now sends an empty class input (Length 0) with a sized
  buffer, exactly like its `lpNameIn` field and like a real `RegEnumKeyExW`. Validated live (`rpc-regkeys`
  still enumerates `HKLM\SOFTWARE\Microsoft`'s subkeys) and confirmed on the wire (no 64-space UTF-16 blob
  in the `BaseRegEnumKey` request loop). The same pass evaluated the other "Pending a Windows capture"
  discretionary values (the `0xFFFFFFFF` length sentinels, samr `MAXIMUM_ALLOWED`, reg buffer first-guess
  sizes) and **deliberately left them ≈ impacket** — the honest realistic value is unknown and diverging
  blindly would risk a fresh DotNetPacket-only fingerprint (see docs/WIRE_DIFF.md). 256 tests pass.

- **2026-11-19 — MS-PAC parser + `getpac` (S4U2self → decrypt ticket → parse the PAC).** New
  `Pac.cs` (Krb5) decodes a Privilege Attribute Certificate ([MS-PAC]): the PACTYPE buffer table plus
  KERB_VALIDATION_INFO (type 1, the logon identity — hand-rolled NDR type-serialization-v1 on
  `ByteReader`, keeping Krb5 free of the DCERPC NDR stack it would otherwise cycle with), PAC_CLIENT_INFO
  (10), the SERVER/KDC PAC_SIGNATURE_DATA checksums (6/7), and UPN_DNS_INFO (12). New `KerberosTicket.cs`
  decrypts a ticket's enc-part (key usage 2) and lifts the PAC out of the authorization-data
  (AD-IF-RELEVANT → AD-WIN2K-PAC, ad-type 128). The `getpac` example is the classic getPac.py flow: a
  service account (whose key we hold) does S4U2self for an impersonated user, and the returned ticket —
  encrypted under the service's own key — is decrypted to read that user's PAC. **Validated live against
  the lab**: `getpac` (svcroast → impersonate Administrator) recovers Administrator's PAC, and **every
  parsed field matches impacket's `krb5.pac` VALIDATION_INFO byte-for-byte** (scratchpad/pac_oracle.py):
  RID 500, primary group 513, groups {513,512,518,519,520} (Domain Users/Admins, Schema/Enterprise
  Admins, GPO Creator Owners), domain SID S-1-5-21-3303064197-558132970-3683154743, ExtraSids
  {S-1-18-2, S-1-5-21-0-0-0-497}, server checksum HMAC-MD5 (type -138, RC4 ticket) + KDC checksum
  HMAC-SHA1-96 (type 16). Pinned by two known-answer tests against the lab-captured PAC. 258 tests pass.
  The PAC is the identity a ticket asserts, so this gives the SOC a way to pull a real PAC off the wire
  and inspect it for golden/silver-ticket and SID-history markers.

- **2026-11-19 — PAC signature validation (forged-PAC / golden-ticket detection).** `Pac.Verify`
  recomputes the PAC's two signatures per [MS-KILE] 3.4.5.3 (impacket `sign_pac`): zero both signature
  fields, HMAC the whole PAC under the **service key** for the SERVER_CHECKSUM, then HMAC that server
  signature under the **krbtgt key** for the KDC/PRIVSVR checksum — both at key usage 17
  (KERB_NON_KERB_CKSUM_SALT), with the key etype selected from each stored SignatureType (RC4 key for
  HMAC-MD5 −138, AES key for HMAC-SHA1-96 16/15). `getpac` now prints VALID/INVALID for the server
  signature (always, using the decrypt key) and the KDC signature (when a `krbtgt-key-hex` arg is given).
  **Validated live + against an impacket oracle** (scratchpad/pac_verify_oracle.py): the lab Administrator
  PAC verifies VALID under svcroast's NT hash (server) and krbtgt's AES-256 key (KDC); a one-byte tamper
  in LOGON_INFO makes the server checksum INVALID. Pinned by two tests (genuine → both valid; tampered →
  server fails). 260 tests pass. Detection value: a PAC whose signatures do not verify under the real
  keys is a hand-forged/edited ticket (a mimikatz-style golden/silver ticket pre-KB5008380), the core
  behavioural tell independent of runtime.

- **2026-11-19 — README re-toned to a red-team tool; impacket-style target string + optional password.**
  The README now reads like an offensive-tooling README (impacket/Snaffler style) describing what the
  tool does, rather than leading with SOC/detection-engineering framing (that rationale stays in
  CLAUDE.md, which is unchanged). On the CLI, added impacket's credential model: a command's host slot
  accepts a target string `[[domain/]username[:password]@]host`, and when a ticket/hash is supplied
  (`-hashes` / `-aesKey` / `-k` / a ccache / `-no-pass`, surfaced as `GlobalOptions.PasswordOptional`)
  **no password is required** — fixing the wart where a placeholder password was mandatory even with
  `-k`/`-hashes`. Implemented as a shared `Creds.Resolve` helper that is *additive*: the legacy
  `<host> <user> <password> [domain]` positional path is byte-for-byte unchanged (same indices), so no
  existing invocation regresses; the target form is the new path. Migrated the core auth commands across
  every family — `smb2-login`, `rpc-samrdump`, `get-adusers`, `dcsync` — and validated live: legacy and
  target forms both authenticate, and `dcsync 'lab.local/Administrator@127.0.0.1' Administrator LAB
  -hashes :ac8d0d…` recovers the NT hash with **no password argument**. Rollout to the remaining commands
  continues. 260 tests pass (CLI parsing is validated live, like the other commands).

- **2026-11-19 — full impacket target-string CLI (no legacy positional creds).** Replaced the
  `<host> <user> <password> [domain]` positional credential form across **every** credentialed command
  with impacket's single target token `[[domain/]username[:password]@]host` (shared `Creds.Resolve`).
  No backwards compatibility: there is no separate user/password positional any more. The password is
  optional whenever a ticket/hash is supplied (`-hashes`/`-aesKey`/`-k`/ccache/`-no-pass`), so the old
  mandatory placeholder password is gone. ~55 commands migrated (SMB2 file ops, DCERPC recon, LDAP,
  Kerberos, DCSync ×4, ACL/delegation action-first, exec, changepw); the DNS domain for LDAP/Kerberos/
  DCSync is taken from the target's `domain/` part. Validated live across each shape family — e.g.
  `dcsync-all 'lab.local/Administrator@127.0.0.1' LAB -hashes :ac8d0d…` dumps the domain with **no
  password argument**; `smb2-ls 'LAB/Administrator:pass@127.0.0.1' SYSVOL`, `rpc-svcconfig … Netlogon`,
  `dacledit read 'lab.local/Administrator:pass@127.0.0.1' Administrator`, `get-userspns …` all work.
  README re-toned to a red-team tool and both README + CLAUDE command lists rewritten to the target
  form. 260 tests pass.

- **2026-11-20 — target-string parsing hardened to impacket parity (special chars).** Reviewed the
  `Creds` target parser against impacket's `examples/utils.parse_target` and found two bugs: a `/` in the
  password was mis-read as the `domain/` separator, and an `@` in the password was mis-split (first `@`
  used as the host separator). Rewrote `Creds.ParseTarget` to use impacket's exact regex
  (`(?:(?:([^/@:]*)/)?([^@:]*)(?::([^@]*))?@)?(.*)`) **plus impacket's `@`-in-password fixup** (the host is
  the part after the **last** `@`), so a password may contain `@`, `:` and `/`. Pinned by an 11-case
  known-answer test whose expected (domain, user, password, host) values are impacket's own
  `parse_target` output, and validated live end-to-end: a lab user with password `P@ss:w/rd!1`
  authenticates via `LAB/sctest:P@ss:w/rd!1@127.0.0.1` (and a wrong password fails). One deliberate,
  documented divergence for a no-prompt CLI: `user@host` with **no** `:` and no `-hashes`/`-k`/`-no-pass`
  is refused with a clear error (impacket would prompt); `user:@host` means an explicit empty password.
  Credential parsing is now unit-tested (new project reference + InternalsVisibleTo). 277 tests pass.

- **2026-11-20 — CLI help rebuilt + README worked examples.** The hand-maintained `PrintUsage` block
  had drifted badly out of sync with the real argument parsing — it still documented the **old
  positional** credential form (`<host> <user> <password> [domain]`) for ~55 commands that had long
  since moved to the impacket target string, so `--help` actively misled. Replaced it with a single
  data-driven registry (`CommandHelp.cs`, one `CommandDoc` per command: category, arg synopsis,
  summary, per-parameter notes, examples) that is the one source of truth for both the grouped
  overview (`help` / no args) and a new **`help <command>`** detail view (synopsis + parameters +
  examples + the credential-target and global-option primers, shown only where relevant). All 76
  commands are covered; a `HelpTests` guard pins registry consistency (unique names, every entry has a
  category/summary, each example invokes its own command) so the drift can't recur. The stale `get-st`
  row in the README (old positional form) was corrected, and a **Examples** section of copy-pasteable
  lab flows (enum, Kerberoast + ticket reuse, DCSync incl. PtH and `-k`, DACL edit, SOCKS pivot) was
  added. 284 tests pass.

- **2026-11-20 — audit pass: documentation + output consistency.** A single sweep for bugs across
  functionality, docs and output. Build is clean (only 3 pre-existing xUnit1031 blocking-call warnings
  in relay tests; no product warnings) and all 284 tests pass. Fixes:
  - **Output:** `rpc-userinfo` and `atexec` printed a usage line with **no command name**
    (`usage: <[domain/]user…>`); both now interpolate `args[0]`. `gpp-passwords`' usage omitted its
    `[share=SYSVOL]` positional, and `rpc-samr-tcp` mislabelled its endpoint-mapper port as `[port]`
    (now `[epm-port=135]`) — both corrected, and the registry entry aligned.
  - **This tracker:** 53 example/status signatures still showed the **old positional** form
    (`<cmd> <host> <user> <password> [domain]…`) that no longer exists; all rewritten to the verified
    impacket target string, driven from the `CommandHelp` registry (the changelog's historical
    references to the old form were deliberately left intact).
  - **README:** four commands were absent from the tables — `rpc-lookuprid` / `rpc-lookupid`
    (SAMR name↔RID) and `rpc-privlookup` (LSA name↔LUID) — now listed.
  - **`tools/lab-addc.sh`:** the "ready" hint still printed the old positional
    `rpc-passpol $BIND_IP Administrator '$ADMINPASS' $DOMAIN`; now prints the target string.
  - **Functionality:** smoke-tested representative command shapes live against the lab DC —
    `smb2-login`, `rpc-samrdump`, `lookupsid`, `rpc-privlookup`, `rpc-lookuprid`, `kerb-tgt` (AES256),
    `dcsync krbtgt` — all authenticate and run end-to-end. No unfinished-code markers in source (the
    `NotSupportedException`s are legitimate etype/version guard clauses).

- **2026-11-23 — LDAP simple paged results (RFC 2696 / MS-ADTS).** Closed a correctness gap: LDAP
  enumerations were unpaged, so Active Directory silently capped them at MaxPageSize (1000) and dropped
  the rest. `LdapConnection.Search` now takes a `pageSize`; when non-zero it attaches the paged-results
  control (OID 1.2.840.113556.1.4.319, criticality TRUE as impacket sends it), reads the cookie from
  each `SearchResultDone`'s controls, and loops until the cookie is empty, concatenating all pages. A
  generalized `WriteControls` lets a request carry the SD_FLAGS and paged controls together. Wired into
  the six enumeration commands (`get-adusers`, `get-adcomputers`, `get-userspns`, `get-npusers`,
  `get-laps`, `find-delegation`) at pageSize 1000; single-object lookups stay unpaged. Known-bytes +
  round-trip tests (`LdapPagedResultsTests`, 7 cases); the default-unpaged path is unchanged and
  regression-pinned. Validated live against the lab: with pageSize temporarily 2 and 10 user accounts,
  `get-adusers -all` returned all 10 across 5 cookie-driven pages. 291 tests pass.

- **2026-11-23 — LDAPS (LDAP over TLS on 636).** Added a TLS transport to `LdapConnection`
  (`ConnectTls`, a .NET `SslStream` with no cert validation, as ldap3/impacket default for AD's
  self-signed certs) and a global `-ldaps` flag (impacket's `-use-ldaps`) that routes every LDAP tool
  over TLS. The payoff: a **simple bind now works against a DC that enforces LDAP signing / channel
  binding** and refuses plaintext 389. `ldap-signing` additionally reports LDAPS reachability — the
  negotiated TLS version + cipher and the server certificate subject/issuer. When `-ldaps` is combined
  with `-k`, the GSS seal is skipped (TLS already provides confidentiality). Flag parsing is unit-tested
  (`GlobalOptionsTests`); the TLS path is validated live, like the other on-the-wire paths: against the
  lab DC set to `ldap server require strong auth = yes`, a plaintext bind is refused (result 8,
  "Transport encryption required") while the identical `get-adusers -ldaps` returns the full user set
  over TLS 1.3. 293 tests pass. (Deferred: StartTLS on 389, and the explicit channel-binding/EPA probe.)

- **2026-11-23 — SMB3 session encryption (TRANSFORM_HEADER, AES-CCM/GCM).** A modern Windows client
  encrypts the session when the server asks; without it the client cannot even reach an
  `smb encrypt = required` share — a realism gap (CLAUDE.md: realism is a hard requirement) and a
  functional one. Added `Smb2Transform` (MS-SMB2 2.2.41 / 3.1.4.3): the 52-byte TRANSFORM_HEADER plus
  AES-128/256-CCM and -GCM authenticated encryption of a whole SMB2 message (nonce 11 bytes CCM / 12
  GCM, 16-byte tag in the header's Signature field, the nonce + trailing header fields as AEAD
  associated data). The client parses the server's selected cipher from the NEGOTIATE encryption
  context, derives the C2S/S2C cipher keys (`Smb2Crypto.Smb311EncryptionKey`/`DecryptionKey`, SP800-108
  off the session key + preauth hash), and — under the new `-smb3-seal` flag — wraps every post-auth
  request and unwraps responses at the one send/receive seam (an encrypted PDU is AEAD-authenticated,
  so it is not also CMAC-signed). `smb2-login` reports the negotiated cipher. Round-trip +
  tamper-rejection unit tests (`Smb2TransformTests`, 10 cases). Validated live against Samba set to
  `smb encrypt = required`: the session negotiated AES-128-GCM, `smb2-connect` / `smb2-ls sysvol
  -smb3-seal` succeeded (share flagged EncryptData) while the same commands without the flag could not
  read the required-encryption responses. 303 tests pass.

- **2026-11-23 — ticketer: golden-ticket forgery (the mint side of the PAC).** New `ticketer` command
  (impacket `ticketer.py`) forges a TGT from the domain krbtgt key, closing the loop with DCSync (which
  dumps the key) and the PAC parser/verifier (`Pac`). `PacBuilder` builds and NDR-encodes
  KERB_VALIDATION_INFO field-for-field as `Pac.Parse` reads it, adds PAC_CLIENT_INFO plus the
  modern-Samba-required **PAC_ATTRIBUTES_INFO (17)** and **PAC_REQUESTOR (18)** buffers, and signs the
  SERVER + KDC checksums under the krbtgt key ([MS-KILE] 3.4.5.3). `GoldenTicket` wraps the PAC in an
  EncTicketPart (RFC 4120 5.3) encrypted under the krbtgt key (usage 2), assembles the Ticket, and writes
  an MIT ccache that `-k` consumes.
  **Validation (component-level, strong):** in-process known-answer tests (`GoldenTicketTests`) forge a
  ticket, decrypt it with the krbtgt key via `KerberosTicket.DecryptPac`, and confirm `Pac.Verify` passes
  BOTH signatures and `Pac.Parse` recovers the identity (Administrator/RID 500/5 groups/domain SID) +
  the 17/18 buffers; a tampered PAC and a wrong key both fail. Cross-checked against the impacket oracle:
  impacket parses the forged KERB_VALIDATION_INFO and verifies both checksums (type 16) under the krbtgt
  key, and the forged TGT decrypts KDC-side (no BADKEYVER).
  **End-to-end KDC acceptance is NOT demonstrated on this lab** — this Samba 4.19 build rejects golden
  tickets at the TGS with `KRB_AP_ERR_INAPP_CKSUM`, and the **impacket reference ticketer fails
  identically** (AES → INAPP_CKSUM; RC4 → BADKEYVER, its krbtgt RC4 key being a different kvno), so this
  is a Samba KDC hardening, not a forge defect. Marked `[~]` for that reason. 306 tests pass.

- **2026-11-25 — SMB2 negotiate contexts: the full modern-Windows set (realism + impacket divergence).**
  A current Windows 10/11 client sends **five** negotiate contexts on the SMB2 NEGOTIATE (MS-SMB2
  2.2.3.1); `Smb2NegotiateRequest` previously sent two, matching impacket. It now sends all five, in
  Windows order, 8-byte aligned: PREAUTH_INTEGRITY (SHA-512) · ENCRYPTION (AES-128-GCM, AES-128-CCM) ·
  **COMPRESSION 0x3** (LZNT1, LZ77, LZ77+Huffman, Pattern_V1; Flags=CHAINED) · **NETNAME 0x5** (the
  dialed host as UTF-16LE, set from the connection target) · **SIGNING 0x8** (AES-128-GMAC, AES-128-CMAC).
  - **The diff is the research output (pinned, same lab, Wireshark).** DotNetPacket `smb2-negotiate`:
    `NegotiateContextCount: 5`, all five contexts dissect cleanly with no malformed fields and tshark
    computes the preauth hash (byte-perfect layout). Stock **impacket v0.13.1** (`smbclient.py`) against
    the same DC: `NegotiateContextCount: 2` (PREAUTH + ENCRYPTION only, **AES-128-CCM only** in the
    cipher list, no compression/netname/signing). impacket does not even define the SIGNING_CAPABILITIES
    context. So a detection keying on "SMB 3.1.1 offered with only two negotiate contexts" or "no
    SIGNING/COMPRESSION/NETNAME context" flags impacket but not a real Windows client — and DotNetPacket
    now lands on the Windows side of that line.
  - **No regression in the crypto chain.** The preauth-integrity hash is taken over the real request
    bytes, so the extra contexts fold in automatically; the signed NTLMv2 SESSION_SETUP still returns
    STATUS_SUCCESS and a sealed `smb2-ls sysvol` (AES-128-GCM, keys derived from the same preauth hash)
    still lists the share — proving the signing AND encryption key derivations are correct across the new
    contexts. Context-walking + known-body unit tests (order, 8-byte alignment, compression/signing
    bodies, netname round-trip). 309 tests pass.
  - **Realism knobs:** every context is a settable property on `Smb2NegotiateRequest`, so a specific
    build's profile (e.g. a pre-2004 Win10 client that omits the signing context, or a Win11 client
    adding AES-256 ciphers) can be reproduced for a given study. The CreditCharge/CreditRequest gap
    noted on 2026-10-29 is closed (2026-11-29); the ClientGuid-stability gap is closed (2026-11-30).

- **2026-11-25 — global wire tracing: `-verbose` / `-debug` for every command (tooling).** Added
  `DotNetPacket.Core.Diagnostics.PacketTrace`, an opt-in, process-wide sink that the transports write
  to, so *every* command gets packet-level tracing without per-command flags. Two tiers: `-verbose`
  (`-v`) prints one line per connect and per message (channel + direction + byte count); `-debug`
  adds a hex dump of each message. Wired into all five transport seams — `DirectTcpTransport` (channel
  `smb`, which also carries ncacn_np DCERPC inside its IOCTLs), `LdapConnection` (`ldap`),
  `KerberosTcpClient` (`krb5`), `TcpDcerpcTransport` (`dcerpc-tcp`), `TdsClient` (`tds`). Output goes
  to **stderr only**, so it never pollutes a command's stdout (hashes, hex dumps, pcaps) and — the
  important part for this project — **it changes nothing on the wire** (realism-neutral; aligns with
  the "observable and inspectable" doctrine in REALISM.md / CLAUDE.md, and does not add any evasion
  surface). Level gating + the name parser are unit-tested (`PacketTraceTests`); validated live against
  the lab on the smb/ldap/krb5/dcerpc-tcp channels (e.g. `-verbose rpc-passpol` shows the full
  SMB+DCERPC message sequence; `-debug smb2-negotiate` hex-dumps the request), and a run with no flag
  emits zero trace lines. 319 tests pass. Not an impacket parity item (impacket's `-debug` is Python
  logging); this is DotNetPacket's own inspectability aid.

- **2026-11-29 — SMB2 CREATE contexts + AES-128-GMAC signing (realism + a regression fix).**
  Two linked SMB2 realism items, validated live against Samba 4.19.

  *CREATE contexts.* A modern Windows client attaches create contexts to an open (MS-SMB2 2.2.13.2);
  `Smb2CreateRequest` now appends **MxAc** (QUERY_MAXIMAL_ACCESS) and **QFid** (QUERY_ON_DISK_ID) on
  every file open — 8-byte aligned, in Windows order — and `Smb2CreateResponse` parses the server's
  MxAc (effective-access mask) and QFid (on-disk FileId/VolumeId) response contexts. **DH2Q**
  (DURABLE_HANDLE_REQUEST_V2) is implemented but off by default: a real client only sends it paired
  with a lease/batch-oplock (the server ignores it otherwise, MS-SMB2 3.3.5.9.10), so shipping it
  alone would be an unrealistic combination. Named-pipe (DCERPC-over-IPC$) opens opt out of the
  disk-oriented contexts, so that surface's bytes are unchanged. **Divergence:** stock impacket's
  examples send a CREATE with **no** create contexts at all; DotNetPacket sends MxAc+QFid like
  Windows. `smb2-cat` now prints the returned MaximalAccess + on-disk id. Validated live: tshark
  dissects the two contexts cleanly (Tags "MxAc"/"QFid", chain offsets correct, no malformed fields),
  and the open returns MaximalAccess `0x001f01ff` + an on-disk FileId.

  *AES-128-GMAC signing.* Implementing the create contexts surfaced a latent **regression** from the
  v0.23.0 SIGNING_CAPABILITIES work: we advertised AES-GMAC *first* but still signed with AES-CMAC, so
  a server that honours the signing context (this Samba build selects `sign_algo_id=2`, AES-GMAC)
  rejected every signed PDU — "Bad SMB2 (sign_algo_id=2) signature", STATUS_ACCESS_DENIED on the tree
  connect. Fixed by implementing AES-128-GMAC signing (`Smb2Crypto.AesGmac`: AES-GCM with no plaintext
  and the message as AAD, the 16-byte tag as the signature; nonce = MessageId + a direction/cancel
  word per MS-SMB2 3.1.4.1) and parsing the server's selected signing algorithm from the NEGOTIATE
  response's SIGNING_CAPABILITIES context, so signing dispatches to GMAC or CMAC accordingly. impacket
  implements only CMAC and never advertises the signing context, which is why it was never bitten.
  Validated live: a GMAC-signed CREATE/READ/CLOSE reads a file, and a signed `rpc-passpol` (DCERPC
  over the SMB pipe) returns the full policy — both over an AES-GMAC session. Known-answer/round-trip
  unit tests pin the GMAC sign/verify (MessageId- and direction-bound) and that it differs from CMAC.
  324 tests pass.

- **2026-11-29 — NTLMv2 AUTHENTICATE adds MsvAvTargetName (realism; closes a DotNetPacket tell).**
  A modern Windows client puts an MsvAvTargetName (0x0009) AV pair in the NTLMv2 response's target
  info — the SPN of the server it is authenticating to, `cifs/<server-dns-name>` in UTF-16LE, built
  from the DNS computer name the server echoed in its CHALLENGE. impacket adds it too (by default,
  `computeResponseNTLMv2`). DotNetPacket previously **omitted** it: a modern NTLMv2 blob with no
  target-name pair is both unlike Windows and unlike impacket, i.e. a DotNetPacket-specific tell, and
  it can trip a server configured for SPN target-name validation. `NtlmClient` now adds it
  (`IncludeTargetName`, `TargetSpnService` default `cifs`) on every genuine-client NTLMv2 auth (SMB,
  DCERPC-over-SMB); the anonymous/null-session and relay paths are unaffected (they do not recompute
  the response). MsvAvChannelBindings stays omitted deliberately — it is a TLS channel-binding value
  (LDAPS/HTTPS EPA), not sent on an unwrapped SMB auth by Windows or impacket. Adding the pair changes
  the NTProofStr/MIC inputs, all recomputed consistently, so auth still validates. Validated live
  against Samba: `smb2-login` returns STATUS_SUCCESS and tshark shows the Type 3 target info as
  NetBIOS/DNS names + Timestamp + Flags + **Target Name: cifs/vm.lab.local** (field
  `ntlmssp.ntlmv2_response.target_name`). Known-bytes unit test pins the pair. 325 tests pass.

- **2026-11-29 — SMB2 credit model (realism + protocol correctness).** `Smb2Client` previously sent a
  flat CreditCharge=1 / CreditRequest=1 on every PDU. That is both a tell and, on a large-MTU
  connection, a protocol error: MS-SMB2 3.1.5.2 requires a request/response spanning N*64 KiB to charge
  N credits. The client now runs a real credit window: it seeds the window from NEGOTIATE, charges
  `1 + (payload-1)/65536` credits per request (READ on the expected receive size, WRITE on the data
  size, IOCTL on max(input, maxOutput)), advances MessageId by the charge, asks the server to replenish
  toward a target window of 128 (so it ramps like a real client), and folds each response's granted
  credits back in. `ReadFile` now reads in up-to-1 MiB chunks (capped by the server's MaxReadSize), so a
  large read is a few multi-credit round-trips rather than many single-credit 64 KiB ones.
  - **Divergence/realism:** impacket ramps CreditRequest to 127 and multi-charges large READ/WRITE/IOCTL
    too, so this converges toward both impacket and Windows and *away* from the old flat-1 DotNetPacket
    tell. The target-window value is a client choice (128 here); exact Windows values want a real-client
    capture.
  - **Validated live against Samba:** a 2,026,316-byte `smb2-cat` read succeeds (signing on) with the
    READs dissecting as CreditCharge 16 then 15, and the per-PDU CreditRequest ramping NEGOTIATE=1 →
    SESSION_SETUP=127 → steady (tshark `smb2.credit.charge` / `smb2.credits.requested`). The window
    accounting holds (no STATUS_INSUFFICIENT_CREDITS), and the DCERPC/IOCTL (`rpc-passpol`) and
    SMB3-encrypted (`-smb3-seal smb2-ls`) paths still work. Charge-formula known-answer unit test. 331
    tests pass.

- **2026-11-30 — stable per-machine ClientGuid (realism + impacket divergence).** The SMB2 NEGOTIATE
  ClientGuid identifies the client machine. A real Windows host presents one stable MachineGuid for
  the life of the machine; DotNetPacket, like impacket, generated a fresh random GUID per connection —
  so "the ClientGuid changes on every connection from a single host" is a brittle but real tool signal.
  New `Smb2ClientIdentity` derives one stable GUID per machine from `/etc/machine-id` (fallback: the
  hostname), hashed and v4-formatted so it looks like a normal random GUID, cached for the process and
  reused across every connection. `Smb2NegotiateRequest.ClientGuid` defaults to it; the CLI
  `-client-guid <guid|32-hex>` pins a specific host identity for a study. **Divergence:** impacket's
  ClientGuid is random per `SMBConnection`; DotNetPacket's is stable like Windows. Validated live:
  two `smb2-negotiate 127.0.0.1` runs both advertised `81aa4505-e620-4246-b88e-da229a257ae6`
  (tshark `smb2.client_guid`), and `-client-guid 00112233-4455-6677-8899-aabbccddeeff` put exactly that
  on the wire. Unit tests pin stability, the override, the v4 formatting, and GUID/hex parsing. 336
  tests pass. (The CREATE lease (RqLs) context was since closed, 2026-11-30.)

- **2026-11-30 — SMB2 CREATE lease context (RqLs v2) (realism + impacket divergence).** A modern
  Windows client requests a lease on essentially every file open — an SMB2_CREATE_REQUEST_LEASE_V2
  ("RqLs") create context, with the CREATE's RequestedOplockLevel set to SMB2_OPLOCK_LEVEL_LEASE
  (0xFF). impacket's examples request none. `Smb2CreateRequest` now emits the RqLs v2 context first
  (Windows order: RqLs, MxAc, QFid) with a random LeaseKey and a read+handle+write lease state (0x07)
  on a file, downgraded to read+handle (0x03) on a directory — Windows never requests write-caching on
  a directory, so this avoids that unrealistic combination. `Smb2CreateResponse` parses the granted
  lease from the response's RqLs context (`GrantedLeaseState`); `smb2-cat` prints it. Named-pipe
  (DCERPC) opens still opt out. The durable-handle (DH2Q) context stays opt-in.
  - **Robustness:** the receive loop (`ReceiveFinal`) now skips an unsolicited OPLOCK_BREAK /
    LEASE_BREAK notification (MS-SMB2 2.2.23) — the server sends one out of band when another client
    contends for a lease we hold. We request leases but don't client-cache, so there is nothing to
    flush; skipping keeps the loop from mistaking the notification for a response. A single-client lab
    open essentially never sees one; this just prevents a desync if it does.
  - **Validated live against Samba:** `smb2-cat public/readme.txt` opens with `Oplock: Lease (0xff)`
    and the RqLs LEASE_V2 context (tshark: Lease State 0x07 R+H+W, in the order RqLs → MxAc → QFid),
    the server **grants** the RWH lease (`GrantedLeaseState = ReadWriteHandle`), and the read
    succeeds; `smb2-ls public` opens the directory with the read+handle lease (0x03). The pipe path
    (`rpc-passpol`, no lease) still works. Known-bytes tests pin the RqLs v2 request (Oplock=Lease,
    52-byte data, RWH state) and the granted-lease response parse. 338 tests pass.

- **2026-11-30 — srvsvc NetrSessionEnum (netview-style session recon).** Added `NetrSessionEnum`
  (MS-SRVS opnum 12, level 1) to the srvsvc client and a `rpc-sessions` / `netview` command: it
  enumerates the SMB sessions established to a server — client host, user, open-file count, and
  active/idle seconds — the "who is connected here" recon that `net session` and netview perform. The
  NDR mirrors `NetrShareEnum` (a level union over a container of a conformant array of structs with
  deferred strings). Two findings worth recording:
  - **Return-code handling (a real correctness point).** The call's Win32 result is the last DWORD of
    the response stub, *after* the [out] InfoStruct — a DCERPC RESPONSE, not a FAULT, so `pipe.Call`
    returns normally even on an error. The parser now reads that trailing code and throws, so a
    server-side failure surfaces instead of being silently reported as "0 sessions". (I hit this: an
    early level-10 version printed "0 sessions" while the server had actually returned
    WERR_INVALID_LEVEL.)
  - **Wire finding / server-type discriminator.** This Samba 4.19 build implements NetrSessionEnum
    levels **0 and 1** only and returns **WERR_INVALID_LEVEL (0x7C)** for 2, 10 and 502 (confirmed with
    the impacket oracle: level 10 → 0x7C, level 1 → one session). Windows supports all of these levels,
    so "which NetrSessionEnum levels succeed" distinguishes a Samba server from Windows. DotNetPacket
    uses level 1 (Samba-supported, and richer than 0).
  - **Validated live against the DC:** `rpc-sessions` returns the caller's own session
    (`127.0.0.1` / `LAB\Administrator`, 0 opens), identical cname/user/opens to impacket's
    `hNetrSessionEnum` level 1. Synthetic round-trip + error-path unit tests. 340 tests pass.

- **2026-12-01 — modern-Windows DCERPC BIND contexts (NDR64 + BTFN).** Every plain RPC bind now offers
  the three presentation contexts a current Windows RPC runtime offers — interface/NDR v2 (ctx 0),
  interface/NDR64 (ctx 1), and the bind-time feature negotiation pseudo-syntax
  (6cb71c2c-9812-4540-0300-000000000000, ctx 2, features 0x03 = SecCtxMultiplexing +
  KeepConnectionOnOrphan) — where impacket offers only the single NDR-v2 context. We keep transacting
  over ctx 0 (NDR v2); offering NDR64 and BTFN is purely the realistic client fingerprint (and it is
  an authentic Windows combination — Windows always pairs them). `DcerpcBind` grew a general context
  list; `DcerpcPipe.Bind` sets `OfferWindowsContexts`. The getarch NDR64 probe (explicit
  SecondTransferSyntax) and the authenticated/sealed binds are unchanged.
  - **Divergence + a server-type finding.** Validated live against Samba: the whole plain-bind rpc-*
    suite (rpc-shares/sessions/hostinfo/lsa/enumusers, …) still works, and tshark dissects the 3-context
    bind. The BIND_ACK shows Samba **accepting ctx 0 (NDR v2)**, **provider-rejecting ctx 1 (NDR64 —
    no 64-bit runtime)** and **negotiate-ACKing ctx 2 (BTFN)**. So both the request (3 contexts incl.
    NDR64/BTFN vs impacket's 1) and the ack pattern (NDR64 rejected, BTFN acked) are useful signals —
    the request separates DotNetPacket/Windows from impacket, the ack separates Samba from Windows.
  - Known-bytes unit test pins the 3-context offer (ids 0/1/2, syntaxes NDR v2 / NDR64 / BTFN). 341
    tests pass.
- **2026-12-01 — the same 3 contexts on authenticated + Kerberos sealed binds.** `OfferWindowsContexts`
  is now set on `DcerpcPipe.BindAuthenticated` (NTLMSSP sign/seal) and `BindKerberos` (DCE-style GSS),
  and on the Kerberos `ALTER_CONTEXT` third leg so it repeats the BIND's context list exactly as a
  Windows client does. A sealed bind that offered only NDR v2 (while every plain bind offered three)
  would itself be a tool tell; now the offer is uniform. The bind body is `12 + N*44` bytes — 8-aligned
  for N=3, as for N=1 — so the auth trailer position and `auth_pad_length = 0` are untouched (confirmed:
  the sealed binds complete and sign/seal correctly). Validated live against Samba: `rpc-shares-sealed`
  (NTLM PKT_PRIVACY) lists shares, NTLM `dcsync` and Kerberos `dcsync-k` both replicate Administrator's
  secrets end-to-end ("Kerberos DRSUAPI bind accepted (DCE-style, sealed)"), and tshark shows every
  BIND (type 11) **and** the ALTER_CONTEXT (type 14) at `n_context_elem = 3`, ids `0,1,2`. This completes
  the DCERPC bind-realism follow-up noted under the plain-bind entry above.
- **2026-12-17 — realistic multi-etype AS-REQ (password getTGT).** The pre-auth AS-REQ now advertises
  the Windows etype list `[AES256(18), AES128(17), RC4-HMAC(23), RC4-HMAC-EXP(24)]` in its req-body on
  the password path (`KerberosClient.GetTgt` → `Krb5Constants.WindowsPreauthEtypes`), instead of the
  single etype it used to send. impacket's getTGT advertises one etype (`supportedCiphers` is a
  one-tuple), so a single-etype AS-REQ was an impacket/tool tell; a real Windows logon sends the full
  list (see docs/WIRE_DIFF.md, 2026-12-17). We still PRE-AUTH (PA-ENC-TIMESTAMP) with the single
  strongest etype the KDC offered in PA-ETYPE-INFO2, which is the one the KDC selects for the reply
  (nothing stronger exists for the account), so the enc-part stays decryptable. Overpass-the-hash
  (`-hashes`/`-aesKey`, via `GetTgtWithKey`/`GetServiceTicketForSpn`) deliberately keeps the single
  etype it holds a key for — advertising a stronger one would make the KDC reply undecryptably.
  Validated live: Wireshark shows the 4-etype pre-auth AS-REQ, the KDC replies AES-256, `kerb-tgt`
  and `dcsync-k` complete end-to-end. A structural unit test decodes the AS-REQ and asserts the etype
  list order `[18,17,23,24]` while the PA-ENC-TIMESTAMP stays a single etype (18); the existing
  single-etype known-bytes test is unchanged (the null default still sends one etype). 343 tests pass.
- **2026-12-17 — SMB2 directory enumeration uses the Windows info class (FileIdBothDirectoryInformation
  0x25).** `smb2-ls` / `Smb2Client.ListDirectory` now default to `FileIdBothDirectoryInformation` (0x25),
  the class a real Windows client enumerates with (it carries the 8.3 short name and the 8-byte on-disk
  FileId). impacket never uses 0x25 — its smb3structs define only 0x01/0x03/0x0C and `queryDirectory`
  defaults to 0x0C — so the richer class is a divergence from the Python tool as well as a match to
  Windows. `Smb2QueryDirectoryResponse.Parse` is now class-aware: 0x01/0x03/0x25 share the
  time/size/attribute header and differ only in the fixed fields between FileNameLength and FileName
  (EaSize/ShortName for 0x03; + Reserved2/FileId for 0x25), and the FileId is surfaced on the entry.
  Validated live against Samba: `smb2-ls sysvol` lists the tree and Wireshark shows the Find request at
  `Info Level: SMB2_FIND_ID_BOTH_DIRECTORY_INFO (37)`. Unit tests cover the 0x25 parse and the new
  default; the 0x01 parse test is unchanged (Parse defaults to 0x01 for back-compat). 344 tests pass.
- **2026-12-17 — NTLM Type 3 workstation name is NetBIOS-shaped, not the raw host name.**
  `NtlmClient.Workstation` now defaults to a NetBIOS-legal name derived from the local host
  (`NetbiosWorkstationName`: first DNS label, legal chars only, uppercased, ≤15), rather than
  `Environment.MachineName` verbatim. impacket leaves the workstation field empty by default; a real
  Windows client sends its uppercase NetBIOS computer name; our old default leaked the .NET-on-Linux
  host name (lowercase/long), a platform tell. The shaping is a pure, unit-tested function (theory
  cases: first-label, cap-at-15, illegal-char drop, fallback `WORKSTATION`); consistent with the
  stable SMB2 ClientGuid. The workstation name is outside the NTLMv2 proof and the MIC is computed
  after Type 3 is built, so this does not affect signing. Validated live: `smb2-login` reaches
  STATUS_SUCCESS / AUTHENTICATED and Wireshark shows `ntlmssp.auth.hostname` as the uppercase NetBIOS
  name. 350 tests pass.
- **2026-12-17 — AS-REQ kdc-options use the Windows logon set (`0x40810010`), not impacket's
  `0x50800000`.** The AS-REQ builder (`AsReq.cs`, both the no-pre-auth `Build` and the
  PA-ENC-TIMESTAMP `BuildPreauth`) now requests `forwardable | renewable | canonicalize | renewable-ok`
  (`Krb5Constants.KdcOptionsAsReq` = `0x40810010`) instead of impacket's
  `forwardable | proxiable | renewable` (`0x50800000`). A real Windows logon does not set `proxiable`
  and does set `canonicalize` + `renewable-ok`; the `proxiable`-without-`canonicalize` combination is
  the impacket tell. This also makes the AS-REQ consistent with the value our own TGS-REQ already
  emitted (`0x40810010`, see GetUserSPNs). All bits are standard RFC 4120 KDCOptions (no
  Microsoft-proprietary flags), so the KDC still issues the TGT. Validated live against Samba
  (`kdcopt.pcap`): Wireshark decodes the pre-auth AS-REQ kdc-options as `40810010` (forwardable /
  renewable / canonicalize / renewable-ok, proxiable **False**); `kerb-tgt` returns an AES-256 TGT and
  `dcsync-k` replicates the krbtgt secret end-to-end. The two Kerberos known-bytes vectors
  (`PreauthAsReq`, `AsReqFixed`) were regenerated for the new bitstring; 350 tests pass. See
  docs/WIRE_DIFF.md (2026-12-17, kdc-options note).
- **2026-12-17 — SMB2 ENCRYPTION context offers the Windows four-cipher list (incl. AES-256).**
  `Smb2NegotiateRequest.Ciphers` now advertises AES-128-GCM, AES-128-CCM, AES-256-GCM, AES-256-CCM
  in Microsoft's documented built-in "Cipher suite order" (the Lanman Workstation GPO default; AES-256
  added in Windows 11 / Server 2022), replacing the previous AES-128-GCM + AES-128-CCM pair. impacket
  offers a single cipher (`CipherCount = 1`, `Ciphers = \x01\x00` = AES-128-CCM) and its transform only
  does AES-CCM, so four ciphers — and AES-256 support at all — is a divergence from the Python tool as
  well as a match to Windows. The SMB3 TRANSFORM path (`Smb2Transform`/`Smb2Crypto`) already keys off
  the server-selected cipher via `Smb2Transform.KeyBits`, so no encrypt-path change was needed.
  Validated live against Samba (`neg445.pcap`/`seal445.pcap`): Wireshark shows the client `CipherCount:
  4` in that exact order, the DC selects AES-128-GCM, and `smb2-ls sysvol -smb3-seal` yields 12 SMB2
  TRANSFORM_HEADER messages plus the listing (encryption end-to-end intact). A unit test locks the
  four-cipher order. 351 tests pass. See docs/WIRE_DIFF.md (2026-12-17, cipher-list note).
- **2026-12-17 — NTLMv2 AUTHENTICATE emits the all-zero MsvAvChannelBindings Windows always sends.**
  On the SMB/SPNEGO login path (`Smb2Client` → `NtlmClient.IncludeChannelBindings`) the Type 3 NTLMv2
  response now appends an MsvAvChannelBindings AV pair (id 0x000A, 16 bytes) with the documented
  all-zero value a real Windows client's NTLM SSPI fills in on a non-TLS channel ([MS-NLMP] 2.2.2.1).
  impacket's `computeResponseNTLMv2` adds the pair only when a caller passes a non-empty
  `channel_binding_value` (its EPA relay paths), so on an ordinary SMB login impacket sends none — its
  absence is the tell. The LDAP and DCERPC sign/seal paths were since turned on too (both later the same
  day — see the LDAP sealed-bind and DCERPC channel-bindings entries below); only the relay path is left
  off (it must forward the victim's own bytes, not inject an all-zero pair). The pair feeds the NTProofStr,
  so the server validates transparently. Validated live against Samba (`cbt445.pcap`): Wireshark shows
  `Channel Bindings (0x000a)` length 16 = all zeros, then `Target Name: cifs/vm.lab.local`, and
  `smb2-login` still reaches Round 2 STATUS_SUCCESS / AUTHENTICATED. A unit test asserts the pair is
  absent by default and all-zero/16-byte when enabled. 352 tests pass. See docs/WIRE_DIFF.md
  (2026-12-17, MsvAvChannelBindings note).
- **2026-12-17 — NTLM key exchange (NEGOTIATE_KEY_EXCH) on the SMB login, with the sealed mechListMIC.**
  Closed the long-standing realism gap (previously unchecked): the SMB NTLM path now sets
  `NEGOTIATE_KEY_EXCH` + `NEGOTIATE_SEAL`, generates a random 16-byte ExportedSessionKey, RC4-wraps it
  under the NTLMv2 SessionBaseKey into the Type 3 `EncryptedRandomSessionKey`, and derives the SMB
  session/signing/encryption keys from that exported key — exactly as Windows and impacket do. Our old
  SMB path used the raw base key (flags `0xa2888215`, no key exchange), matching neither (a .NET tell).
  The non-obvious part: with SEAL negotiated the SPNEGO **mechListMIC must be sealed** (its 8-byte
  checksum RC4-encrypted, MS-NLMP 3.4.4.1) — an unsealed MIC drew `STATUS_ACCESS_DENIED` from Samba. We
  produce the sealed MIC through the existing `NtlmSecurityContext.Wrap(mechTypes, toSeal: null)` (the
  same code path as DCERPC sign/seal), at seq 0. Only the SMB NTLM login path was changed; the DCERPC,
  LDAP and relay NTLM paths are untouched. Validated live against Samba (`kx2.pcap`): Type 3 shows
  `Negotiate Key Exchange: Set` + a 16-byte Session Key + a sealed mechListMIC, SPNEGO
  `accept-completed`, SESSION_SETUP `STATUS_SUCCESS`, and a **signed** `smb2-ls sysvol` returns the
  listing (signing key derived from the exported key → both sides agree). A unit test asserts the Type 3
  carries the KEY_EXCH flag + a non-zero 16-byte EncryptedRandomSessionKey with key exchange, and neither
  without. 353 tests pass. See docs/WIRE_DIFF.md (2026-12-17, key-exchange note).
- **2026-12-17 — LDAP recon default bind is now a GSS-SPNEGO (NTLM) sign-and-seal bind, not a cleartext
  simple bind.** The non-`-k`, non-`-ldaps` LDAP path (GetADUsers, GetADComputers, findDelegation,
  GetLAPSPassword, and every other recon command that goes through `LdapAuth.ConnectAndBind`) previously
  did an LDAP **simple bind** on plaintext 389 — the password and every query/attribute in cleartext, a
  behaviour neither a real Windows client nor impacket (whose `LDAPConnection` default is `signing=True`)
  exhibits, and one a signing-required DC refuses with `strongerAuthRequired`. It now performs a three-leg
  GSS-SPNEGO NTLMSSP bind (Type 1 with `KEY_EXCH|SIGN|ALWAYS_SIGN|SEAL`, the DC's Type 2, Type 3 NTLMv2 +
  MIC + key exchange, carrying a sealed SPNEGO `mechListMIC`) and then signs-and-seals every subsequent
  PDU. New `NtlmLdapSealer` (`src/DotNetPacket.Protocols.Ldap/NtlmLdapSealer.cs`) ports impacket's
  `spnego.SPNEGOCipher` (extended-session-security + key-exchange): directional sign/seal keys from the
  exported session key, the 8-byte checksum RC4-sealed by the sending handle, the mechListMIC signed at
  sequence 0 with a cipher reset so the first wrapped PDU rides a fresh keystream at sequence 1, and the
  4-byte-length + `signature(16) || sealedBody` SASL framing (reusing `LdapConnection`'s existing
  `EnableSealing`/`ReadSealedMessage` plumbing from the Kerberos path). `-ldap-simple-bind` forces the old
  cleartext path (escape hatch / byte comparison); `-ldaps` keeps the TLS simple bind (the channel already
  protects it); `-k` keeps the Kerberos GSS bind. The Type 3 blob diverges from impacket exactly as the
  SMB path does — a NetBIOS-shaped Workstation name (impacket sends empty) and an all-zero
  MsvAvChannelBindings pair (impacket sends none on a non-TLS LDAP bind) — so this is both a realism fix
  (no more cleartext bind) and a wire divergence from the Python tool. Validated live against the Samba DC
  (LAB.LOCAL): `get-adusers all`, `get-adcomputers`, and `find-delegation` all return their results through
  the sealed bind, with zero cleartext `sAMAccountName`/account names on the wire; `-ldap-simple-bind` still
  returns the same results via the cleartext path. Three `NtlmLdapSealer` unit tests (wrap layout + sealed
  checksum, mechListMIC reset-and-advance, keystream-synced unwrap); 356 tests pass. See docs/WIRE_DIFF.md
  (2026-12-17, LDAP sealed-bind note).
- **2026-12-17 — All-zero MsvAvChannelBindings extended to the authenticated DCERPC sign/seal bind.**
  Completes the channel-bindings realism work across all three NTLM transports (SMB and LDAP were done
  earlier the same day): `DcerpcPipe.BindAuthenticated` now sets `IncludeChannelBindings = true`, so the
  NTLMv2 Type 3 carries the documented all-zero 16-byte MsvAvChannelBindings pair a real Windows RPC
  client's SSPI emits on a non-TLS transport ([MS-NLMP] 2.2.2.1), where impacket's DCERPC bind sends
  none — a Windows match and a divergence from the Python tool. The pair feeds the NTProofStr and is
  echoed in the Type 3, so the DC validates it transparently and the sign/seal session keys are
  unaffected. Validated live against Samba: `rpc-shares-sealed` (PKT_PRIVACY seal and PKT_INTEGRITY sign
  over ncacn_np) and `rpc-samr-tcp` (sealed samr over ncacn_ip_tcp via ept_map) all complete the bind and
  return their data. No new test needed — the NtlmClient channel-bindings behaviour is already unit-tested;
  356 tests pass. See docs/WIRE_DIFF.md (2026-12-17, MsvAvChannelBindings note).
- **2026-12-17 — Kerberos AS-REQ sname name-type → NT-SRV-INST (Windows), was NT-PRINCIPAL (impacket).**
  The AS-REQ req-body sname (`krbtgt/REALM`) now carries name-type NT-SRV-INST (2) like a real Windows
  client, instead of impacket's NT-PRINCIPAL (1). `AsReq.WritePrincipalName` took a name-type parameter
  (default NT-PRINCIPAL for the cname); the sname passes NtSrvInst. Both the no-preauth `Build`
  (GetNPUsers) and the PA-ENC-TIMESTAMP `BuildPreauth` (getTGT) paths are covered, and the value now
  matches what our TGS-REQ sname already used. The KDC resolves the service by name string and
  ignores/normalizes the name-type, so this is a pure wire divergence with no behaviour change.
  Validated live against the Samba KDC: `kerb-tgt` returns an AES-256 TGT, `get-npusers` (credentialed)
  completes its no-preauth AS-REQ path. Two AS-REQ known-bytes vectors updated; 356 tests pass. See
  docs/WIRE_DIFF.md (2026-12-17, AS-REQ sname name-type note).
- **2026-12-18 — SMB2 CLOSE POSTQUERY_ATTRIB flag + READ padding 0x50.** Two per-operation SMB2 request
  fields matched to a real Windows client. (1) `Smb2Client.Close()` now sets CLOSE
  `Flags = SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB (0x0001)` (MS-SMB2 2.2.15) like a Windows redirector;
  impacket always sends Flags 0. We ignore the returned attributes, so it is a free divergence from
  impacket toward Windows. (2) `Smb2ReadRequest` now sends `Padding = 0x50` (MS-SMB2 2.2.19), the natural
  data-placement offset (64-byte header + 16-byte READ fixed part); Windows and impacket both send 0x50
  and DotNetPacket used to send 0 — a .NET-only tell on every read, now fixed (a realism/fingerprint fix,
  not an impacket divergence). Validated live against Samba: smb2-ls (open+close) and rpc-shares (IPC$
  pipe reads + pipe close) both return their data; unit tests pin READ body[2]==0x50 and CLOSE
  Flags==0x0001. 356 tests pass. See docs/WIRE_DIFF.md (2026-12-18, SMB2 CLOSE/READ note).
- **2026-12-18 — DCERPC sec_trailer auth_context_id → 0 + auth-pad fill → 0x00 (Windows).** Two
  fingerprint bytes on the authenticated-RPC path aligned to a real Windows SSPI client. (1)
  `DcerpcPipe.cs` now sets `sec_trailer.auth_context_id = 0` (the correct id for the single security
  context every sealed/signed bind opens) instead of a random 32-bit value — impacket uses famous
  constants (747920 on the BIND, _ctx+79231 on each REQUEST), our old random value was itself a
  per-run .NET tell, and Windows uses 0. (2) `DcerpcRequest.cs` now zero-fills the stub→4-byte auth
  pad (`0x00`) like Windows; impacket fills `0xFF`, we used to fill `0xBB`. Pad bytes are ignored on
  receipt (MS-RPCE 2.2.2.11) and auth_context_id only has to be consistent within a connection, so
  both are pure wire divergences with no behaviour change. Validated live against the Samba DC:
  rpc-shares-sealed seal (PacketPrivacy) and sign (PacketIntegrity) both enumerate shares, and
  dcsync krbtgt replicates the account secrets + Kerberos keys — every verifier pairs correctly with
  auth_context_id 0. 356 tests pass. See docs/WIRE_DIFF.md (2026-12-18, DCERPC sec_trailer note).
- **2026-12-18 — Kerberos AS-REQ/TGS-REQ till + rtime → Windows forever sentinel 20370913024805Z.**
  The requested ticket end-time (till [5]) and renew-till (rtime [6]) in every Kerberos request now
  carry the fixed Windows far-future sentinel 20370913024805Z (2037-09-13 02:48:05 UTC), the
  "KerbLifetime forever" marker, instead of now+1day. impacket sends now+1day and so did we — a value
  no real Windows logon requests, and one that drifted with the wall clock. Added
  KerberosClient.WindowsForeverTill and used it at every request-builder site: GetTgt /
  overpass-the-hash, the ETYPE-INFO2 probe, GetServiceTicket, S4U2self, S4U2proxy, Kerberoast, and the
  GetNPUsers AS-REP roast path (Program.cs). till/rtime are requested times only (RFC 4120 §5.4.1) —
  the KDC clamps the actual lifetime to policy — so this is a pure wire divergence with no behaviour
  change. The parameterized known-bytes vectors pass explicit tills (unchanged); a new behavioral test
  pins the constant and asserts 20370913024805Z lands in both till and rtime. 357 tests pass. Validated
  live against the Samba KDC: kerb-tgt returns an AES-256 TGT, get-userspns completes. See
  docs/WIRE_DIFF.md (2026-12-18, AS-REQ/TGS-REQ till+rtime note).
- **2026-12-18 — Kerberos TGS-REQ req-body etype → Windows AES-first list [18,17,23] (normal path).**
  The TGS-REQ etype [8] offer on the normal service-ticket path now carries the Windows AES-first list
  [18,17,23] (AES-256, AES-128, RC4) instead of a single etype. impacket sends an RC4-first legacy list
  ([23,16,3,cipher]); we used to send one etype (the TGT session key's) — a too-minimal tool tell, odd
  against both. Kerberoast (GetUserSPNs) still passes serviceEtype=RC4 to force a single roastable RC4
  ticket — that intended tell is preserved; only GetServiceTicket and the -k AP-REQ ticket path offer
  the list. Changed EncodeKdcReqBody to take an int[] etype list; Build picks [serviceEtype] when
  serviceEtype is set, else Krb5Constants.DefaultEtypes. The TGS-REP enc-part is decrypted with the TGT
  session key (usage 8), independent of the req-body etype, so replies stay decryptable; the -k path
  reads the returned ticket's own etype, so an AES-256 service ticket signs correctly. TgsReqFixed
  known-bytes vector updated (etype [8] tail a80b3009020112020111020117); a new decode test asserts the
  normal path offers [18,17,23] and Kerberoast offers [23]. 358 tests pass. Validated live: dcsync-k
  obtained an etype-18 service ticket for host/vm.lab.local and replicated krbtgt secrets. See
  docs/WIRE_DIFF.md (2026-12-18, TGS-REQ req-body etype note).
- **2026-12-18 — LDAP RootDSE defaultNamingContext discovery probe before enumerating.** A real Windows
  LDAP client, bound serverless, issues a RootDSE query (baseObject "", scope baseObject(0), filter
  (objectClass=*), attr defaultNamingContext) to discover the domain DN before enumerating (MS-ADTS
  3.1.1.3.2.1); impacket's recon examples never do — they derive the base DN locally from the domain
  string. Added LdapConnection.ProbeDefaultNamingContext() (caches the DN on DefaultNamingContext) and
  fired it once from LdapAuth.ConnectAndBind after a successful bind, so every LDAP recon command
  (get-adusers/get-adcomputers/find-delegation/get-laps/badsuccessor) now emits the probe on the
  bound/sealed channel (message id 1) before the enumeration (id 2). Best-effort: a probe failure is
  logged and the command continues on the domain-derived base DN. Shipped the minimal single-attribute
  form; the fuller Windows attribute set is capture-deferred. Also fixed a false comment in
  WriteControls (impacket defaults the paged-results criticality FALSE, we send TRUE — we already
  diverge; value is capture-deferred). A known-bytes test pins the probe's SearchRequest
  (303b020101633604000a01000a0100020100020100010100870b...); 359 tests pass. Validated live: get-adusers
  all prints defaultNamingContext = DC=lab,DC=local from the sealed probe, then returns the accounts.
  See docs/WIRE_DIFF.md (2026-12-18, LDAP RootDSE probe note).
- **2026-12-18 — NTLM Type 1 NEGOTIATE offers NTLMSSP_NEGOTIATE_OEM (0x2), like Windows.** The NTLMSSP
  NEGOTIATE (Type 1) now advertises both charset capabilities a real Windows SSPI client offers —
  NEGOTIATE_UNICODE (0x1) and NEGOTIATE_OEM (0x2, per the MS-NLMP 4.2.1 worked example). impacket's
  Type 1 (ntlm.py NTLMAuthNegotiate) sets UNICODE only, and we did too. Added OEM to the Type 1 flag
  word only (NtlmClient.CreateNegotiate: type1Flags = Flags | NegotiateOem), leaving the persistent
  Flags used by the Type 3 AUTHENTICATE unchanged — once the server selects UNICODE (always), the
  negotiated charset is Unicode and the Type 3 keeps the agreed UNICODE-only word; whether a modern
  Windows Type 3 re-asserts OEM is capture-dependent so we deliberately leave it off there. The Type 1
  flag word becomes 0xe2888237 (SMB/DCERPC, KEY_EXCH on), Type 3 stays 0xe2888235. OEM is a capability
  advertisement ignored once UNICODE is agreed, so auth/signing are unaffected. A unit test pins Type 1
  has UNICODE+OEM and Type 3 keeps UNICODE without OEM; 360 tests pass. Validated live: smb2-login
  AUTHENTICATED, rpc-samrdump (sealed DCERPC) enumerates, get-adcomputers (LDAP NTLM bind) enumerates.
  See docs/WIRE_DIFF.md (2026-12-18, NTLMSSP_NEGOTIATE_OEM note).
- **2026-12-18 — doc-accuracy correction to the 2026-12-18 DCERPC auth-pad note.** The original note and
  the DcerpcRequest.cs comment cited impacket's REQUEST auth-pad as 0xFF; that 0xFF is actually
  impacket's BIND pad (rpcrt.py bind()). impacket's per-request pad is 0xBB (rpcrt.py _transport_send:
  pduData += b'\xBB'*pad). Our old request pad was 0xBB — i.e. it had MATCHED impacket's request pad —
  so the shipped 0xBB->0x00 change is still a real divergence from impacket toward Windows (0x00); only
  the cited impacket byte for the request path was wrong. Corrected the DcerpcRequest.cs comments and the
  WIRE_DIFF auth-pad rows/section. Comment/doc-only; no code behaviour change. (Surfaced by the round-3
  DCERPC/NDR research pass, which otherwise found the DCERPC request/NDR surface mined out: NDR referent
  ids already MIDL-scheme + consistent, NDR pad already zero-fill, pfc_flags already matching; alloc_hint
  including the auth pad is a capture-gated defer.)
- **2026-12-18 — ported `rpcmap` (impacket rpcmap.py): RPC interface bind-scan.** New `rpcmap <host>
  [port=135]` command over ncacn_ip_tcp. It (1) binds the mgmt interface and lists the registered
  interface ids (rpc_mgmt_inq_if_ids — the rpcdump path we already had) and (2) brute-binds each
  well-known interface UUID (epm, mgmt, drsuapi, samr, lsarpc, srvsvc, wkssvc, svcctl, winreg, tsch)
  at the endpoint, reporting BIND_ACK (reachable) vs a provider-rejected BIND_ACK / BIND_NAK
  (not hosted here). This is the capability that distinguishes rpcmap from rpcdump: it shows which
  interfaces answer *directly* at a transport endpoint (on TCP/135 only epm + mgmt do; the rest live
  on dynamic ports the endpoint mapper hands out). No NEW wire divergence is introduced — every probe
  reuses DcerpcPipe.Bind (OfferWindowsContexts = true), so it carries the already-documented
  modern-Windows NDR v2 + NDR64 + BTFN three-context bind shape (impacket offers one context; see
  WIRE_DIFF). We deliberately did NOT port impacket's 287-entry epm.KNOWN_UUIDS UUID->DLL cosmetic
  hint table (a name annotation, not wire behaviour; hand-transcription would risk unfaithful guesses);
  names resolve against our real named-interface set. A unit test asserts every scanned interface's
  BIND carries the 3-context Windows shape with the correct abstract-syntax UUID; 361 tests pass.
  Validated live against the lab DC: `rpcmap 127.0.0.1 135` lists epm+mgmt registered and reports
  2/10 directly bindable (epm, mgmt ACK; the other eight provider-rejected), which is the correct
  endpoint-mapper behaviour.
- **2026-12-18 — ported `describe-ticket` + `ticket-converter` (impacket describeTicket.py /
  ticketConverter.py) + a KRB-CRED (kirbi) codec.** New `src/DotNetPacket.Protocols.Krb5/KrbCred.cs`
  reads and writes the Kerberos KRB-CRED message (RFC 4120 5.8.1 — the DER a .kirbi file holds:
  tickets[2] + a cleartext EncKrbCredPart whose KrbCredInfo carries key/principals/flags/times) and
  maps it to/from our CcacheCredential model. Two offline, file-only commands: `describe-ticket
  <file>` auto-detects ccache (0x05) vs kirbi (0x76) and prints each credential (principals, etype
  name, ticket flags decoded from the 4-byte word, validity window, key/ticket sizes); `ticket-converter
  <in> <out>` converts kirbi<->ccache (direction auto-detected). This is file-format interop with the
  mimikatz/Rubeus/impacket toolchain, not network traffic, so the divergent-wire mandate does not apply;
  the correctness property is byte-exact round-tripping. Four offline tests (kirbi app-tag, full-field
  round trip, ccache->kirbi->ccache preserves ticket+key byte-for-byte, multi-credential index pairing);
  365 tests pass. Live-validated interop both directions against impacket v0.13.1: our ccache->kirbi is
  read by impacket's ticketConverter.py and the resulting ccache re-read by us matches
  (Administrator@LAB.LOCAL TGT, etype 18, flags 0x50e10000, ticket 1244 B); impacket's ccache->kirbi is
  read by us; the Ticket DER survives both round trips byte-for-byte (verified by extracting the ticket
  with impacket and comparing). describe-ticket on a real lab TGT ccache prints the expected fields.
- **2026-12-18 — ported `machine-role` (machine_role.py, MS-DSSP) + `net` (net.py, SAMR).** Two more
  impacket examples. `machine-role`: new src/DotNetPacket.Protocols.Dcerpc/Dssp.cs implements the
  Directory Services Setup Remote Protocol (MS-DSSP) over \pipe\lsarpc — DsRolerGetPrimaryDomainInformation
  (opnum 0, InfoLevel 1) returns the host's machine role (standalone/member workstation or server,
  backup/primary DC) plus the primary domain's flat/DNS/forest names and GUID. DSSP is a new interface
  (UUID 3919286A-B10C-11D0-9BA8-00C04FD92EF5); the bind carries our Windows 3-context shape (NDR v2 +
  NDR64 + BTFN), so it already diverges from impacket's single-context bind — the DSSP call itself (a
  fixed 2-byte InfoLevel enum) is identical in Windows and impacket, so no new per-call divergence is
  invented. A known-bytes test pins the parser against the exact DC response stub. `net`: the SAMR
  account enumerator with subcommands user|computer|group|localgroup (list, or per-entry detail). Built
  on the existing Samr building blocks plus two new SAMR calls added to Samr.cs — SamrOpenGroup (opnum
  19) and SamrGetMembersInGroup (opnum 25, SAMPR_GET_MEMBERS_BUFFER: MemberCount + RID array + attribute
  array) — so `net group <name>` lists real members; `net computer` enumerates machine accounts via the
  UF_WORKSTATION_TRUST|UF_SERVER_TRUST filter; `net user <name>` shows attributes + group memberships;
  `net localgroup <name>` lists alias members. Three ParseMembersInGroup tests (real-capture Domain
  Admins stub + null buffer + synthetic two-member); 376 tests pass. Live-validated all subcommands
  against the lab DC (3 users, 1 computer VM$, 12 groups, 5 aliases; Domain Admins -> Administrator;
  Administrator in 5 groups); machine-role prints "Primary Domain Controller / LAB / lab.local /
  lab.local / FED49C90-..." matching machine_role.py exactly.
- **2026-12-18 — DCOM marshalling substrate (Layer A of the WMI/DCOM stack).** New project
  src/DotNetPacket.Protocols.Dcom (port of impacket dcerpc.v5.dcomrt), the foundation under wmiexec /
  wmiquery / dcomexec. Structures: DcomConstants (activation/ORPC IIDs + property CLSIDs, OBJREF flags,
  the MEOW signature, COMVERSION 5.7, auth levels, the 0xFA activation-property pad); ComVersion;
  ORPCTHIS (32 B, flags=1 on activation / 0 on ORPC, per-call causality GUID, **NULL extensions
  pointer** — the realistic no-extensions value a modern client sends) and ORPCTHAT (8 B); STDOBJREF
  (OXID/OID/IPID triple, 40 B); STRINGBINDING / SECURITYBINDING; DUALSTRINGARRAY (the paired
  binding lists, split at wSecurityOffset, each section zero-word terminated); MInterfacePointer
  (ulCntData + abData); OBJREF with STANDARD/HANDLER/CUSTOM/EXTENDED variant dispatch. 11 tests (387
  total): the STRINGBINDING/SECURITYBINDING byte fragments are asserted against stock impacket
  (dcomrt.STRINGBINDING / SECURITYBINDING getData() — `0700…5d000000` / `0900ffff…0000`); the
  composite DUALSTRINGARRAY inner layout follows [MS-DCOM] 2.2.19.1; OBJREF/STDOBJREF/MInterfacePointer
  and the ORPC headers round-trip. **Live exec and full wire validation are Windows-target-pending:**
  the Samba AD DC in the lab does not serve IObjectExporter on TCP/135 (bind returns
  abstract_syntax_not_supported) and implements no IWbemServices/WMI, so the DCOM/WMI exec family is a
  faithful structural port (spec + impacket-source cited; round-trip + stable-byte tests) whose live
  path is the third column to be captured against a Windows host. The DCERPC bind underneath already
  carries our Windows 3-context shape, so even the activation/ORPC binds diverge from impacket.
- **2026-12-18 — DCOM activation (Layer B): RemoteCreateInstance activation blob + request.** New in
  src/DotNetPacket.Protocols.Dcom: TypeSerialization1 (the 16-byte CommonTypeHeader+PrivateHeader
  wrapper), ActivationProperties (builds the MS-DCOM 2.2.22 activation BLOB: CustomHeader with the four
  property CLSIDs + pSizes, then the TypeSerialization1-wrapped InstantiationInfo / ActivationContextInfo
  / ServerLocationInfo / ScmRequestInfo structures, 0xFA-padded to 8, wrapped in a CLSID_ActivationPropertiesIn
  OBJREF_CUSTOM), and DcomActivator (RemoteCreateInstance opnum 4 + RemoteGetClassObject opnum 3 request
  stubs: ORPCTHIS flags=1 + NULL pUnkOuter + pActProperties MInterfacePointer). Three known-answer tests
  (390 total) assert the 416-byte blob and the 464-byte opnum-4 stub are byte-for-byte identical to
  impacket v0.13.1 for the WbemLevel1Login activation **except the NDR referent ids** — impacket emits
  those from uninitialized memory (non-deterministic across runs; 5 spans), DotNetPacket emits clean
  sequential Windows-style ids (0x00020000+4). See docs/WIRE_DIFF.md (DCOM activation blob note).
  Response parse (ScmReplyInfo/PropsOut) + the end-to-end client flow are Layer C. Live activation is
  Windows-target-pending (Samba serves no activator). `thisSize`=0 and the 0xAAAA NDR alignment pad are
  impacket artifacts reproduced faithfully; a real-Windows comparison is a third-column item.
- **2026-12-18 — DCOM activation response + IObjectExporter + ORPC object-UUID (Layer C).** Completes
  the activation round-trip and the object-resolver surface. ActivationProperties.ParseResponse walks a
  RemoteCreateInstance response OBJREF_CUSTOM -> ACTIVATION_BLOB -> CustomHeader (pSizes split) ->
  PropsOutInfo (the activated interface OBJREF) + ScmReplyInfoData (OXID, ipidRemUnknown, authnHint,
  server COMVERSION, OXID bindings); a known-answer test parses an impacket-synthesized WbemLevel1Login
  reply and asserts every lifted field. ObjectExporter implements ResolveOxid2 (opnum 4) + ServerAlive2
  (opnum 5) request builders + response parsers (ResolveOxid2 request matches impacket byte-for-byte
  except the NDR alignment pad, 0x0000 vs impacket 0xCECE). The shared DCERPC request layer gained
  optional ObjectUuid support: a request can set PFC_OBJECT_UUID and carry the 16-byte ORPC object IPID
  after the opnum (needed for every DCOM ORPC call), threaded through the plain/NTLM/Kerberos pack paths
  and a new DcerpcPipe.Call(opnum, stub, objectUuid) overload — inert (byte-identical) when unset, so no
  RPC regression (rpc-shares still lists shares live). DcomClient orchestrates bind -> ServerAlive2 /
  RemoteCreateInstance -> ResolveOxid2 over ncacn_ip_tcp. New `dcom-ping` command runs ServerAlive2;
  live against the lab Samba DC it emits the IObjectExporter bind on TCP/135 and reports the clean
  rejection (ProviderRejection; Samba serves no DCOM), confirming the transport/bind path and generating
  the detection-research traffic. 396 tests pass. Full DCOM exec is Windows-target-pending.
- **2026-12-18 — WMI request surface + wmiexec/wmiquery/dcomexec commands (Layer D).** The DCOM/WMI
  example flow end-to-end up to the CIM codec boundary. WmiConstants carries the WMI CLSIDs/IIDs
  (CLSID_WbemLevel1Login, IWbemLevel1Login/IWbemServices/IEnumWbemClassObject/IWbemClassObject) and the
  opnums (NTLMLogin 6, ExecQuery 20, GetObject 6, ExecMethod 24, Next 4). WmiRequests builds the three
  request stubs: NTLMLogin(//./root/cimv2) (LPWSTR resource + locale/ctx NULLs), ExecQuery (two BSTRs:
  "WQL" + query), GetObject (BSTR path), each prefixed with ORPCTHIS (flags=0) and marshalled with clean
  sequential Windows-style referent ids (0x00020000, +4) and 0x00 alignment pad — byte-for-byte impacket
  except exactly those referent/pad spans (three known-answer tests assert this and round-trip
  ParseReturnedInterface). DcomWmi.Login drives the full chain (NTLM-sealed activate WbemLevel1Login ->
  ResolveOxid2 -> sealed-bind IWbemLevel1Login at the resolved endpoint -> NTLMLogin -> IWbemServices
  IPID). New `wmiquery` (ExecQuery), `wmiexec` (GetObject Win32_Process), and `dcomexec` (activate
  CLSID_MMC20.Application for IDispatch) commands; all three emit the authenticated activation on the
  wire and, live against the lab, report the clean activator-bind ProviderRejection. 399 tests pass.
  **Windows-target-pending:** the MS-WMIO encoded-CIM-object codec — decoding IEnumWbemClassObject::Next
  rows (wmiquery output) and building the Win32_Process::Create / ExecuteShellCommand in-params
  (wmiexec / dcomexec execution) — and the IDispatch/VARIANT codec. These are the large, unvalidatable
  (no Windows target, no WMI on Samba) codecs; the request/activation surface they sit on is ported and
  byte-checked. Third-column (real-Windows) capture is the remaining validation.
- **2026-12-18 — winreg write/save ops + rpc-regadd/rpc-regdel/rpc-regsave (reg.py).** Completes the
  MS-RRP example beyond the read path with BaseRegCreateKey (opnum 6), BaseRegSetValue (22),
  BaseRegDeleteKey (7), BaseRegDeleteValue (8), and BaseRegSaveKey (20) — the last being the exact
  hive-exfil mechanism secretsdump/regsecrets use. Each builder is a known-answer test asserting
  byte-for-byte parity with impacket v0.13.1 except the two documented NDR divergences (sequential
  referent ids, 0x00 pad) and one principled realism divergence: CreateKey sends
  `dwOptions = REG_OPTION_NON_VOLATILE (0)` — what a real Windows `reg add` sends for a persistent key —
  where impacket hardcodes `0x00000001` (REG_OPTION_VOLATILE). Also fixed WriteRrpUnicodeString to
  omit the trailing NDR alignment pad when the string is the final field (BaseRegDeleteKey), matching
  Windows/impacket (90 bytes, not 92). New commands: `rpc-regadd` (create key + optional value),
  `rpc-regdel` (delete value or key), `rpc-regsave` (save a hive to a server path). Live against the
  lab Samba DC: CreateKey/SetValue/DeleteValue/DeleteKey all return 0x0 (the key round-trips);
  SaveKey emits the wire call and returns a clean 0xA1 ERROR_BAD_PATHNAME (Samba's registry backend
  does not honor SaveKey to an arbitrary path — the detection-relevant traffic is still emitted and
  cleanly parsed). 405 tests pass. Lab-only (write).
- **2026-12-23 — TDS LOGIN7 + mssql-login (mssqlclient.py login leg).** Extends the TDS port past
  PRELOGIN with the TDS7 LOGIN7 message (`TdsLogin7`): the 94-byte fixed header, the full
  offset/length descriptor table over the UTF-16LE host/user/password/app/server/library/language/
  database blobs and the optional SSPI block, and the MS-TDS password obfuscation (nibble-swap XOR
  0xA5). Two known-answer tests assert byte-for-byte parity with impacket v0.13.1 `tds.TDS_LOGIN`
  for both the SQL-auth (UserName + obfuscated Password) and integrated/SSPI (NTLM type-1 blob) shapes,
  plus the obfuscation, a reply-token walk (`TdsReply`: LOGINACK success + ERROR/INFO, verified against
  an impacket `TDS_INFO_ERROR`), and the divergent client defaults. New command `mssql-login` runs
  PRELOGIN → LOGIN7 (SQL auth) → reply; the cleartext path is implemented and the LOGIN7 is emitted on
  the wire regardless (verified end-to-end against a stub TDS listener: the 262-byte LOGIN7 carries
  TDS 7.4, `OptionFlags3=0x08`, and a locally-administered non-01:02:03:04:05:06 ClientId). Two
  principled realism divergences vs impacket (see WIRE_DIFF): `TDSVersion = 7.4` (not impacket's 7.1)
  and a stable per-machine `ClientID` MAC (not the hardcoded `01:02:03:04:05:06`). **SQL-target-pending:**
  the TLS-wrapped login impacket performs when a server answers ENCRYPT_REQ, and the integrated
  NTLM/SSPI challenge-response leg — no SQL Server runs in the lab (Samba serves none), mirroring the
  DCOM/WMI offline-only precedent; the LOGIN7 fingerprint itself is byte-exact and wire-verified.
  410 tests pass.
- **2026-12-23 — smbclient write path: smb2-put/mkdir/rmdir/rm/mv.** Rounds out the SMB2 file client
  past the read side (smb2-cat/ls/info) with the write operations from impacket's smbclient.py:
  `WriteFile` (CREATE FILE_OVERWRITE_IF + FILE_GENERIC_WRITE + chunked WRITE), `MakeDirectory`
  (CREATE FILE_CREATE + FILE_DIRECTORY_FILE), `RemoveDirectory` (DELETE + FILE_DIRECTORY_FILE +
  DELETE_ON_CLOSE), `DeleteFile` (already present), and `Rename` (SET_INFO FILE_RENAME_INFORMATION).
  Added a `FileGenericWrite` composite access mask and FILE_RENAME_INFORMATION (byte-exact vs
  impacket `smb3structs.FILE_RENAME_INFORMATION_TYPE_2`). These are faithful SMB2 — the realistic
  divergences already ride in NEGOTIATE/SESSION_SETUP/CREATE contexts, so no new fingerprint. Live
  end-to-end against the lab Samba DC (sysvol share): mkdir → put → cat (content verified) → mv →
  ls (rename confirmed) → rm → rmdir, self-cleaning. New commands smb2-put/smb2-mkdir/smb2-rmdir/
  smb2-rm/smb2-mv. 413 tests pass. Lab-only (write).
- **2026-12-23 — wkssvc NetrWkstaUserEnum + rpc-loggedon (netview/enum4linux).** Adds the "who is
  logged on" recon call (MS-WKST opnum 2, level 1): WKSTA_USER_INFO_1 entries (username, logon
  domain, other domains, logon server) over \pipe\wkssvc. The level-1 response parser (container →
  conformant array → deferred LPWSTR strings) is byte-validated offline against an impacket-marshalled
  `NetrWkstaUserEnumResponse` with one user. Samba does not implement this opnum — it returns
  nca_s_op_rng_error (0x1C010002) — and stock impacket's `hNetrWkstaUserEnum` gets the identical fault
  against the same lab, so the port has exact wire parity; `rpc-loggedon` catches the fault and reports
  it cleanly (a real Windows target answers). Faithful read-only recon; no divergence. New command
  rpc-loggedon. 415 tests pass.
- **2026-12-23 — lsarpc LsarEnumerateAccountsWithUserRight + rpc-rightholders.** The reverse of
  rpc-accountrights: which accounts (SIDs) hold a given privilege/system-access right (MS-LSAD opnum
  35) — recon for "who has SeDebugPrivilege/SeBackupPrivilege/SeTcbPrivilege". The response parser
  (LSAPR_ACCOUNT_ENUM_BUFFER → SID-pointer array → deferred RPC_SIDs) is byte-validated offline against
  an impacket-marshalled response and live against the lab Samba DC: SeDebugPrivilege → S-1-5-32-544
  (Administrators); SeBackupPrivilege → 544 + 551 (Backup Operators) + 549 (Server Operators), matching
  impacket. Faithful read-only recon; no divergence. New command rpc-rightholders. 417 tests pass.
  (Note: srvsvc NetrShareGetInfo was scoped out — this Samba AD DC returns rpc_x_bad_stub_data on every
  level to stock impacket too, so there is no working oracle to port against.)
- **2026-12-23 — TDS SQL_BATCH + mssql-query (mssqlclient query leg).** Completes the mssqlclient flow
  past login with the SQL_BATCH message (packet type 1): `TdsSqlBatch.Build` emits the ALL_HEADERS
  TRANSACTION_DESCRIPTOR stream header + the UTF-16LE/CRLF SQL text, byte-exact vs impacket's
  `_build_batch_data` (TDS-8.0 path). New command mssql-query logs in (SQL auth, cleartext) and sends
  the batch, reporting the DONE/ERROR/INFO reply tokens. One realism divergence (see WIRE_DIFF): a real
  TDS 7.2+ client always prepends ALL_HEADERS to a SQL_BATCH, which stock impacket's default 7.x path
  omits. COLMETADATA/ROW decode is SQL-target-pending (no SQL server in the lab); the batch is emitted
  on the wire for diffing. 419 tests pass.
- **2026-12-23 — lsarpc LsarGetUserName + rpc-whoami (LSA whoami).** Returns the principal the target
  resolves the caller to (MS-LSAD opnum 45) — a quick way to confirm which identity a pass-the-hash or
  Kerberos login landed as. Request is three NULL unique pointers; the referenced-RPC_UNICODE_STRING
  response parser is byte-validated offline against a real Samba reply (odd-length buffer + 4-byte
  realignment before the DomainName pointer) and live against the lab (LAB\Administrator). Faithful
  read-only recon; no divergence. New command rpc-whoami. 420 tests pass.
- **2026-12-23 — netlogon DsrGetDcNameEx + rpc-dclocator (MS-NRPC DC locator).** nltest-style domain
  recon over the \netlogon pipe: resolve a domain FQDN to its DC name/address, site and forest
  (MS-NRPC DsrGetDcNameEx, opnum 27 — note 34 is DsrGetDcNameEx2). New Nrpc.cs + the Netlogon interface
  (UUID 12345678-...-01234567cffb). The DOMAIN_CONTROLLER_INFOW parser (inline referents + 16-byte GUID
  + flags, then six deferred strings) is byte-validated offline against a real Samba reply and live
  against the lab: lab.local -> DC \\VM / \\127.0.0.1, forest lab.local, site Default-First-Site-Name,
  flags 0x800013FD, matching impacket. Faithful read-only recon; no wire divergence. New command
  rpc-dclocator. 421 tests pass.
- **2026-12-23 — srvsvc NetrRemoteTOD + rpc-remotetime (server clock).** The TIME_OF_DAY_INFO probe
  (MS-SRVS opnum 28) Kerberos tooling runs to detect clock skew before an AS/TGS exchange. The parser
  (referent + 12 DWORDs + NTSTATUS) is byte-validated offline against a real Samba reply and live
  against the lab (2026-12-23 13:4x UTC, timezone 0, weekday 3), matching impacket. Faithful read-only
  recon; no divergence. New command rpc-remotetime. 422 tests pass.
- **2026-12-23 — LDAP "Who am I?" extended op + ldap-whoami (RFC 4532).** The LDAP analogue of
  rpc-whoami: the authorization identity the DC resolved this bind to. First LDAP extended operation in
  the port — ExtendedRequest [APPLICATION 23] with requestName [0] = 1.3.6.1.4.1.4203.1.11.3, no value;
  the ExtendedResponse parser skips matchedDN/diagnosticMessage to the authzId in responseValue [11].
  Runs over the default NTLM sign+seal bind (the sealer wraps/unwraps transparently). Byte-validated
  offline against a hand-encoded response and live against the lab (u:LAB\Administrator). Faithful
  read-only recon; no wire divergence. New command ldap-whoami. 424 tests pass.
- **2026-12-23 — netlogon DsrGetDcNameEx2 (account-aware DC locator).** Adds the opnum-34 form that
  finds a DC able to service a given account (AccountName + AllowableAccountControlBits) — the nltest
  `/dsgetdc` with an account. Reuses the DOMAIN_CONTROLLER_INFOW parser (covered by NrpcDcLocatorTests)
  and live-validated against the lab (lab.local + Administrator -> DC \\VM). rpc-dclocator now takes an
  optional [account] that switches Ex->Ex2. Faithful read-only recon; no divergence.
  (SamrGetAliasMembership was scoped out: stock impacket faults with rpc_x_bad_stub_data against this
  Samba AD DC, so there is no working oracle to port against.) 424 tests pass.
- **2026-12-23 — ldap-rootdse (RootDSE dump).** The first LDAP recon step: a base-scoped search of the
  RootDSE for naming contexts, DNS host name, functional levels and supported controls/SASL mechanisms
  (operational attributes requested explicitly, since "*" omits them). A composition over the
  already-tested Search path — no new wire decode. Live-validated against the lab (defaultNamingContext
  DC=lab,DC=local, dnsHostName vm.lab.local, SASL GSS-SPNEGO/GSSAPI). Faithful read-only recon; no
  divergence. New command ldap-rootdse. 424 tests pass.
- **2026-12-23 — lsarpc PolicyAuditEventsInformation (system audit policy).** LsarQueryInformationPolicy2
  class 2: is auditing enabled + the per-category options. Byte-validated offline against BOTH the real
  Samba reply (clean 0x00020000 referent + zero pad, like Windows) and stock impacket's marshalling of
  the same union (uninitialized 0x58dd/0xbdbd/0xbfbfbf filler) — the parser decodes both identically.
  Live-validated against the lab (auditing disabled). Faithful read-only recon; no request divergence.
  New command rpc-auditpol. 426 tests pass.
- **2026-12-23 — winreg BaseRegQueryInfoKey (key metadata).** Opnum 16: subkey/value counts, longest
  name lengths, security-descriptor size, last-write FILETIME. Previously tracked as "unported, faults
  on Samba" — but that fault is stock impacket's own client-side parse tripping on a NULL class buffer;
  the server reply is valid MS-RRP. The request is byte-faithful to impacket (lpClassIn = one-NUL
  RRP_UNICODE_STRING); the response parser follows the spec (RRP_UNICODE_STRING + 7 DWORDs + FILETIME as
  two DWORDs + ErrorCode) and tolerates the NULL class. Byte-validated offline against the real Samba
  reply and live-validated (HKLM\SOFTWARE: 3 subkeys, SD 120 bytes). New command rpc-reginfo. 427 tests
  pass.
- **2026-12-23 — samr SamrGetUserDomainPasswordInformation (per-user password policy).** Opnum 44: the
  effective MinPasswordLength + PasswordProperties for one open user handle (the precheck
  changepasswd.py runs). Port of impacket's hSamrGetUserDomainPasswordInformation. Byte-validated
  offline against the real Samba reply (Administrator: min 7, properties 0) plus a complexity-required
  case, and live-validated. Faithful read-only recon; no divergence. New command rpc-userpwpol. 429
  tests pass.
- **2026-12-23 — lsarpc PolicyLsaServerRoleInformation (LSA server role).** LsarQueryInformationPolicy2
  class 6: whether the LSA is a primary (3) or backup (2) server. Byte-validated offline against the
  real Samba reply (Primary) plus a synthetic backup case, and live-validated. Faithful read-only recon;
  no divergence. New command rpc-lsarole. 431 tests pass.
- **2026-12-23 — srvsvc NetrServerGetInfo level 100 (platform + name).** Completes the
  NetrServerGetInfo level set: SERVER_INFO_100 (PlatformId + ServerName). Byte-validated offline
  against the real Samba reply (platform 500 = PLATFORM_ID_NT, name VM) and live-validated via
  rpc-srvinfo (which now prints the level-100 line alongside 102). Faithful read-only recon; no
  divergence. 432 tests pass.
- **2026-12-23 — svcctl RQueryServiceConfig2W level 1 (service description).** Opnum 39: the
  SERVICE_CONFIG_DESCRIPTION string, via the same two-call buffer-sizing dance as QueryServiceConfig.
  The buffer is a SERVICE_DESCRIPTIONW (4-byte pointer field + UTF-16LE description). Byte-validated
  offline against the real Samba reply (Spooler description) and live-validated via rpc-svcconfig,
  which now prints the description. Faithful read-only recon; no divergence. 433 tests pass.
- **2026-12-23 — get-adgroups (LDAP group enumeration).** LDAP search for group objects
  (objectCategory=group): sAMAccountName, groupType decoded to scope+kind (e.g. Global Security),
  member count, description. A composition over the already-tested Search path — no new wire decode.
  Live-validated against the lab (Domain Admins, Schema Admins, builtin aliases). Faithful read-only
  recon; no divergence. New command get-adgroups. 433 tests pass.
- **2026-12-23 — get-adspns (LDAP servicePrincipalName enumeration).** LDAP search for user accounts
  carrying an SPN ((&(objectClass=user)(servicePrincipalName=*))) — the target-selection step of
  GetUserSPNs (Kerberoast candidates). A composition over the already-tested Search path. Live-validated
  against the lab (krbtgt, VM$). Faithful read-only recon; no divergence. New command get-adspns.
  433 tests pass.
- **2026-12-23 — get-gpos (LDAP Group Policy enumeration).** LDAP search for groupPolicyContainer
  objects: displayName, GUID cn, gPCFileSysPath (SYSVOL), versionNumber, flags. A composition over the
  already-tested Search path. Live-validated against the lab (Default Domain Policy + Default Domain
  Controllers Policy). Faithful read-only recon; no divergence. New command get-gpos. 433 tests pass.
- **2026-12-23 — get-addomain (LDAP domain-posture read).** Base-scoped read of the domain NC root:
  objectSid, ms-DS-MachineAccountQuota, min/history/lockout password policy, max/min password age
  (decoded from 100ns intervals to days), pwdProperties, and msDS-Behavior-Version (functional level).
  The LDAP view of the domain policy (complements the SAMR rpc-passpol). A composition over the tested
  Search path. Live-validated against the lab (MAQ 10, functional level 4). Faithful read-only recon;
  no divergence. New command get-addomain. 433 tests pass.
- **2026-12-23 — lsat LsarLookupNames3 (opnum 68).** The name->SID call current Windows clients use.
  Same request shape as LookupNames2 (LookupOptions + ClientRevision 2), but the response carries
  LSAPR_TRANSLATED_SID_EX2 records — each entry holds a complete PRPC_SID rather than a domain index
  + RID, so the full SID is read directly. Byte-validated offline against a captured Samba reply
  (Administrator -> S-1-5-21-...-500) and live-validated via rpc-lookupnames3 (Administrator/Guest/
  Domain Admins/krbtgt). Faithful read-only recon; ClientRevision 2 matches the existing Names2/Sids2
  divergence vs impacket (see WIRE_DIFF). New command rpc-lookupnames3. 434 tests pass.
- **2026-12-24 — srvsvc NetrShareEnum level 2 (share paths).** Enumerate shares with the level-1
  fields plus each share SHARE_INFO_2: local filesystem path, permissions, and current/max connection
  counts. The level-2 fixed part is 4 pointers + 4 DWORDs per element; deferred strings follow per
  element in field order (name, remark, path, passwd). Byte-validated offline against a 936-byte Samba
  reply and live-validated via rpc-shares2 (print$ -> C:\\var\\lib\\samba\\printers, IPC$ current-uses 1).
  Faithful read-only recon; no divergence. New command rpc-shares2. 435 tests pass.
- **2026-12-24 — srvsvc NetrShareEnum level 502 (share security descriptors).** The level-2 fields
  plus each share SHARE_INFO_502_I: the self-relative security descriptor (share-level ACL). Fixed
  part is 5 pointers + 5 DWORDs per element (adds reserved=SD length + SD pointer); deferred order per
  element is name, remark, path, passwd, then the SD conformant byte array. A compact read-only SD
  summary (control flags, DACL presence, ACE count) is exposed without a full ACE walk. Byte-validated
  offline against a 1236-byte Samba reply and live-validated via rpc-shares502 (each share: 48B SD,
  control 0x8004, DACL 1 ACE). Faithful read-only recon; no divergence. New command rpc-shares502.
  436 tests pass.

- **2026-12-24 — samr Connect now uses SamrConnect5 (opnum 64) like current Windows.** The shared
  Samr.Connect path prefers SamrConnect5 — InVersion 1, SAMPR_REVISION_INFO_V1 Revision 3 — and falls
  back to the legacy SamrConnect (opnum 0) via a DcerpcFaultException catch for servers without it.
  ServerName is server-ignored (MS-SAMR 3.1.5.1.2) so an empty string is sent. Connect5 response
  (OutVersion + OutRevisionInfo + handle + status) byte-validated against a captured Samba reply, and
  the whole SAMR suite (rpc-enumusers/enumgroups/domaininfo/net/samrdump) re-validated live through the
  new path. 437 tests pass. See WIRE_DIFF.

- **2026-12-24 — get-adous (LDAP organizationalUnit enumeration).** LDAP search (objectClass=
  organizationalUnit) over the default NtlmBind path, printing each OU DN, description, and whether it
  links a GPO. Directory-structure recon and the target-OU input for dacledit/badsuccessor. Live-
  validated against the lab DC (OU=Domain Controllers, has linked GPO). Read-only recon; no divergence.

- **2026-12-24 — get-adprivusers (LDAP adminCount=1 enumeration).** LDAP search (adminCount=1) over
  the default NtlmBind path, listing the AdminSDHolder/SDProp-protected principals (the domain-'s
  privileged accounts and groups) with their object kind and DN. Standard privilege-recon query.
  Live-validated against the lab DC (13 principals: Administrator, krbtgt, Domain/Schema/Enterprise
  Admins, operator groups). Read-only recon; no divergence.

- **2026-12-24 — ldap-query (generic RFC 4515 LDAP search) + LdapFilterParser.** A recursive-descent
  parser for the LDAP filter-string grammar (conjunction/disjunction/negation/equality/presence +
  \XX hex escapes; substrings and >=/<=/~= are rejected, not mis-encoded), feeding the existing BER
  search path. The ldap-query command runs an arbitrary filter + optional attribute list over the
  default NtlmBind — the SOC ldapsearch equivalent. 14 parser unit tests; live-validated against the
  lab DC (compound (&(objectClass=user)(userAccountControl=512)) filter). No divergence.

- **2026-12-24 — Kerberoast AES etype support (get-userspns `aes` + explicit-SPN mode).** The
  Kerberoast path can now request AES-256 (etype 18) or AES-128 (etype 17) service tickets instead
  of the RC4 (23) downgrade, via a get-userspns `aes`/`aes128` toggle; KerberosClient.Kerberoast
  gained a serviceEtype parameter (default RC4, the classic downgrade). get-userspns also accepts an
  explicit SPN (a token containing "/") and roasts it directly, skipping LDAP discovery — needed on
  hosts whose roastable account is not an objectCategory=person (machine/krbtgt SPN). The $krb5tgs$
  AES layout (12-byte checksum last) was already in the formatter; now exercised and pinned by unit
  tests, and live-validated against the lab (HOST/vm.lab.local -> $krb5tgs$18, both req modes).
  Supersedes the earlier "AES etypes / ccache output not ported" note for Kerberoast. 453 tests pass.

- **2026-12-24 — -dc-host (Kerberos SPN host override) for the LDAP commands.** dacledit/owneredit/
  rbcd (and all LDAP recon) already route their bind through LdapAuth.ConnectAndBind, which honours
  -k (Kerberos GSS-SPNEGO), -ldaps and -ldap-simple-bind — so Kerberos/LDAPS for those commands is
  code-complete, not out of scope. Added `-dc-host <fqdn>` (impacket parity): when connecting by IP,
  the Kerberos SPN must use the DC's registered name (ldap/<fqdn>), not ldap/<ip>; -dc-host sets the
  SPN host while the KDC/connect traffic stays on the reachable address. Validated that the override
  threads through (the KDC error SPN changed ldap/127.0.0.1 -> ldap/vm.lab.local).
  **Lab limitation (no oracle for full -k LDAP here):** this minimal Samba AD DC registers only HOST/*
  SPNs and its KDC issues no service ticket for ldap//cifs//HOST/ SPNs — stock impacket getKerberosTGS
  faults identically against it — so the end-to-end -k LDAP bind cannot be live-validated on this lab
  (deferred to a Windows DC per the CLAUDE.md scope gate). Default (NTLM-sealed) bind regression-tested
  on dacledit read. 453 tests pass.

- **2026-12-24 — SAMR admin password RESET (SamrSetInformationUser2 / UserInternal4InformationNew,
  opnum 58) + rpc-setpassword.** The net rpc password / smbpasswd admin-set path (port of impacket
  hSamrSetPasswordInternal4New): set an arbitrary password on a target account without the old one
  (needs USER_FORCE_PASSWORD_CHANGE). Request = UserHandle + an all-NULL SAMPR_USER_ALL_INFORMATION
  template (WhichFields + PasswordExpired, byte-identical to impacket) + a 532-byte
  SAMPR_ENCRYPTED_USER_PASSWORD_NEW (UTF-16LE password right-justified in a 512-byte block + 4-byte
  length, RC4-encrypted under key=MD5(salt||sessionKey), salt appended). Crypto is byte-for-byte
  identical to impacket (SHA-256 known-answer test). **Found + fixed an SMB3 session-key bug in the
  process:** the buffer must be keyed with the SMB3 *ApplicationKey* (SP800-108 KDF, label
  "SMBAppKey", preauth-hash context) — what impacket getSessionKey() returns for dialect >= 3.0 —
  NOT the raw NTLM session key. Added Smb2Crypto.Smb311ApplicationKey and exposed it as
  Smb2Client.SessionKey. Live-validated on the lab DC: created+enabled a temp user, reset via our
  tool (STATUS_SUCCESS), confirmed the DC accepts the NEW password (STATUS_PASSWORD_MUST_CHANGE, the
  expired flag the impacket-faithful template sets) and rejects the OLD (STATUS_LOGON_FAILURE), then
  deleted it. Faithful port (no wire divergence). 455 tests pass; rpc-addcomputer stale "deferred"
  note for the password-set is now obsolete.

- **2026-12-24 — SamrChangePasswordUser (opnum 38) + rpc-changepw-hash (changepasswd hash path).**
  Pass-the-hash password change: prove the OLD NT hash (no plaintext, no admin) and set a new
  password, via the three MS-SAMR cross-encryptions (OldNtEncNewNt / NewNtEncOldNt / NewLmEncNewNt,
  each DES SamEncryptNTLMHash). Added NtlmCrypto.LmOwfV1 (LMOWFv1) for the LM cross-encryption field.
  Request layout (108 bytes) reproduced from a live impacket capture; the three crypto blobs match
  stock impacket crypto.SamEncryptNTLMHash and LMOWFv1 matches ntlm.LMOWFv1 (known-answer tests).
  **Lab limitation:** this Samba AD DC returns STATUS_NOT_IMPLEMENTED (0xC0000002) for opnum 38 —
  and stock impacket hSamrChangePasswordUser faults identically against it — so the success path is
  Windows-target-pending. The wire behaviour IS validated: our request transmits correctly over the
  live DC and surfaces the server status exactly as impacket does (faithful traffic for diffing).
  458 tests pass.

- **2026-12-24 — secretsdump LOCAL SAM-hash decryption crypto (`SamLocalCrypto` + `sam-decrypt`).**
  The offline SAM-hive hash-decryption core of `secretsdump.py` LOCAL mode, ported from impacket's
  `LocalOperations.getBootKey`, `SAMHashes` and `CryptoCommon`: (1) syskey/bootKey descramble (the
  fixed JD/Skew1/GBG/Data permutation); (2) hashedBootKey derivation from the SAM domain `F` value —
  both the legacy RC4 scheme (Key0 rev 0x01: `RC4(MD5(Salt‖QWERTY‖bootKey‖DIGITS), Key‖CheckSum)`)
  and the modern AES-CBC scheme (rev 0x02: `AES-CBC-decrypt(bootKey, Data, iv=Salt)`, Win10/2016+);
  (3) per-user NT/LM hash decrypt — legacy `RC4(MD5(hbk‖rid‖constant))` and new-style
  `AES-CBC-decrypt(hbk, Hash, iv=Salt)` — then the per-RID DES layer (reuses `DrsCrypto.DeriveKey`/
  `RemoveDesLayer`, shared with DCSync; MS-SAMR 2.2.11.1). Offline/decrypt-only: operates on hive-
  derived hex you already extracted (e.g. via `rpc-regsave` / `reg save`). Exposed as an observable
  offline command `sam-decrypt <bootkey-hex> <F-hex> <rid> <enc-nthash-hex> [aes-salt-hex]`.
  **Validation:** six known-answer tests whose expected values were produced by impacket's own
  `CryptoCommon`/`SAMHashes` primitives on crafted inputs (bootKey descramble, both hashedBootKey
  schemes, both NT-hash schemes, deriveKey) — byte-for-byte parity with stock impacket, no Windows
  hive needed; the `sam-decrypt` command reproduces the legacy KAT end-to-end. **Pending:** the regf
  hive binary-format reader and the end-to-end `secretsdump-local <SYSTEM> <SAM>` file command
  (needs real hive artifacts to validate parsing; the crypto they would feed is done here). 464
  tests pass.

- **2026-12-24 — DPAPI user-masterkey decryption crypto (`DpapiCrypto` + `dpapi-masterkey`).** The
  offline masterkey path of impacket's `dpapi.py`, ported from `impacket/dpapi.py`: (1) the DPAPI
  pre-key derivations — `deriveKeysFromUser` (SHA1 / MD4 / Protected-Users PBKDF2-SHA256 variants,
  each HMAC-SHA1 over the UTF-16LE SID) and `deriveKeysFromUserkey` (NT or SHA1 hash); (2) the
  MasterKey decrypt — Microsoft's custom XOR-chaining key-stretch (`MsKdf`, **not** standard PBKDF2),
  AES-256-/3DES-CBC decrypt of the key blob, and the HMAC integrity check that confirms the
  right password/key — yielding the 64-byte master key. Exposed as an observable offline command
  `dpapi-masterkey <masterkey-file> <sid> <password|-hash nthash-or-sha1-hex>` (tries each derived
  pre-key, prints the one that passes the HMAC check + the recovered master key). Decrypt-only,
  fully offline: operates on the raw masterkey file from `%APPDATA%\Microsoft\Protect\<SID>\`.
  **Validation:** known-answer tests whose expected values came from impacket's own `dpapi`
  primitives — the SHA1 pre-key for a sample SID+password, and a self-consistent AES-256/SHA-512
  masterkey blob that stock impacket's `MasterKey.decrypt` round-trips to the same 64-byte key (plus
  a wrong-key → null negative test); `dpapi-masterkey` recovers it end-to-end from a masterkey file.
  **Next:** the `DPAPI_BLOB` decrypt (credentials/Vault payloads) that consumes this master key —
  v0.86.0. 467 tests pass.

- **2026-12-24 — DPAPI blob decryption (`DpapiBlob` + `dpapi-blob`).** The payload half of the DPAPI
  offline path, ported from impacket's `dpapi.DPAPI_BLOB` (`decrypt` + `deriveKey`): parse a
  DPAPI_BLOB and decrypt it with the 64-byte master key from `dpapi-masterkey` (+ optional
  application entropy) — `sessionKey = HMAC-SHA512(SHA1(masterKey), Salt[‖entropy])`, AES-256-CBC
  (zero IV) decrypt + PKCS7 unpad, and the signature check (both impacket sign constructions:
  `HMAC(keyHash, HMac‖[entropy]‖toSign)` and the raw ipad/opad variant, where `toSign =
  rawData[20 : len−SignLen−4]`). Exposed as `dpapi-blob <blob-file> <masterkey-hex> [entropy-hex]`
  (prints the cleartext hex, plus ASCII when printable). Decrypt-only, fully offline; DPAPI blobs
  wrap credentials, Vault items, browser secrets, Wi-Fi keys, etc. **Validation:** a known-answer
  test on a blob synthesized with impacket's own `DPAPI_BLOB` (AES-256/SHA-512) and verified to
  round-trip through stock impacket's `decrypt` to the same cleartext (plus a wrong-key → null
  negative); `dpapi-blob` recovers it end-to-end from a blob file, chaining from the `dpapi-masterkey`
  output. The modern AES-256+SHA-512 scheme is implemented; the legacy 3DES "extend-the-key" branch
  is noted pending (no offline oracle exercised it). 469 tests pass.

- **2026-12-25 — DPAPI Credential Manager file parse (`DpapiCredential` + `dpapi-credential`).**
  Ported from impacket's `dpapi.CredentialFile` + `dpapi.CREDENTIAL_BLOB`: a Credential Manager file
  (under `%APPDATA%\Microsoft\Credentials\`) wraps a DPAPI_BLOB; `ExtractDpapiBlob` unwraps it,
  `DpapiBlob.Decrypt` (v0.86.0) decrypts it with the owner's master key, and `ParseCredentialBlob`
  reads the cleartext CREDENTIAL_BLOB — Target / TargetAlias / Description / Username / Secret
  (the "Unknown3" field), plus Type, Persist, Flags, LastWritten (FILETIME) and attribute count.
  Exposed as `dpapi-credential <credential-file> <masterkey-hex> [entropy-hex]`. Parse-only and
  fully offline (the secret still requires the DPAPI master key). **Validation:** a known-answer
  test on a credential file built with impacket's own `CredentialFile`/`CREDENTIAL_BLOB`/`DPAPI_BLOB`
  and verified to round-trip through stock impacket (decrypt + parse) to the same target/username/
  description/secret; `dpapi-credential` recovers them end-to-end from a credential file, chaining
  from the `dpapi-masterkey` → blob-decrypt pipeline. 470 tests pass.

- **2026-12-26 — secretsdump LSA-secrets decryption (`LsaSecretCrypto` + `lsa-secret-decrypt` / `dpapi-system`).**
  Ported from impacket `examples/secretsdump.py` (`LSASecrets.__sha256`, `__decryptSecret`,
  `__decryptLSA`) + `CryptoCommon.decryptAES`, and the `dpapi.DPAPI_SYSTEM` decode. The SECURITY-hive
  `\Policy\Secrets\<name>\CurrVal` path, both schemes: modern Vista+ (`LSA_SECRET` + SHA-256
  1000-round key derivation + AES-256-CBC → `LSA_SECRET_BLOB`) and legacy pre-Vista (`LSA_SECRET_XP`
  + the stepped single-DES layer with 7-byte key advance). `DecodeDpapiSystem` splits the special
  DPAPI_SYSTEM secret into the machine + user DPAPI master keys. Reuses `SamLocalCrypto.DecryptAesCbc`
  + `NtlmCrypto` DES. Decrypt/parse-only, offline/lab-first (operates on hive-derived blobs you
  already extracted, e.g. via the MS-RRP SaveKey path). Exposed as `lsa-secret-decrypt <bootkey-hex>
  <encrypted-secret-hex> [legacy]` and `dpapi-system <bootkey-hex> <encrypted-secret-hex>`.
  **Validation:** known-answer tests with vectors generated and cross-verified by stock impacket
  v0.13.1 (crafted `LSA_SECRET` / `LSA_SECRET_XP` / `DPAPI_SYSTEM` blobs decrypt back to the baked
  cleartext; the C# port reproduces them byte-for-byte). 474 tests pass.

- **2026-12-26 — Cached domain credentials (MS-CACHE v2 / DCC2 / mscash2) (`CachedCredential` + `dcc2-hash`).**
  Ported the cached-credential verifier from impacket `examples/secretsdump.py`
  (`LSASecrets.dumpCachedHashes` + its `NL_RECORD` structure). impacket's secretsdump only
  *decrypts* the stored verifier out of the SECURITY hive; this adds the forward
  compute-from-password path — DCC1 = `MD4( NTHash(pwd) || lower(user) UTF-16LE )`,
  DCC2 = `PBKDF2-HMAC-SHA1(DCC1, salt = lower(user) UTF-16LE, iterations, dkLen 16)` — plus the
  `$DCC2$<iters>#<user>#<hex>` hashcat (mode 2100) / john formatter (secretsdump's exact format
  string), the `NL$IterationCount` registry-override rule, and an `NL_RECORD` field parser.
  Compute/parse-only, offline. Exposed as `dcc2-hash <username> <password> [iterations=10240]`.
  **Validation:** known-answer tests against the canonical public hashcat mode-2100 vector
  (`tom`/`hashcat` → `e4e938d12fe5974dc42a90120bd9c90f`) plus impacket-MD4/hashlib-PBKDF2 lab
  vectors (default 10240 and 1024 iterations) and an impacket-packed `NL_RECORD` blob; the
  lower-cased-salt / case-preserving-display behaviour is covered. NL_RECORD *body* decrypt (the
  LSA `NL$KM` key) is deliberately out of scope — compute + format is the ported capability.
  479 tests pass.

- **2026-12-26 — DPAPI Vault (`DpapiVault` + `dpapi-vpol` / `dpapi-vcrd`).**
  Ported impacket `dpapi.py` Vault parsing/decryption (decrypt/parse-only, offline). `DecryptVpol`
  parses a `VAULT_VPOL` policy, decrypts its embedded DPAPI_BLOB with a 64-byte master key (reuses
  `DpapiBlob`), and parses `VAULT_VPOL_KEYS` + `BCRYPT_KEY_WRAP`/`BCRYPT_KEY_DATA_BLOB_HEADER` (both
  the small KDBM and modern KSSM forms) to recover the AES-128 and AES-256 vault keys. `ParseVcrd` +
  `DecryptAttribute` parse a `VAULT_VCRD` credential-resource file and AES-CBC-decrypt its attributes
  with those keys (attribute IV or zero IV, no PKCS7 unpad — byte-identical to impacket's
  `cipher.decrypt(attribute['Data'])`). Exposed as `dpapi-vpol <vpol-file> <masterkey-hex>` and
  `dpapi-vcrd <vcrd-file> <aes128-hex> <aes256-hex>`. **Validation:** known-answer tests on
  VAULT_VPOL/VAULT_VCRD artifacts synthesized with impacket 0.13.1's own primitives and confirmed to
  decrypt via both the impacket API and the stock `dpapi.py vault` CLI to the same vault keys and
  cleartext; the C# port reproduces them byte-for-byte. 487 tests pass.

- **2026-12-26 — DPAPI CREDHIST (`DpapiCredhist` + `dpapi-credhist`).**
  Ported impacket `dpapi.CREDHIST_FILE` + `dpapi.CREDHIST_ENTRY` (the `credhist` mode). A CREDHIST
  file records the chain of a user's previous credentials; `Parse` walks the length-trailered entry
  records (newest first), and `DecryptEntry`/`DecryptChain`/`DecryptWithPassword` recover each prior
  SHA1/NTLM hash — decrypt entry 0 with a key derived from the current password, then chain to older
  entries via `DpapiCrypto.DeriveKeysFromUserkey` off each recovered hash. Reuses
  `DpapiCrypto.DeriveKeysFromUser`/`MsKdf`; 3DES-CBC and AES-256-CBC; `CALG_HMAC` uses the SHA1 prf
  per `CREDHIST_ENTRY.decrypt`; CREDHIST entries carry no HMAC tag, so a decrypt is validated (as in
  impacket) by requiring the plaintext tail past the hashes to be all-zero. Exposed as
  `dpapi-credhist <credhist-file> [sid password]`. **Validation:** known-answer tests building single-
  and two-entry CREDHIST files with impacket's own classes + key derivation, confirmed to parse +
  chain-decrypt through stock impacket 0.13.1; the C# port reproduces every field, the recovered
  hashes and the canonical SID. 494 tests pass.

- **2026-12-26 — DPAPI *system* (machine) masterkey decryption (`DpapiSystemMasterkey` + `dpapi-systemmasterkey`).**
  Ported impacket `dpapi.py` / `examples/dpapi.py` MASTERKEY no-SID path: given a system (machine)
  masterkey file and one of the 20-byte keys from the `DPAPI_SYSTEM` LSA secret (recovered via
  `lsa-secret-decrypt`/`dpapi-system`), decrypt it to the 64-byte master key. The DPAPI_SYSTEM key is
  used directly as the pre-key (no SID+password derivation), so the class is orchestration over
  `DpapiCrypto.ExtractMasterKeyBlob` + `DecryptMasterKey`; `DecryptWithSystemKeys` mirrors impacket's
  user-then-machine try order. Decrypt-only, offline. Exposed as
  `dpapi-systemmasterkey <masterkey-file> <machine-or-user-key-hex>`. **Validation:** a crafted
  CALG_HMAC/CALG_AES_256 system masterkey file built with impacket's own primitives and confirmed to
  decrypt under stock impacket 0.13.1 `MasterKey.decrypt(machineKey)` to a known 64-byte master key;
  the C# port reproduces it byte-for-byte (5 facts). 499 tests pass.

- **2026-12-26 — MIT keytab read/write (`Keytab` + `keytab-list`).**
  Ported impacket `krb5.keytab` (MIT keytab v2, magic `0x0502`): `Keytab` / `KeytabEntry` /
  `KeytabPrincipal` / `KeyBlock` / `KeytabCountedOctetString` — big-endian, with the signed-size
  per-entry "hole" convention (negative size = deleted slot), 16-bit counted octet strings, and the
  optional trailing `uint32` kvno. Reads into typed fields (principal + realm + name-type, timestamp,
  enctype KeyBlock, kvno) and re-serializes byte-for-byte, interoperating with the MIT/impacket `-k`
  keytab toolchain. Lives in the Krb5 project beside `CCache.cs`. Parse/serialize-only. Exposed as
  `keytab-list <keytab-file>`. **Validation:** a known-answer test on a keytab built by stock impacket
  0.13.1's own classes (AES256 + RC4 entries for `host/lab.example$@LAB.LOCAL`); the C# port parses
  every field and re-serializes to identical bytes. 502 tests pass.

- **2026-12-26 — DPAPI domain backup-key handling (`DpapiBackupKey` + `dpapi-backupkey`).**
  Ported impacket `dpapi.py` backupkeys path: parses `PREFERRED_BACKUP_KEY` (v2 RSA) /
  `P_BACKUP_KEY` (v1 legacy) / `PVK_FILE_HDR` / `PRIVATE_KEY_BLOB` / `DPAPI_DOMAIN_RSA_MASTER_KEY`
  (the `G$BCKUPKEY_*` LSA secret a DC stores), emits a byte-identical standard `.pvk`, imports the
  recovered domain RSA private key (impacket `privatekeyblob_to_pkcs1` equivalent via
  `RSAParameters`), and PKCS#1-v1.5 decrypts a domain-protected masterkey's DomainKey `SecretData`
  to the 64-byte masterkey (the impacket `MasterKey` domain-backup branch). New `dpapi-backupkey`
  command. Decrypt/parse-only, offline. **Validation:** KAT against stock impacket 0.13.1 — all four
  structures, the `.pvk` bytes, the recovered RSA fields, and the domain-masterkey decrypt (crafted
  `DPAPI_DOMAIN_RSA_MASTER_KEY` → known masterkey) verified byte-for-byte offline (8 facts). 510
  tests pass.

- **2026-12-26 — DPAPI-NG (LAPS v2 / gMSA) offline decryption (`DpapiNg` + `dpapi-ng`).**
  Ported impacket `dpapi_ng.py`: parsers for `KeyIdentifier`, `GroupKeyEnvelope` (gkdi) and the
  CMS/`ContentInfo`→`EnvelopedData`-wrapped `EncryptedPasswordBlob`; SP800-108-CTR-HMAC-SHA512 KDF,
  `compute_l2_key` + `compute_kek` (the non-public-key `-root-key` offline path), RFC 3394 AES key
  unwrap (`aes_unwrap`), and AES-256-GCM `decrypt_plaintext`. This is the scheme behind Windows LAPS
  v2 `msLAPS-EncryptedPassword` and gMSA managed passwords. Out of scope (documented): the ECDH/FFC-DH
  key-agreement path — a public-key `KeyIdentifier` throws `NotSupportedException`; the KDS root key is
  taken as input, exactly as impacket's offline `-root-key` mode. New `dpapi-ng <blob-file>
  <rootkey-hex>` command. **Validation:** the DPAPI-NG blob was synthesized with impacket's own
  `dpapi_ng`/`gkdi` primitives and verified to decrypt back to a known LAPS-JSON cleartext through
  stock impacket 0.13.1 `compute_kek`/`unwrap_cek`/`decrypt_plaintext`; KAT'd against impacket are the
  SP800-108 KEK derivation, RFC 3394 unwrap, AES-256-GCM unwrap, and both high-level entry points
  end-to-end (11 facts, structure parsers validated structurally from the same artifact). 521 tests
  pass.

- **2026-12-26 — NetNTLMv1 response compute + `$NETNTLMv1$` formatter (`NetNtlmv1` + `ntlmv1-hash`).**
  Ported impacket `ntlm.computeResponseNTLMv1` / `get_ntlmv1_response` (the `ntlmssp_DES_encrypt`
  three-block DES over the 21-byte key schedule) + the `smbserver.outputToJohnFormat` NetNTLMv1 line
  (hashcat mode 5500), covering both the plain NTLMv1 path and the NTLMv1-with-ESS (NTLM2 session
  response) path. Compute/format-only, offline, takes an NT hash (pass-the-hash), sends nothing. A
  small public single-DES-ECB helper (`NetNtlmv1Des`) exposes the primitive `NtlmCrypto` keeps private
  and reuses its `ExpandDesKey`. New `ntlmv1-hash` command. **Validation:** KAT against stock impacket
  0.13.1 — response bytes and the exact hashcat line reproduced for both the plain and ESS paths (5
  facts). 526 tests pass.

- **2026-12-26 — UnPAC-the-hash (`PacCredential` + `unpac-hash`).**
  Ported impacket `krb5/pac.py` credential structures: `PAC_CREDENTIAL_INFO` (§2.6.1),
  `PAC_CREDENTIAL_DATA` (§2.6.2), `SECPKG_SUPPLEMENTAL_CRED` (§2.6.3) and
  `NTLM_SUPPLEMENTAL_CREDENTIAL` (§2.6.4). Decrypts `PAC_CREDENTIAL_INFO.SerializedData` with the
  AS-REP/TGT reply key at Kerberos key usage **KERB_NON_KERB_SALT = 16** (reusing `Krb5Cipher`),
  hand-decodes the NDR `PAC_CREDENTIAL_DATA`, and recovers the account LM/NT hashes — the pivot from a
  PKINIT/certificate TGT to NTLM that the SOC inspects PAC_CREDENTIAL_INFO to catch. Decrypt-only,
  offline. New `unpac-hash <pac-credential-info-hex> <key-hex> [etype=18]` command. **Validation:**
  KAT against stock impacket 0.13.1 — PAC_CREDENTIAL_INFO buffers built and encrypted by impacket at
  key usage 16 for etypes 18/23/17, each decrypting in C# to the exact known NT hash (5 facts). 531
  tests pass.

- **2026-12-26 — Cached-credential NL$KM decrypt (`CachedCredentialDecrypt` + `dcc2-decrypt`).**
  Ported secretsdump's `dumpCachedHashes` / `__decryptHash` NL$KM path: given the decrypted NL$KM
  LSA secret and an encrypted `NL_RECORD` (`SECURITY\Cache\NL$n`), decrypt the record and recover the
  DCC2/mscash2 verifier, username, NetBIOS domain, DNS domain and the `$DCC2$` hashcat (mode 2100)
  line. Modern (Vista+) = AES-128-CBC keyed by NL$KM[16:32] with the record's IV; legacy =
  RC4(HMAC-MD5(NL$KM, IV)) — the caller picks the scheme (a hive property, not in the record), as
  secretsdump's `__vistaStyle` does. Reuses `CachedCredential.ParseNlRecord`/`Format` and
  `SamLocalCrypto.DecryptAesCbc`; this completes the offline cached-creds path (the existing
  `CachedCredential` only *computed* a DCC2 forward from a password). Decrypt-only, offline. New
  `dcc2-decrypt <nlkm-hex> <nl-record-hex> [iterations] [legacy]` command. **Validation:** KAT for
  both AES and RC4 paths against `NL_RECORD` blobs synthesized by stock impacket 0.13.1 (impacket's
  own `NL_RECORD` + `encryptAES`/`RC4(HMAC-MD5)`, round-tripped through impacket's own decrypt before
  baking), recovering the canonical hashcat verifier and all name fields (4 facts). 535 tests pass.

- **2026-12-26 — MS-SCMR svcctl *write* request builders (`SvcctlWrite` + `svccreate-demo`).**
  Ported the request side of impacket `scmr.hRCreateServiceW` (opnum 12), `hRStartServiceW`
  (opnum 19) and `hRDeleteService` (opnum 2) — the services.py / psexec service-install path.
  New `SvcctlWrite` static class building the NDR request bodies with `NdrWriter`, mirroring
  impacket's field population and defaults (SERVICE_ALL_ACCESS / WIN32_OWN_PROCESS / AUTO_START /
  ERROR_IGNORE). Builders only (a caller drives them with the existing live `Svcctl` SCM handle);
  the new `svccreate-demo` command prints the three request bodies offline. **Validation:** 5 KAT
  facts assert byte-for-byte equality vs stock impacket 0.13.1 `.getData()` — CreateServiceW,
  DeleteService, StartServiceW (no args), StartServiceW (one arg), and a referent-position fact;
  the one randomized referent id is forced to this repo's sequential `NdrWriter` value (the
  documented, protocol-irrelevant divergence), every other byte is impacket's verbatim. 540 tests pass.

- **2026-12-26 — MS-TSCH task-enumeration (read/recon) request builders (`TschEnum` + `rpc-schtasks-list`).**
  Ported the request side of impacket `tsch.hSchRpcEnumFolders` (opnum 6), `hSchRpcEnumTasks` (opnum 7)
  and `hSchRpcRetrieveTask` (opnum 2) — the scheduled-task enumeration path, the read cousin of the
  existing atexec. New `TschEnum` static class builds each request body with `NdrWriter`; opnums read
  verbatim from impacket's struct `opnum` attributes. The `lpcwszLanguagesBuffer='\x00'` default is
  marshalled verbatim (not via `checkNullString`, so no extra NUL). New `rpc-schtasks-list` command
  drives a live enum over `\atsvc` and hex-dumps the raw replies (response PTASK_NAMES_ARRAY structs
  not yet ported); Windows-only on the wire (Samba does not implement MS-TSCH). **Validation:** 6 KAT
  facts (`TschEnumTests`) bake stock impacket 0.13.1 `.getData()` hex for paths "\\" and
  "\\DotNetPacketLab" — root cases byte-identical, lab-path + RetrieveTask cases byte-identical modulo
  the repo-wide documented NDR pad divergence (zero-fill vs impacket's 0xAB/0xBF heap fill). 546 tests pass.

- **2026-12-26 — TDS windows-auth / integrated NTLM login (`TdsNtlmLogin` + `mssql-winlogin`).**
  Ported the `useWindowsAuth=True` branch of impacket `tds.MSSQL.login`. New `TdsNtlmLogin` builds the
  LOGIN7 for the integrated path (INTEGRATED_SECURITY_ON, empty UserName/Password, SSPI = NTLMSSP
  NEGOTIATE/Type 1), extracts the NTLMSSP CHALLENGE/Type 2 from the server's `TDS_SSPI_TOKEN` (0xED)
  reply, and frames the `TDS_SSPI` AUTHENTICATE/Type 3 body. LOGIN7 framing is delegated to the existing
  `TdsLogin7` (TDS 7.4, stable ClientId — the documented realism divergences); the NTLMSSP tokens come
  from `NtlmClient` (MSSQLSvc SPN) at the call site, so the TDS layer keeps no assembly dependency on
  NTLM (mirrors how impacket's `login()` orchestrates `ntlm.getNTLMSSPType1/Type3`). New `mssql-winlogin`
  command drives the full three-leg exchange; cleartext path (TLS login SQL-target-pending). **Validation:**
  6 KAT facts — windows-auth LOGIN7 byte-identical to stock impacket 0.13.1 `tds.TDS_LOGIN.getData()`
  with a pinned deterministic Type 1; INTEGRATED_SECURITY_ON set with zero-length user/pass offset-table
  entries; `TDS_SSPI_TOKEN` header stripped on challenge extraction; and (with `NtlmClient`) a valid
  NTLMSSP AUTHENTICATE emitted. 552 tests pass.

- **2026-12-26 — MS-RPRN PrinterBug coercion request builders (`Rprn` + `printerbug`).**
  Ported the request side of impacket `rprn.hRpcOpenPrinter` (opnum 1), `hRpcOpenPrinterEx`
  (opnum 69, level-1 SPLCLIENT_CONTAINER with NDR-deferred embedded string pointees) and
  `hRpcRemoteFindFirstPrinterChangeNotificationEx` (opnum 65 — the coercion trigger: `pszLocalMachine`
  is the attacker-chosen UNC callback the target spooler authenticates outbound to, plus the
  `RPC_V2_NOTIFY_OPTIONS`/`..._TYPE` pOptions path, impacket's one-type-per-call `pTypes` model).
  New `Rprn` static class (MS-RPRN UUID + PRINTER_CHANGE_* consts + builders); lab/owner-authorised
  detection-research primitive in the same class as the in-tree ntlmrelayx servers it feeds. Request
  builders only; new `printerbug <target> <listener-unc>` command hex-dumps both requests with a clear
  coercion banner (no evasion, observable). **Validation:** 5 KAT facts (`RprnTests`) — opnums/flags,
  and OpenPrinter / OpenPrinterEx / RFFPCNEx (NULL pOptions) / RFFPCNEx (populated RPC_V2_NOTIFY_OPTIONS)
  byte-identical to stock impacket 0.13.1 `.getData()`, with impacket's per-run-random referent ids
  forced to this repo's sequential NdrWriter values and impacket's poison-byte alignment pad zeroed
  (both documented, both lossless w.r.t. the wire structure). 557 tests pass.

- **2026-12-26 — MS-PAR async-spooler coercion request builders (`Par` + `par-coerce`).**
  Ported the async-spooler (SpoolSample / async-PrinterBug) coercion path: `par.hRpcAsyncOpenPrinter`
  (opnum 0) plus the `RemoteFindFirstPrinterChangeNotificationEx` trigger (opnum 65). impacket 0.13.1
  ships the Ex struct only in `rprn`, so that struct is the byte oracle for the trigger body; `par.py`
  mirrors its `RPC_V2_NOTIFY_OPTIONS` structures and the NDR request body is identical over either
  interface (MS-PAR UUID `76F03F96-CDFD-44FC-A22C-64950A001209` v1.0, reached over ncacn_ip_tcp via the
  endpoint mapper or `\pipe\spoolss`). New `Par` static class (request builders only); new `par-coerce`
  command hex-dumps both bodies with an explicit lab/owner-authorised banner (no live traffic emitted).
  **Validation:** 6 KAT facts (`ParTests`) vs stock impacket 0.13.1 `.getData()` — the FFPCN trigger
  body byte-identical (no interior pad); AsyncOpenPrinter byte-identical except the repo-wide zero-filled
  NDR pad (impacket 0xBF/0xAB); referent ids forced to the sequential NdrWriter values; interface
  UUID/version + opnums 0/65 + SERVER_READ default + PRINTER_CHANGE_ADD_JOB asserted. 563 tests pass.

- **2026-12-26 — MS-BKRP BackuprKey request builder (`Bkrp` + `bkrp-retrieve-demo`).**
  Ported the request side of impacket `bkrp.py` `BackuprKey` (opnum 0) / `hBackuprKey` — the live
  domain-backup-key RETRIEVE used by `dpapi.py backupkeys`, i.e. the on-the-wire counterpart to the
  offline `DpapiBackupKey` parser/decrypt already in-tree. Interface UUID
  `3dde7c30-165d-11d1-ab8f-00805f14db40` v1.0 over `\PIPE\protected_storage` (or ept_map/ncacn_ip_tcp),
  plus the four action GUIDs (RETRIEVE / BACKUP / RESTORE / RESTORE_WIN2K). New `Bkrp` static class
  (request builder + a RETRIEVE convenience); new offline `bkrp-retrieve-demo` command hex-dumps the
  RETRIEVE request body (feeds `dpapi-backupkey`). **Validation:** 5 KAT facts (`BkrpTests`) vs stock
  impacket 0.13.1 `.getData()` — RETRIEVE-empty request byte-identical (28 bytes); convenience ==
  explicit call; non-empty `pDataIn` differs only in the repo-wide zero-filled NDR pad (impacket 0xBF);
  interface UUID + version + opnum 0; the four action-GUID byte values asserted. 568 tests pass.

- **2026-12-26 — MS-TSTS session-enumeration recon request builders (`Tsts` + `rpc-sessions-ts`).**
  Ported the qwinsta "who is logged on over RDP" slice of impacket `tsts.py` — request-side builders
  across two interfaces, both over `\pipe\LSM_API_service`: TermSrvEnumeration
  (UUID `88143fd0-c28d-4b2b-8fef-8d882f6a9390` v1.0) RpcOpenEnum (opnum 0), RpcGetEnumResult (opnum 5),
  RpcCloseEnum (opnum 1); TermSrvSession (UUID `484809d6-4239-471b-b5bc-61df8c23ac48` v1.0)
  RpcGetLoggedOnCount (opnum 15), RpcGetSessionInformationEx (opnum 17). Opnums read verbatim from each
  NDRCALL's `opnum`. New `Tsts` static class (request-side only; response structs not yet ported); new
  `rpc-sessions-ts` command drives the counts + session-list cursor over IPC$ and hex-dumps the replies
  (Windows-only — Samba does not serve LSM_API_service — with a graceful fallback). **Validation:**
  9 KAT facts (`TstsTests`) vs stock impacket 0.13.1 `.getData()` — both `handle_t` and
  `ENUM_HANDLE`/`context_handle` marshal as 20-byte NDR blobs (20 zero bytes when null), so every body
  is byte-identical with **no** heap-pad divergence; verified OpenEnum/GetLoggedOnCount = 20 zero bytes,
  GetEnumResult null-handle L1 + sample-handle L2, CloseEnum (null + sample), GetSessionInformationEx
  sid=1/sid=2 L1, and the two interface UUID/version/pipe identities. 577 tests pass.

- **2026-12-26 — MS-EVEN legacy Event Log read/recon request builders (`Even` + `rpc-eventlog`).**
  Ported the request side of impacket `even.py` — `hElfrOpenELW` (opnum 7), `hElfrOpenBELW` (9),
  `hElfrNumberOfRecords` (4), `hElfrOldestRecordNumber` (5), `hElfrReadELW` (10). Interface UUID
  `82273FDC-E32A-18C3-3F78-827929DC23EA` v0.0 over `\eventlog` (Windows-only — Samba does not implement
  MS-EVEN). OpenELW/OpenBELW use the no-NUL counted `RPC_UNICODE_STRING` buffer; ReadELW defaults to
  SEEK|FORWARDS (0x6), offset 0, MAX_BATCH_BUFF (0x7FFFF). New `Even` static class (request-side only;
  the clear/backup/report write opnums deliberately not ported); new `rpc-eventlog` command walks
  OpenELW -> NumberOfRecords -> OldestRecord -> ReadELW over IPC$ and hex-dumps replies (fixed response
  layouts lifted inline with ByteReader). **Validation:** 7 KAT facts (`EvenTests`) vs stock impacket
  0.13.1 `.getData()` — byte-identical for OpenELW ("Security"), OpenELW + RegModuleName ("System"),
  OpenBELW ("C:\bkup.evt", 0xBF poison pad -> repo 0x00), and the three handle stubs, plus the
  UUID/version/opnum/const checks; buffer ReferentIDs forced to the repo's sequential NdrWriter values
  (0x00020000, 0x00020004), each documented. 584 tests pass.

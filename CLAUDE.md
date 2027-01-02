# CLAUDE.md — DotNetPacket

Guidance for Claude (and humans) working in this repository. Read this before
making changes.

## What this project is

**DotNetPacket** is a .NET 8 port of [impacket](https://github.com/fortra/impacket)
— its protocol structures, client implementations, and `examples/` scripts —
built so that a **Security Operations Center (SOC)** can study the *behavior* of
these protocols on the wire from a non-Python runtime.

### Why port it to .NET

The SOC that owns this repo currently detects impacket largely by **fingerprinting
Python/impacket-specific artifacts over the wire** (field orderings, default
values, timing, string quirks). Fingerprints are brittle: a reimplementation in
another language produces the same *protocol* but different *fingerprints*. By
reimplementing impacket's protocol behavior in .NET and running it in a closed
lab, the team can:

- Capture and diff the wire traffic of the .NET port against stock impacket, so
  detections key on **protocol behavior** rather than runtime-specific strings.
- Build and validate **behavioral** detections (sequences, state machines, RPC
  call patterns) that survive a tool being rewritten in another language.
- Generate labelled traffic for tuning SIEM/EDR rules without relying only on
  event logs and signatures.

### Scope and intended use — read this

This code is for **authorized, closed-lab use by the SOC that owns it**:
defensive research, detection engineering, and behavior analysis against systems
the team is explicitly authorized to test. It is not for use against systems
without authorization.

Practical consequences for how we build it:

- **Lab-first.** Examples target lab hosts and print/observe wire bytes. Default
  to behavior that is observable and inspectable (hex dumps, pcaps, verbose
  logging) rather than silent operation.
- **No evasion features.** The goal is to make this traffic *easier* to study and
  detect, not harder. Do not add obfuscation, anti-analysis, traffic shaping to
  dodge sensors, or anything whose only purpose is to defeat detection. If a
  behavior exists in impacket and is relevant to detection, port it faithfully
  and document it — but do not invent new evasion on top.
- **Faithful, documented ports.** Each ported piece should cite the impacket
  source it came from (module + class) so traffic diffs are explainable.
- **Realism is a hard requirement.** Traffic must look like a legitimate modern
  Windows/.NET client (e.g. SMB2/3, not SMB1; real capability sets and negotiate
  contexts), not like a tool or a minimal demo. Read **`docs/REALISM.md`** before
  porting anything that goes on the wire.
- If a requested change would turn this from a detection-research tool into
  something whose main value is attacking un-authorized targets, stop and raise
  it with the repo owner rather than implementing it.

## Repository layout

```
DotNetPacket.sln
Directory.Build.props              # shared TFM / lang / nullable settings
src/
  DotNetPacket.Core/                  # FOUNDATION: binary (de)serialization engine
    ByteOrder.cs                   #   endianness enum
    Buffers/ByteReader.cs          #   cursor-based reader (LE/BE, strings, blobs)
    Buffers/ByteWriter.cs          #   growable writer (LE/BE, strings, blobs)
    Structure/FieldKind.cs         #   wire field kinds (mirrors impacket formats)
    Structure/FieldAttribute.cs    #   declarative field metadata
    Structure/NetStructure.cs      #   base class: declarative pack/unpack + override hook
    Hex.cs                         #   hex-dump helper for lab output
    Diagnostics/PacketTrace.cs     #   opt-in wire trace sink every transport writes to (-verbose/-debug); stderr only, no wire change
    Net/ProxyEndpoint.cs           #   parse a proxy URL (socks5/4a/4 + http CONNECT, optional auth)
    Net/ProxyConnector.cs          #   the one TCP connect chokepoint: direct or via SOCKS/HTTP proxy (-proxy; Proxynator-compatible)
  DotNetPacket.Transport/             # sockets: SMB Direct TCP / NetBIOS framing
    DirectTcpTransport.cs          #   4-byte length-framed messages over TCP (connects via ProxyConnector)
  DotNetPacket.Protocols.Smb/         # SMB1 (legacy) + SMB2/3 (realistic transport)
    SmbHeader.cs                   #   SMBv1 header  (impacket smb.SMB.SMBHeader)
    Smb1NegotiateProbe.cs          #   SMBv1-enabled probe (DumpNTLMInfo IsSmb1Enabled; the one deliberate SMB1 use)
    NetBiosSessionHeader.cs        #   NBSS header   (big-endian example)
    Smb2/Smb2Constants.cs          #   SMB2 commands, dialects, caps, context types
    Smb2/Smb2Header.cs             #   SMB2 64-byte header (declarative)
    Smb2/Smb2NegotiateRequest.cs   #   SMB2 NEGOTIATE + 3.1.1 contexts (realistic) — ENCRYPTION context offers the Windows four-cipher list AES-128-GCM/CCM + AES-256-GCM/CCM (impacket offers one AES-128-CCM; see WIRE_DIFF)
    Smb2/Smb2ClientIdentity.cs     #   stable per-machine ClientGuid (realistic; impacket randomizes) + -client-guid override
    Smb2/Smb2NegotiateResponse.cs  #   SMB2 NEGOTIATE response parser
    Smb2/Smb2SessionSetup.cs       #   SMB2 SESSION_SETUP request/response
    Smb2/Smb2TreeConnect.cs        #   SMB2 TREE_CONNECT request/response
    Smb2/Smb2Create.cs             #   SMB2 CREATE request/response (open a file) + create contexts (RqLs lease + MxAc/QFid, DH2Q opt-in; realistic, impacket sends none)
    Smb2/Smb2ReadClose.cs          #   SMB2 READ + CLOSE request/response
    Smb2/Smb2QueryDirectory.cs     #   SMB2 QUERY_DIRECTORY (dir listing) — defaults to FileIdBothDirectoryInformation (0x25) like Windows (impacket never uses 0x25); class-aware parser (0x01/0x03/0x25)
    Smb2/Smb2QueryInfo.cs          #   SMB2 QUERY_INFO (file / filesystem metadata)
    Smb2/Smb2Write.cs              #   SMB2 WRITE request/response
    Smb2/Smb2SetInfo.cs            #   SMB2 SET_INFO + FILE_BASIC_INFORMATION (attrib) + FILE_RENAME_INFORMATION (smbclient rename)
    Smb2/Smb2Ioctl.cs              #   SMB2 IOCTL + FSCTL codes (pipe transceive)
    Smb2/Smb2Flags.cs              #   header/session/share flag + enum coverage
    Smb2/Smb2CreateConstants.cs    #   access mask, disposition, options, file attributes
    Smb2/Smb2Crypto.cs             #   preauth integrity, SP800-108 KDF, AES-CMAC + AES-GMAC signing (server-selected), cipher-key derivation
    Smb2/Smb2Transform.cs          #   SMB3 TRANSFORM_HEADER: AES-128/256-CCM/GCM message encryption (encrypt=required shares)
    Smb2/Smb2Client.cs             #   full session: NEGOTIATE..SESSION_SETUP..TREE_CONNECT..READ/WRITE/IOCTL (+ credit model: multi-credit charge + ramping window) (+ relay-client token methods) (+ smbclient write path: WriteFile/MakeDirectory/RemoveDirectory/Rename/DeleteFile) (+ SessionKey: the SMB3 ApplicationKey higher layers encrypt with, e.g. SAMR password buffers)
    Smb2/Smb2RelayServer.cs        #   ntlmrelayx SMB->SMB relay server + IRelayTarget (lab, owner-authorised)
  DotNetPacket.Protocols.Dcerpc/      # DCERPC (MS-RPCE) over SMB named pipes
    DcerpcConstants.cs             #   PDU types, flags, NDR syntax, well-known interfaces
    DcerpcHeader.cs                #   16-byte common PDU header
    DcerpcBind.cs / DcerpcBindAck.cs #  BIND / BIND_ACK (+ optional NTLMSSP auth trailer); every bind (plain + NTLM/Kerberos sealed, + Kerberos ALTER_CONTEXT) offers NDR v2 + BTFN contexts (impacket offers one); NDR64 intentionally omitted (no stub encoder; Windows rejects NDR v2 when NDR64 is co-offered)
    DcerpcAuth3.cs                 #   AUTH3 PDU (third leg of an authenticated bind)
    DcerpcSecTrailer.cs            #   8-byte auth verifier header (sec_trailer)
    DcerpcRequest.cs               #   REQUEST / RESPONSE / FAULT PDUs (+ sign/seal path)
    Ndr/NdrWriter.cs / NdrReader.cs #  NDR marshalling (alignment, referents, handles, strings)
    Srvsvc.cs                      #   srvsvc NetrShareEnum (levels 1 + 2 with share paths + 502 with share SD/ACL) + NetrSessionEnum (session recon) + NetrServerGetInfo (levels 100 + 101 + 102) + NetrRemoteTOD (server clock / Kerberos skew)
    Wkssvc.cs                      #   wkssvc NetrWkstaGetInfo (host/OS recon) + NetrWkstaUserEnum (logged-on users; netview/enum4linux)
    Lsarpc.cs                      #   lsarpc policy open + account/primary domain + SID + DNS/forest info + audit policy (PolicyAuditEventsInformation) + LSA server role (PolicyLsaServerRoleInformation) + privilege enumeration + name<->LUID lookup + privilege display name + per-SID account rights + accounts-with-right (reverse) + GetUserName (LSA whoami)
    Lsat.cs                        #   lsat LsarLookupSids/LsarLookupSids2 (SID->name) + LsarLookupNames/LsarLookupNames2/LsarLookupNames3 (name->SID)
    Samr.cs                        #   samr connect (SamrConnect5 like Windows, legacy fallback) + enum (users/groups/aliases)/lookup (domain + name<->RID)/open (domain/user/alias) + QueryInfo (user general + level-21 all) + domain info (general + password/lockout policy) + display info users+groups (samrdump) + GetGroupsForUser + alias members + CreateUser2/DeleteUser (addcomputer, lab) + UnicodeChangePasswordUser2 (changepasswd) + GetUserDomainPasswordInformation (per-user password policy) + SetInformationUser2 UserInternal4InformationNew (admin password RESET; net rpc password/smbpasswd, SMB3-ApplicationKey-encrypted buffer) + ChangePasswordUser (opnum 38, changepasswd hash path / pass-the-hash change; byte-faithful to impacket, Samba returns NOT_IMPLEMENTED like stock impacket — success path Windows-pending)
    Svcctl.cs                      #   svcctl SCM: service enumeration + per-service config + config2 description (QueryServiceConfig2W) + live status (services.py) + control (psexec, lab-only)
    SvcctlWrite.cs                 #   svcctl service-write request builders: RCreateServiceW/RStartServiceW/RDeleteService NDR bodies (services.py/psexec install path; byte-faithful to impacket scmr hR* request structs)
    SmbExecCommand.cs              #   smbexec: service binPath builder — same behaviour as impacket, deliberately divergent string tokens (see WIRE_DIFF)
    Winreg.cs                      #   winreg remote registry (MS-RRP): OpenHKLM/GetVersion/OpenKey/QueryValue/EnumValue/EnumKey/QueryInfoKey (key metadata)/Close + write/save: CreateKey/SetValue/DeleteKey/DeleteValue/SaveKey (reg.py; SaveKey = secretsdump hive-grab)
    Tsch.cs                        #   Task Scheduler (MS-TSCH) SchRpcRegisterTask/Run/Delete/GetLastRunInfo + atexec task XML (same behaviour as impacket, deliberately divergent IOC constants; see WIRE_DIFF) (Windows-only)
    TschEnum.cs                    #   Task Scheduler (MS-TSCH) read/recon request builders: SchRpcEnumFolders (opnum 6) + SchRpcEnumTasks (7) + SchRpcRetrieveTask (2) — scheduled-task enumeration (the read cousin of atexec); request-side only, faithful to impacket (Windows-only)
    Tsts.cs                        #   MS-TSTS (Terminal Services runtime) session-enumeration recon request builders: TermSrvEnumeration RpcOpenEnum/RpcGetEnumResult/RpcCloseEnum (opnum 0/5/1) + TermSrvSession RpcGetLoggedOnCount/RpcGetSessionInformationEx (opnum 15/17) — the qwinsta "who is logged on over RDP" path over \pipe\LSM_API_service; request-side only, faithful to impacket tsts.py (Windows-only)
    Even.cs                        #   MS-EVEN legacy remote Event Log read/recon request builders: ElfrOpenELW (opnum 7) + ElfrOpenBELW (9) + ElfrNumberOfRecords (4) + ElfrOldestRecord (5) + ElfrReadELW (10, SEEK|FORWARDS, MAX_BATCH_BUFF) — faithful to impacket even.py; request-side only, lab recon (Windows-only)
    Rprn.cs                        #   MS-RPRN (Print System Remote Protocol) PrinterBug coercion request builders: hRpcOpenPrinter (opnum 1) + hRpcOpenPrinterEx (69) + hRpcRemoteFindFirstPrinterChangeNotificationEx (65, the coercion trigger; pszLocalMachine UNC callback, RPC_V2_NOTIFY_OPTIONS) — faithful to impacket; lab/owner-authorised, request-side only
    Par.cs                         #   MS-PAR async spooler (Print System Async Remote Protocol): RpcAsyncOpenPrinter (opnum 0) + RemoteFindFirstPrinterChangeNotificationEx (opnum 65) coercion request builders — SpoolSample/async-PrinterBug trigger; request-side only, faithful to impacket par.py/rprn.py (lab, owner-authorised)
    Nrpc.cs                        #   netlogon (MS-NRPC) DsrGetDcNameEx (opnum 27) + DsrGetDcNameEx2 (opnum 34, account-aware) DC-locator (nltest-style domain recon)
    Mgmt.cs                        #   rpc_mgmt inq_if_ids (rpcdump: enumerate registered interfaces)
    Epm.cs                         #   endpoint mapper ept_map (resolve an interface to its TCP port)
    Drsuapi.cs                     #   DRSUAPI (MS-DRSR): DRSBind/DRSDomainControllerInfo/DRSCrackNames/DRSGetNCChanges (EXOP_REPL_OBJ) — DCSync replication (secretsdump)
    DrsCrypto.cs                   #   DCSync secret decryption: ENCRYPTED_PAYLOAD (MD5+RC4+CRC32) + per-RID DES (MS-SAMR); decrypt-only, lab-first
    SamLocalCrypto.cs              #   secretsdump LOCAL SAM-hive hash decryption (offline): syskey descramble + hashedBootKey (RC4 rev-1 / AES rev-2) + NT-hash decrypt (legacy RC4 + AES-CBC) -> per-RID DES (reuses DrsCrypto); decrypt-only
    DpapiCrypto.cs                 #   DPAPI user-masterkey decryption (offline; impacket dpapi.py): deriveKeysFromUser/Userkey (SHA1/MD4/Protected pre-keys) + MS custom XOR-chaining KDF + MasterKey decrypt (AES-256/3DES-CBC + HMAC verify) -> 64-byte master key; decrypt-only
    DpapiBlob.cs                   #   DPAPI blob decryption (offline; impacket dpapi.DPAPI_BLOB): parse + decrypt a DPAPI_BLOB with a master key (+ optional entropy) -> cleartext (AES-256+SHA-512 scheme; sign verify); decrypt-only
    DpapiCredential.cs             #   DPAPI Credential Manager file parse (offline; impacket dpapi.CredentialFile + CREDENTIAL_BLOB): unwrap the inner DPAPI_BLOB -> decrypt -> target/username/description/secret; parse-only
    DpapiVault.cs                  #   DPAPI Vault parse+decrypt (offline; impacket dpapi.py vpol/vcrd): VAULT_VPOL + VAULT_VPOL_KEYS (recover AES-128/256 vault keys via the embedded DPAPI_BLOB) + VAULT_VCRD + VAULT_ATTRIBUTE (AES-CBC attribute decrypt with those keys); decrypt/parse-only
    DpapiCredhist.cs               #   DPAPI CREDHIST parse + chain decrypt (offline; impacket dpapi.CREDHIST_FILE + CREDHIST_ENTRY): walk the previous-credential chain, decrypt each entry (3DES/AES-256-CBC + MS XOR-KDF, CALG_HMAC->SHA1) -> prior SHA1/NTLM hashes; decrypt-only
    LsaSecretCrypto.cs             #   secretsdump LSA-secrets decrypt (offline; SECURITY \Policy\Secrets): modern Vista+ (LSA_SECRET + SHA-256-1000 + AES-256-CBC -> LSA_SECRET_BLOB) + legacy pre-Vista (LSA_SECRET_XP + stepped DES) + DPAPI_SYSTEM decode (machine/user DPAPI keys); decrypt-only
    DpapiSystemMasterkey.cs        #   DPAPI *system* (machine) masterkey decryption (offline; impacket dpapi.py MASTERKEY no-SID path): decrypt a system masterkey file with a DPAPI_SYSTEM machine/user key (fed directly, no SID+password derivation) -> 64-byte master key; decrypt-only, orchestrates DpapiCrypto
    DpapiBackupKey.cs              #   DPAPI domain backup-key handling (offline; impacket dpapi.py backupkeys): parse PREFERRED_BACKUP_KEY / P_BACKUP_KEY / PVK_FILE_HDR / PRIVATE_KEY_BLOB / DPAPI_DOMAIN_RSA_MASTER_KEY (the G$BCKUPKEY_* LSA secret) -> recovered domain RSA private key + standard .pvk emit + PKCS#1-v1.5 domain-masterkey decrypt; decrypt/parse-only
    Bkrp.cs                        #   MS-BKRP (BackupKey Remote Protocol) BackuprKey (opnum 0) request builder: live domain-backup-key RETRIEVE (dpapi.py backupkeys remote mode) + action GUIDs (RETRIEVE/BACKUP/RESTORE/RESTORE_WIN2K); request-side only, pairs with DpapiBackupKey (offline parse/decrypt)
    DpapiNg.cs                     #   DPAPI-NG decryption (offline; impacket dpapi_ng): parse KeyIdentifier + GroupKeyEnvelope + CMS-wrapped EncryptedPasswordBlob (LAPS v2 msLAPS-EncryptedPassword / gMSA) + SP800-108-CTR-HMAC-SHA512 KEK derivation (compute_l2_key/compute_kek, -root-key path) + RFC 3394 AES key unwrap + AES-256-GCM unwrap -> cleartext; decrypt-only (ECDH/FFC-DH key agreement out of scope)
    CachedCredential.cs            #   cached domain creds (MS-CACHE v2 / DCC2 / mscash2): DCC1/DCC2 compute-from-password + $DCC2$ hashcat/john formatter + NL_RECORD parse (secretsdump); compute-only, offline
    CachedCredentialDecrypt.cs     #   cached domain creds decrypt (secretsdump dumpCachedHashes / NL$KM path): decrypt an NL_RECORD with the NL$KM key (modern AES-128-CBC(NL$KM[16:32], record IV) / legacy RC4(HMAC-MD5(NL$KM, IV))) -> DCC2 hash + username/domain/DNS + $DCC2$ line; reuses CachedCredential parse/Format; decrypt-only, offline
    SupplementalCredentials.cs     #   DCSync supplementalCredentials parse: USER_PROPERTIES -> Kerberos keys (aes256/aes128/des) + cleartext (MS-SAMR 2.2.10)
    PrefixTable.cs                 #   SCHEMA_PREFIX_TABLE + MakeAttid ATTRTYP<->OID conversion (MS-DRSR 5.16.4)
    IDcerpcTransport.cs            #   transport abstraction (ncacn_np vs ncacn_ip_tcp)
    SmbPipeTransport.cs            #   ncacn_np: PDUs over an SMB2 named pipe (IPC$)
    TcpDcerpcTransport.cs          #   ncacn_ip_tcp: PDUs framed directly on a TCP socket (e.g. epmapper:135)
    DcerpcPipe.cs                  #   drives bind/sign-seal/call over an IDcerpcTransport
  DotNetPacket.Protocols.Dcom/        # DCOM (MS-DCOM) activation + ORPC; the wmiexec/wmiquery/dcomexec substrate
    DcomConstants.cs               #   interface IIDs / activation CLSIDs / OBJREF flags + MEOW (dcomrt) + MMC20/IDispatch
    ComVersion.cs                  #   COMVERSION (5.7); OrpcThis.cs / OrpcThat.cs   #   ORPCTHIS/ORPCTHAT call headers
    StdObjRef.cs / ObjRef.cs       #   STDOBJREF + OBJREF (MEOW: STANDARD/CUSTOM) parse/build
    StringBinding.cs / SecurityBinding.cs / DualStringArray.cs #  OR bindings (string + security) + DUALSTRINGARRAY
    MInterfacePointer.cs / TypeSerialization1.cs #  MInterfacePointer + TypeSerialization1 (CommonTypeHeader/PrivateHeader)
    ActivationProperties.cs        #   RemoteCreateInstance activation blob (InstantiationInfo..ScmRequestInfo) + response parse
    DcomActivator.cs               #   IRemoteSCMActivator::RemoteCreateInstance request builder (opnum 4)
    ObjectExporter.cs              #   IObjectExporter ServerAlive2 (opnum 5) + ResolveOxid2 (opnum 4)
    ActivationResult.cs            #   parsed activation reply: OXID + interface IPID + OR bindings
    DcomClient.cs                  #   bind-activate-resolve orchestration + ServerAlive2 liveness (dcom-ping)
    WmiConstants.cs                #   WMI CLSIDs/IIDs/opnums (WbemLevel1Login/IWbemServices) + //./root/cimv2 + WQL
    WmiRequests.cs                 #   IWbemLevel1Login::NTLMLogin (6) + IWbemServices::ExecQuery (20)/GetObject (6) request builders
  DotNetPacket.Protocols.Ldap/        # LDAP (RFC 4511) bind + search over TCP
    LdapResultCode.cs              #   bind result codes (strongerAuthRequired, saslBindInProgress)
    LdapConnection.cs              #   BER LDAPMessage: GSS-SPNEGO NTLM sign+seal bind (NtlmBind, the default recon bind) + signing probe + simple bind (-ldap-simple-bind / -ldaps) + search + add/modify/delete + WhoAmI (RFC 4532 extended op)
    NtlmLdapSealer.cs              #   NTLM SASL sign-and-seal for a GSS-SPNEGO LDAP bind (impacket spnego.SPNEGOCipher): mechListMIC + per-PDU seal/unseal
    LdapSearch.cs                  #   SearchRequest filters (and/or/equality/present/not/extensibleMatch/raw) + SearchResultEntry types
    LdapFilterParser.cs            #   RFC 4515 filter-string parser (and/or/not/equality/presence + \XX escapes) for ldap-query
    ILdapSealer.cs                 #   seal/unseal abstraction for a Kerberos (GSS-SPNEGO) bound connection (impl in Examples; keeps Ldap free of Krb5)
    LdapSid.cs                     #   SID binary <-> canonical string (MS-DTYP)
    LdapSecurityDescriptor.cs      #   SR_SECURITY_DESCRIPTOR + DACL/ACE parse + msDS-GroupMSAMembership build (badsuccessor)
    NtAce.cs / NtAcl.cs / NtSecurityDescriptor.cs  # round-trippable MS-DTYP SD/ACL/ACE model (dacledit edit path)
    LdapRelayClientTarget.cs       #   ntlmrelayx ldapattack: relay NTLM to the DC's LDAP (IRelayTarget) (lab, owner-authorised)
  DotNetPacket.Protocols.Gpp/         # Group Policy Preferences (MS-GPPREF)
    GppCrypto.cs                   #   cpassword AES-256-CBC decrypt (Microsoft's published key; Get-GPPPassword)
    GppPreferences.cs              #   GPP XML cpassword carving (Groups/ScheduledTasks/… -> findings)
  DotNetPacket.Protocols.Laps/        # LAPS (MS-LAPS) password attributes
    LapsPassword.cs                #   msLAPS-Password cleartext JSON parse (GetLAPSPassword; DPAPI-NG decrypt deferred)
  DotNetPacket.Protocols.Krb5/        # Kerberos v5 (RFC 4120) AS exchange
    Krb5Constants.cs               #   app tags, etypes, kdc-options, PA/error codes
    Der.cs                         #   GeneralString DER helper (what AsnWriter can't emit)
    Krb5Crypto.cs                  #   RC4-HMAC encryption + keyed checksum (RFC 4757; reuses NtlmCrypto)
    AesCtsCrypto.cs                #   AES128/256-CTS-HMAC-SHA1-96 (RFC 3962): nfold, DR/DK, PBKDF2 s2k, CBC-CS3, HMAC-SHA1-96 (byte-exact vs impacket + RFC 3962 vectors)
    Krb5Cipher.cs                  #   etype dispatcher (RC4 23 / AES128 17 / AES256 18): encrypt/decrypt/checksum/string-to-key, prefers AES-256
    EtypeInfo2.cs                  #   PA-ETYPE-INFO2 parse (KDC's etypes + AES salt + s2kparams) from the PREAUTH_REQUIRED error
    KerberosApRep.cs               #   AP-REP parse + EncAPRepPart decrypt (usage 12) -> acceptor subkey (the SMB session key under mutual auth; [MS-KILE] 3.1.1.2); ProcessDceApRep builds the DCERPC ALTER_CONTEXT third leg
    KerberosGssContext.cs          #   GSS per-message Wrap/Unwrap for the sealed Kerberos LDAP bind: RFC 4121 CFX (AES) + RFC 1964 RC4-HMAC (byte-exact vs impacket GSS_Wrap_LDAP)
    AsReq.cs                       #   AS-REQ builder (no-preauth for GetNPUsers; PA-ENC-TIMESTAMP for getTGT) — password path advertises the full Windows etype list [18,17,23,24] (impacket sends one) + kdc-options 0x40810010 (forwardable/renewable/canonicalize/renewable-ok, the Windows logon set; impacket uses 0x50800000 proxiable; see WIRE_DIFF)
    TgsReq.cs                      #   TGS-REQ builder (AP-REQ + authenticator + req-body checksum; Kerberoast)
    KerberosResponse.cs            #   AS-REP / KRB-ERROR parser (enc-part + ticket)
    TgsRep.cs                      #   TGS-REP parser -> service-ticket enc-part (the roast material)
    EncKdcRepPart.cs               #   decrypted AS-REP enc-part -> session key + endtime
    KerberosClient.cs              #   GetTgt + Kerberoast orchestration
    AsRepRoast.cs                  #   $krb5asrep$ hashcat/john formatter
    KerbTgsRoast.cs                #   $krb5tgs$ hashcat formatter
    KerberosTcpClient.cs           #   Kerberos-over-TCP (length-prefixed, port 88)
    CCache.cs                      #   MIT ccache v4 read/write (KRB5CCNAME ticket store): -k consumes one, kerb-tgt/get-st save one (impacket-interop)
    Keytab.cs                      #   MIT keytab v2 read/write (0x0502; principal + enctype KeyBlock + kvno; signed-size "hole" + optional trailing vno): parse/serialize-only key material (impacket krb5.keytab)
    KerberosGss.cs                 #   GSS-API Kerberos AP-REQ token (getKerberosType1): the -k SMB auth mechToken (RC4 + AES); DcerpcGssFlags adds DCE_STYLE
    KerberosDcerpcSecurity.cs      #   GSS per-message Wrap/Unwrap/GetMIC for the sealed Kerberos DCERPC bind (RFC 4121 AES CFX; the DCSync -k seal + mechListMIC)
    S4uReq.cs                      #   S4U2self (PA-FOR-USER) + S4U2proxy (additional-tickets + PA-PAC-OPTIONS) TGS-REQ builders (getST; constrained-delegation abuse)
    KerberosTicket.cs              #   decrypt a Ticket's enc-part (usage 2) + lift the PAC from authorization-data (AD-WIN2K-PAC); getPac
    Pac.cs                         #   MS-PAC parse + signature verify: PACTYPE + KERB_VALIDATION_INFO (NDR) + CLIENT_INFO/UPN_DNS + SERVER/KDC checksum validation (getPac; forged-PAC detection)
    PacCredential.cs               #   UnPAC-the-hash: decrypt PAC_CREDENTIAL_INFO ([MS-PAC] 2.6.1-2.6.4) with the AS-REP/TGT key (usage 16) -> PAC_CREDENTIAL_DATA -> NTLM_SUPPLEMENTAL_CREDENTIAL -> LM/NT hash (decrypt-only, offline)
    PacBuilder.cs                  #   MS-PAC mint side: build + NDR-encode KERB_VALIDATION_INFO + PAC_ATTRIBUTES_INFO/PAC_REQUESTOR + sign SERVER/KDC checksums (ticketer)
    GoldenTicket.cs                #   forge a golden TGT: EncTicketPart (+PAC) encrypted with the krbtgt key -> Ticket -> ccache (ticketer.py)
  DotNetPacket.Protocols.Ntlm/        # NTLM + SPNEGO (functional auth path)
    Ntlm.cs / NtlmFlags.cs         #   NTLMSSP constants, flags, AV ids
    SecurityBuffer.cs              #   NTLM len/maxlen/offset buffer
    NtlmNegotiate.cs               #   NTLMSSP NEGOTIATE (reference structure)
    NtlmChallenge.cs               #   NTLMSSP CHALLENGE (Type 2) parser
    NtlmAuthenticate.cs            #   NTLMSSP AUTHENTICATE (Type 3) parser (ntlmrelayx hash capture)
    NetNtlmv2.cs                   #   NetNTLMv2 hashcat/john formatter (outputToJohnFormat)
    NetNtlmv1.cs                   #   NetNTLMv1 response compute + $NETNTLMv1$ hashcat/john formatter (mode 5500; plain + ESS/NTLM2-session-response) (impacket ntlm.computeResponseNTLMv1)
    NetNtlmv1Des.cs                #   public single-DES-ECB block helper for NetNtlmv1 (NtlmCrypto's is private; reuses ExpandDesKey)
    AvPairs.cs                     #   target-info AV_PAIR list
    NtlmCrypto.cs                  #   MD4/HMAC-MD5/RC4/NTOWFv2/NTLMv2/GSS sign+seal keys + DES SamEncryptNtlmHash + LMOWFv1 (changepasswd)
    NtlmClient.cs                  #   Type 1 / Type 3 builder (NTLMv2 + MIC + MsvAvTargetName SPN + all-zero MsvAvChannelBindings on SMB (impacket sends none on plain SMB) + NEGOTIATE_KEY_EXCH on SMB login w/ RC4-sealed SPNEGO mechListMIC like Windows); Workstation = NetBIOS-shaped host name (impacket sends empty; see WIRE_DIFF)
    Rc4State.cs                    #   stateful RC4 keystream (continuous sign/seal handle)
    NtlmSecurityContext.cs         #   GSS per-message sign/seal (MS-NLMP 3.4) for DCERPC
    Spnego.cs                      #   GSS/SPNEGO wrapping (System.Formats.Asn1) + server-side relay helpers
    IRelayTarget.cs                #   ntlmrelayx outbound target bridge (shared by the SMB + HTTP relay servers)
  DotNetPacket.Protocols.Http/        # HTTP NTLM relay server (ntlmrelayx)
    HttpRelayServer.cs             #   HTTP(WWW-Authenticate: NTLM) -> SMB relay via IRelayTarget (lab, owner-authorised)
  DotNetPacket.Protocols.Tds/         # TDS (MS-TDS): SQL Server pre-login + login
    TdsPreLogin.cs                 #   PRELOGIN option table build/parse (checkMSSQLStatus encryption posture) + token/version consts
    TdsLogin7.cs                   #   LOGIN7 (mssqlclient login): offset/length table + password obfuscation; realistic divergences (TDS 7.4 not 7.1, stable non-01:02:03:04:05:06 ClientId; see WIRE_DIFF)
    TdsNtlmLogin.cs                #   TDS windows-auth (mssqlclient -windows-auth): LOGIN7 w/ NTLMSSP NEGOTIATE in SSPI + INTEGRATED_SECURITY_ON, TDS_SSPI_TOKEN challenge extract + Type-3 framing (impacket tds.MSSQL.login useWindowsAuth=True; NtlmClient reused at call site)
    TdsOptionFlags2.cs             #   LOGIN7 OptionFlags2 bits (INIT_LANG_FATAL/ODBC_ON/INTEGRATED_SECURITY_ON)
    TdsReply.cs                    #   LOGIN response token walk: LOGINACK (success) + ERROR/INFO messages (parseReply)
    TdsSqlBatch.cs                 #   SQL_BATCH body: ALL_HEADERS transaction descriptor + UTF-16LE SQL (impacket omits ALL_HEADERS on 7.x; see WIRE_DIFF)
    TdsClient.cs                   #   TDS packet framing over TCP/1433 (impacket tds.MSSQL) + Login (PRELOGIN -> LOGIN7 -> reply) + Query (SQL_BATCH)
  DotNetPacket.Examples/              # CLI, the impacket examples/ equivalent
    Program.cs                     #   command dispatcher + sample commands
    GlobalOptions.cs               #   impacket-style global flags: -hashes (pass-the-hash), -aesKey (AES overpass-the-hash), -no-pass, -k (Kerberos; probes KDC, prefers AES-256), -ccache/KRB5CCNAME (use a saved TGT), -save-ccache, -dc-ip, -target-ip, -dc-host (Kerberos SPN host when connecting by IP), -ldaps (LDAP over TLS/636), -ldap-simple-bind (force cleartext LDAP bind instead of the default NTLM sign+seal bind), -smb3-seal (SMB3 encryption), -client-guid (pin the stable SMB2 ClientGuid), -proxy, -verbose/-v + -debug (wire trace: per-message summaries / hex dumps on stderr, every command)
    LdapAuth.cs                    #   LDAP connect+bind helper: default GSS-SPNEGO NTLM sign+seal bind (realistic; was cleartext simple bind), -ldap-simple-bind forces cleartext, -ldaps TLS simple bind, or -k Kerberos GSS-SPNEGO bind for ldap/<host> + GSS sealing (mutual auth -> AP-REP acceptor subkey)
    DcomWmi.cs                     #   wmiquery/wmiexec DCOM flow: activate WbemLevel1Login -> ResolveOxid2 -> sealed IWbemLevel1Login -> NTLMLogin -> IWbemServices
tests/
  DotNetPacket.Core.Tests/            # xUnit tests (round-trip + known-bytes)
docs/
  REALISM.md                       # REQUIRED READING: make traffic look like a real client
  PORTING_GUIDE.md                 # the mechanical impacket -> .NET recipe
  PORTING_STATUS.md                # tracker: what's ported, what's next
  WIRE_DIFF.md                     # DotNetPacket vs impacket fingerprint diff (the research output)
  WINDOWS_CAPTURE.md               # step-by-step: capture a real Windows client (the third column)
tools/
  fingerprint.sh                   # extract SMB2/NTLM fingerprint fields from a capture (for diffing)
  lab-addc.sh                      # stand up a throwaway Samba AD DC lab (epmapper/135, admin, dynamic ports)
```

## Lab setup

Most examples validate against a Samba server. A **standalone file server** is
enough for the SMB2 and ncacn_np (named-pipe) RPC examples; a **Samba Active
Directory Domain Controller** is needed for the TCP paths (`rpc-dump-tcp`,
`rpc-epm-map`) because only a DC runs the endpoint mapper on TCP/135 and
dynamic-port services. `tools/lab-addc.sh` provisions and runs such a DC
(loopback-bound, ephemeral) — `up` / `down` / `status` / `destroy`. It prints
the `Administrator` credentials to use. Lab use only; see the Scope section.

## Build & test

> Requires the .NET 8 SDK and (first build) NuGet access. The build, the test
> suite, and the live `smb2-negotiate` / `smb2-login` (NTLMv2) against a Samba
> server have all been verified; see `docs/PORTING_STATUS.md` for the record.

```bash
dotnet restore
dotnet build -c Release
dotnet test
dotnet run --project src/DotNetPacket.Examples -- smb2-negotiate <lab-host>
dotnet run --project src/DotNetPacket.Examples -- smb2-login <target>
dotnet run --project src/DotNetPacket.Examples -- smb2-connect <target> <share>
dotnet run --project src/DotNetPacket.Examples -- smb2-cat <target> <share> <path>
dotnet run --project src/DotNetPacket.Examples -- smb2-ls <target> <share> [path]
dotnet run --project src/DotNetPacket.Examples -- smb2-info <target> <share>
dotnet run --project src/DotNetPacket.Examples -- smb2-put <target> <share> <local-path> <remote-path> [port]   # smbclient put: upload a file (CREATE OverwriteIf + WRITE) (lab, write)
dotnet run --project src/DotNetPacket.Examples -- smb2-mkdir <target> <share> <path> [port]   # smbclient mkdir: create a directory (lab, write)
dotnet run --project src/DotNetPacket.Examples -- smb2-rmdir <target> <share> <path> [port]   # smbclient rmdir: remove a directory (lab, write)
dotnet run --project src/DotNetPacket.Examples -- smb2-rm <target> <share> <path> [port]   # smbclient rm: delete a file (DELETE_ON_CLOSE) (lab, write)
dotnet run --project src/DotNetPacket.Examples -- smb2-mv <target> <share> <old-path> <new-path> [port]   # smbclient rename: SET_INFO FILE_RENAME_INFORMATION (lab, write)
dotnet run --project src/DotNetPacket.Examples -- smb-attrib <target> <share> <path>   # attrib: query DOS attributes
dotnet run --project src/DotNetPacket.Examples -- smb-attrib-set <target> <share> <path> <attrs>   # attrib: set DOS attributes
dotnet run --project src/DotNetPacket.Examples -- dcerpc-bind <target> [interface]
dotnet run --project src/DotNetPacket.Examples -- rpc-shares <target>
dotnet run --project src/DotNetPacket.Examples -- rpc-shares-sealed <target> [seal|sign]
dotnet run --project src/DotNetPacket.Examples -- rpc-shares2 <target> [port]   # srvsvc NetrShareEnum level 2 (adds share local path, permissions, connection counts)
dotnet run --project src/DotNetPacket.Examples -- rpc-shares502 <target> [port]   # srvsvc NetrShareEnum level 502 (adds per-share security descriptor / DACL summary)
dotnet run --project src/DotNetPacket.Examples -- rpc-sessions <target>   # netview: srvsvc NetrSessionEnum (who is connected)
dotnet run --project src/DotNetPacket.Examples -- rpc-services <target>
dotnet run --project src/DotNetPacket.Examples -- rpc-svcconfig <target> <service>
dotnet run --project src/DotNetPacket.Examples -- rpc-svcstatus <target> <service>
dotnet run --project src/DotNetPacket.Examples -- rpc-svcctl <target>
dotnet run --project src/DotNetPacket.Examples -- svccreate-demo   # offline: print the MS-SCMR service CreateServiceW/StartServiceW/DeleteService request bodies (lab demo)
dotnet run --project src/DotNetPacket.Examples -- bkrp-retrieve-demo   # offline: print the MS-BKRP BackuprKey (opnum 0) RETRIEVE request body (dpapi.py backupkeys remote call; feeds dpapi-backupkey) (lab demo)
dotnet run --project src/DotNetPacket.Examples -- smbexec <target> <command> [share=C$] [port]   # smbexec: command exec via a one-shot svcctl service (lab-only exec)
dotnet run --project src/DotNetPacket.Examples -- rpc-hostinfo <target>
dotnet run --project src/DotNetPacket.Examples -- rpc-loggedon <target>   # netview/enum4linux: wkssvc NetrWkstaUserEnum level 1 (interactively logged-on users)
dotnet run --project src/DotNetPacket.Examples -- machine-role <target> [port]   # machine_role (MS-DSSP): host role + primary-domain details
dotnet run --project src/DotNetPacket.Examples -- rpc-srvinfo <target>   # srvsvc NetrServerGetInfo level 102 (server tunables)
dotnet run --project src/DotNetPacket.Examples -- rpc-remotetime <target>   # srvsvc NetrRemoteTOD (server clock; Kerberos clock-skew probe)
dotnet run --project src/DotNetPacket.Examples -- rpc-lsa <target>
dotnet run --project src/DotNetPacket.Examples -- rpc-privs <target>
dotnet run --project src/DotNetPacket.Examples -- rpc-auditpol <target>   # LsarQueryInformationPolicy2 PolicyAuditEventsInformation (system audit policy)
dotnet run --project src/DotNetPacket.Examples -- rpc-lsarole <target>   # LsarQueryInformationPolicy2 PolicyLsaServerRoleInformation (primary/backup)
dotnet run --project src/DotNetPacket.Examples -- rpc-accountrights <target> <sid>   # LsarEnumerateAccountRights (rights granted to a SID)
dotnet run --project src/DotNetPacket.Examples -- rpc-rightholders <target> <right>   # LsarEnumerateAccountsWithUserRight (accounts holding a privilege, e.g. SeDebugPrivilege)
dotnet run --project src/DotNetPacket.Examples -- rpc-whoami <target>   # LsarGetUserName: the principal the target resolves you to (LSA whoami)
dotnet run --project src/DotNetPacket.Examples -- rpc-dclocator <target> <domain-fqdn> [account]   # netlogon DsrGetDcNameEx(2): locate a domain's DC (name/address/site/forest; nltest; account -> Ex2)
dotnet run --project src/DotNetPacket.Examples -- rpc-privlookup <target> <privilege-name|luid>   # LsarLookupPrivilegeValue/Name (name<->LUID)
dotnet run --project src/DotNetPacket.Examples -- rpc-lookupsid <target>
dotnet run --project src/DotNetPacket.Examples -- lookupsid <target> [maxRid=1100] [port]   # lookupsid: RID cycling via LsarLookupSids (account enumeration)
dotnet run --project src/DotNetPacket.Examples -- rpc-lookupsid2 <target>   # LsarLookupSids2 (modern Windows)
dotnet run --project src/DotNetPacket.Examples -- rpc-enumusers <target>
dotnet run --project src/DotNetPacket.Examples -- rpc-dispinfo <target>   # SamrQueryDisplayInformation (samrdump display path)
dotnet run --project src/DotNetPacket.Examples -- rpc-dispgroups <target>   # SamrQueryDisplayInformation level 3 (group display)
dotnet run --project src/DotNetPacket.Examples -- rpc-domaininfo <target>   # SamrQueryInformationDomain level 2 (role + user/group/alias counts)
dotnet run --project src/DotNetPacket.Examples -- rpc-samrdump <target>   # full samrdump.py-style dump (domain info + policy + users + groups)
dotnet run --project src/DotNetPacket.Examples -- net <target> <user|computer|group|localgroup> [name] [port]   # net: SAMR account enumeration + per-entry detail
dotnet run --project src/DotNetPacket.Examples -- rpc-aliasmem <target> [alias-name|rid]   # SamrOpenAlias + SamrGetMembersInAlias (alias members)
dotnet run --project src/DotNetPacket.Examples -- rpc-userinfo <target> <target-user>
dotnet run --project src/DotNetPacket.Examples -- rpc-userpwpol <target> <target-user>   # SamrGetUserDomainPasswordInformation (effective password policy for one account)
dotnet run --project src/DotNetPacket.Examples -- rpc-lookuprid <target> <names-csv>
dotnet run --project src/DotNetPacket.Examples -- rpc-lookupid <target> <rids-csv>
dotnet run --project src/DotNetPacket.Examples -- rpc-enumgroups <target>
dotnet run --project src/DotNetPacket.Examples -- rpc-passpol <target>
dotnet run --project src/DotNetPacket.Examples -- rpc-lookupnames <target> [names]
dotnet run --project src/DotNetPacket.Examples -- rpc-lookupnames2 <target> [names]   # LsarLookupNames2 (modern Windows)
dotnet run --project src/DotNetPacket.Examples -- rpc-lookupnames3 <target> [names]   # LsarLookupNames3 (current Windows; EX2 full-SID records)
dotnet run --project src/DotNetPacket.Examples -- rpc-reg <target> [subkey]
dotnet run --project src/DotNetPacket.Examples -- rpc-regquery <target> <subkey> <value>
dotnet run --project src/DotNetPacket.Examples -- rpc-regenum <target> [subkey]
dotnet run --project src/DotNetPacket.Examples -- rpc-regkeys <target> [subkey]
dotnet run --project src/DotNetPacket.Examples -- rpc-reginfo <target> [subkey]   # BaseRegQueryInfoKey: key metadata (subkey/value counts, longest names, SD size, last-write time)
dotnet run --project src/DotNetPacket.Examples -- rpc-regadd <target> <subkey> [value type=sz|dword data] [port]   # reg add (MS-RRP): BaseRegCreateKey (+ optional BaseRegSetValue); dwOptions=NON_VOLATILE like Windows (lab, write)
dotnet run --project src/DotNetPacket.Examples -- rpc-regdel <target> <subkey> [value] [port]   # reg delete (MS-RRP): BaseRegDeleteValue if a value is named, else BaseRegDeleteKey (lab, write)
dotnet run --project src/DotNetPacket.Examples -- rpc-regsave <target> <subkey> <server-file-path> [port]   # reg save (MS-RRP BaseRegSaveKey): the secretsdump/regsecrets hive-grab mechanism (lab, write)
dotnet run --project src/DotNetPacket.Examples -- rpc-dump <target>
dotnet run --project src/DotNetPacket.Examples -- rpc-addcomputer <target> <computer-name> [port]   # addcomputer (SAMR): create+delete a machine account (lab)
dotnet run --project src/DotNetPacket.Examples -- rpc-setpassword <target> <target-user> <new-password> [port]   # net rpc password/smbpasswd (SAMR admin RESET): SamrSetInformationUser2 UserInternal4InformationNew (lab, write)
dotnet run --project src/DotNetPacket.Examples -- atexec <target> <command> [port]   # atexec: Task Scheduler command exec (MS-TSCH, Windows-only)
dotnet run --project src/DotNetPacket.Examples -- rpc-schtasks-list <target> [folder=\] [port]   # MS-TSCH task enumeration: SchRpcEnumFolders/EnumTasks recon over \atsvc (lab, Windows-only)
dotnet run --project src/DotNetPacket.Examples -- rpc-sessions-ts <target> [port]   # MS-TSTS session enumeration recon: TermSrvEnumeration open/get/close + TermSrvSession logged-on counts over \pipe\LSM_API_service (qwinsta; lab, Windows-only)
dotnet run --project src/DotNetPacket.Examples -- rpc-eventlog <target> [logname=Security] [port]   # MS-EVEN legacy remote Event Log recon: OpenELW -> NumberOfRecords/OldestRecord -> ReadELW over \eventlog (lab, Windows-only)
dotnet run --project src/DotNetPacket.Examples -- rpc-changepw <target> <newpassword> [port]   # changepasswd (SAMR): change your own password
dotnet run --project src/DotNetPacket.Examples -- rpc-changepw-hash <target> <target-user> <old-nthash-hex> <new-password> [port]   # changepasswd hash path (SAMR SamrChangePasswordUser): pass-the-hash password change (lab, write; Samba NOT_IMPLEMENTED)
dotnet run --project src/DotNetPacket.Examples -- smb-ntlminfo <lab-host> [port]   # DumpNTLMInfo: host/OS/DNS names from the NTLM handshake (no creds)
dotnet run --project src/DotNetPacket.Examples -- badsuccessor <search|add|delete|modify> <target> [dmsa] [target-ou] [target]   # BadSuccessor dMSA (lab)
dotnet run --project src/DotNetPacket.Examples -- ldap-whoami <domain-fqdn/user[:password]@host> [port]   # RFC 4532 LDAP "Who am I?" extended op (authzId of the bound identity)
dotnet run --project src/DotNetPacket.Examples -- ldap-rootdse <domain-fqdn/user[:password]@host> [port]   # RootDSE dump: naming contexts, DNS host, functional levels, supported controls/SASL
dotnet run --project src/DotNetPacket.Examples -- get-adcomputers <target> [port]   # GetADComputers: LDAP search for computer objects
dotnet run --project src/DotNetPacket.Examples -- get-adgroups <target> [port]   # LDAP search for group objects (scope/type, member count, description)
dotnet run --project src/DotNetPacket.Examples -- get-adspns <target> [port]   # LDAP search for accounts with servicePrincipalName (GetUserSPNs target set)
dotnet run --project src/DotNetPacket.Examples -- get-gpos <target> [port]   # LDAP search for Group Policy objects (display name, SYSVOL path, version)
dotnet run --project src/DotNetPacket.Examples -- get-adous <target> [port]   # LDAP search for organizationalUnit objects (OU tree; dacledit/badsuccessor target-OU recon)
dotnet run --project src/DotNetPacket.Examples -- get-adprivusers <target> [port]   # LDAP search for adminCount=1 principals (AdminSDHolder-protected privileged accounts/groups)
dotnet run --project src/DotNetPacket.Examples -- ldap-query <target> <filter> [attrs-csv] [base-dn] [port]   # generic LDAP search: arbitrary RFC 4515 filter + attributes (ldapsearch equivalent)
dotnet run --project src/DotNetPacket.Examples -- get-addomain <target> [port]   # LDAP read of the domain NC root (SID, MachineAccountQuota, password/lockout policy, functional level)
dotnet run --project src/DotNetPacket.Examples -- get-adusers <target> [all] [port]   # GetADUsers: LDAP search for user accounts
dotnet run --project src/DotNetPacket.Examples -- get-laps <target> [computer] [port]   # GetLAPSPassword: LDAP search for LAPS passwords
dotnet run --project src/DotNetPacket.Examples -- get-npusers <target> [target-user] [port]   # GetNPUsers: AS-REP roast accounts without pre-auth
dotnet run --project src/DotNetPacket.Examples -- find-delegation <target> [target-user] [port]   # findDelegation: unconstrained/constrained/protocol-transition/RBCD
dotnet run --project src/DotNetPacket.Examples -- kerb-tgt <target> [port]   # getTGT: request a Kerberos TGT (RC4 PA-ENC-TIMESTAMP pre-auth)
dotnet run --project src/DotNetPacket.Examples -- get-userspns <target> [target-user|SPN] [aes] [port]   # GetUserSPNs: Kerberoast SPN accounts (aes = request AES-256 etype-18 tickets, not the RC4 downgrade; an explicit SPN roasts it directly)
dotnet run --project src/DotNetPacket.Examples -- get-st <target> <impersonate> <target-spn> [port]   # getST (S4U): S4U2self + S4U2proxy constrained-delegation ticket (lab)
dotnet run --project src/DotNetPacket.Examples -- ldap-signing <lab-host> <domain> [port]   # CheckLDAPStatus: does the DC require LDAP signing
dotnet run --project src/DotNetPacket.Examples -- rpc-dump-tcp <lab-host> [port]   # DCERPC over TCP (ncacn_ip_tcp)
dotnet run --project src/DotNetPacket.Examples -- rpcmap <lab-host> [port=135]   # rpcmap: mgmt inq_if_ids + brute-bind scan of well-known interface UUIDs
dotnet run --project src/DotNetPacket.Examples -- dcom-ping <host> [port=135]   # DCOM IObjectExporter::ServerAlive2 liveness probe (the wmiexec/wmiquery/dcomexec substrate; needs a Windows target)
dotnet run --project src/DotNetPacket.Examples -- wmiquery <target> <wql-query> [epm-port=135]   # wmiquery: WMI/DCOM ExecQuery (activate WbemLevel1Login -> NTLMLogin -> IWbemServices::ExecQuery; CIM row decode is Windows-target-pending)
dotnet run --project src/DotNetPacket.Examples -- wmiexec <target> <command> [epm-port=135]   # wmiexec: WMI/DCOM Win32_Process::Create exec (activate + login + GetObject Win32_Process; ExecMethod CIM in-params Windows-target-pending; lab-only)
dotnet run --project src/DotNetPacket.Examples -- dcomexec <target> <command> [epm-port=135]   # dcomexec: DCOM MMC20.Application exec (activate CLSID_MMC20 for IDispatch; ExecuteShellCommand invoke Windows-target-pending; lab-only)
dotnet run --project src/DotNetPacket.Examples -- rpc-getarch <lab-host> [port]    # architecture via NDR64 two-context bind
dotnet run --project src/DotNetPacket.Examples -- rpc-epm-map <lab-host> [interface] [port]  # endpoint mapper ept_map
dotnet run --project src/DotNetPacket.Examples -- rpc-samr-tcp <target>  # ept_map -> sealed samr over TCP
dotnet run --project src/DotNetPacket.Examples -- dcsync <target> <target-user> [netbios-domain] [epm-port]   # secretsdump (DCSync): replicate an account's secrets via DRSUAPI (lab)
dotnet run --project src/DotNetPacket.Examples -- dcsync-all <target> [netbios-domain] [epm-port]   # secretsdump (DCSync): enumerate + replicate every account by SID (lab)
dotnet run --project src/DotNetPacket.Examples -- dcsync-k <target> <target-user> <dc-fqdn> [netbios-domain] [epm-port]   # DCSync with Kerberos (-k): DCE-style GSS-authenticated sealed DRSUAPI (lab)
dotnet run --project src/DotNetPacket.Examples -- dcsync-all-k <target> <dc-fqdn> [netbios-domain] [epm-port]   # whole-domain DCSync with Kerberos (-k): sealed SAMR enum + DRSUAPI replication (lab)
dotnet run --project src/DotNetPacket.Examples -- getpac <dc-host> <service-user> <domain-fqdn> <impersonate-user> <service-key-hex> [krbtgt-key-hex] [port]   # getPac: S4U2self + decrypt + parse the PAC ([MS-PAC]) + verify its signatures (lab)
dotnet run --project src/DotNetPacket.Examples -- ticketer <domain-fqdn> <netbios-domain> <domain-sid> <username> <krbtgt-key-hex> [user-rid=500]   # ticketer: forge a golden-ticket TGT (+signed PAC) into a ccache (lab)
dotnet run --project src/DotNetPacket.Examples -- sam-decrypt <bootkey-hex> <F-hex> <rid> <enc-nthash-hex> [aes-salt-hex]   # secretsdump LOCAL SAM-hash decrypt (offline): hashedBootKey + NT-hash from hive-derived hex (legacy RC4; pass AES salt for Win10/2016+)
dotnet run --project src/DotNetPacket.Examples -- unpac-hash <pac-credential-info-hex> <key-hex> [etype=18]   # UnPAC-the-hash (offline): decrypt a PAC_CREDENTIAL_INFO with the AS-REP/TGT key -> recover LM/NT hash
dotnet run --project src/DotNetPacket.Examples -- dpapi-masterkey <masterkey-file> <sid> <password|-hash nthash-or-sha1-hex>   # dpapi.py masterkey mode (offline): decrypt a user DPAPI masterkey file -> 64-byte master key
dotnet run --project src/DotNetPacket.Examples -- dpapi-systemmasterkey <masterkey-file> <machine-or-user-key-hex>   # dpapi.py masterkey SYSTEM path (offline): decrypt a machine DPAPI masterkey file with a DPAPI_SYSTEM machine/user key -> 64-byte master key
dotnet run --project src/DotNetPacket.Examples -- dpapi-backupkey <backupkey-file> [out.pvk] [domainkey-secretdata-hex]   # dpapi.py backupkeys mode (offline): parse a G$BCKUPKEY_{guid} LSA secret -> domain RSA key + .pvk; optional domain-masterkey decrypt
dotnet run --project src/DotNetPacket.Examples -- dpapi-ng <blob-file> <rootkey-hex>   # dpapi_ng (offline): decrypt a DPAPI-NG EncryptedPasswordBlob (LAPS v2 / gMSA) with a KDS root key -> cleartext
dotnet run --project src/DotNetPacket.Examples -- dpapi-blob <blob-file> <masterkey-hex> [entropy-hex]   # dpapi.py blob mode (offline): decrypt a DPAPI_BLOB with a master key -> cleartext (AES-256+SHA-512)
dotnet run --project src/DotNetPacket.Examples -- dpapi-credential <credential-file> <masterkey-hex> [entropy-hex]   # dpapi.py credential mode (offline): decrypt a Credential Manager file -> target/username/secret
dotnet run --project src/DotNetPacket.Examples -- dpapi-vpol <vpol-file> <masterkey-hex>   # dpapi.py vpol mode (offline): decrypt a VAULT_VPOL policy -> AES-128/256 vault keys
dotnet run --project src/DotNetPacket.Examples -- dpapi-vcrd <vcrd-file> <aes128-hex> <aes256-hex>   # dpapi.py vcrd mode (offline): decrypt VAULT_VCRD attributes with the vault keys -> cleartext
dotnet run --project src/DotNetPacket.Examples -- dpapi-credhist <credhist-file> [sid password]   # dpapi.py credhist mode (offline): parse a CREDHIST file + chain-decrypt previous credential hashes (SID+password)
dotnet run --project src/DotNetPacket.Examples -- lsa-secret-decrypt <bootkey-hex> <encrypted-secret-hex> [legacy]   # secretsdump LSA secret decrypt (offline; modern AES default, "legacy" = pre-Vista DES)
dotnet run --project src/DotNetPacket.Examples -- dpapi-system <bootkey-hex> <encrypted-secret-hex>   # decode the DPAPI_SYSTEM LSA secret -> machine/user DPAPI keys (offline)
dotnet run --project src/DotNetPacket.Examples -- dcc2-hash <username> <password> [iterations=10240]   # cached domain credential DCC2/mscash2 compute (offline): DCC1 -> DCC2 + $DCC2$ line
dotnet run --project src/DotNetPacket.Examples -- dcc2-decrypt <nlkm-hex> <nl-record-hex> [iterations=10240] [legacy]   # secretsdump dumpCachedHashes NL$KM decrypt (offline): NL_RECORD + NL$KM -> DCC2 hash + username/domain/DNS + $DCC2$ line (modern AES / legacy RC4)
dotnet run --project src/DotNetPacket.Examples -- ntlmv1-hash <user> <domain> <nthash-hex> <server-challenge-hex> [client-challenge-hex]   # NetNTLMv1: compute LM/NT responses + hashcat/john line (plain or ESS; offline, pass-the-hash)
dotnet run --project src/DotNetPacket.Examples -- describe-ticket <file.ccache|file.kirbi>   # describeTicket: parse + print a ccache/kirbi's credentials (offline)
dotnet run --project src/DotNetPacket.Examples -- keytab-list <keytab-file>   # keytab (krb5.keytab): parse + print a MIT keytab v2's entries (principal/enctype/kvno) (offline)
dotnet run --project src/DotNetPacket.Examples -- ticket-converter <input.kirbi|input.ccache> <output>   # ticketConverter: kirbi <-> ccache (offline)
dotnet run --project src/DotNetPacket.Examples -- mssql-cbt <lab-host> [port]   # checkMSSQLStatus: TDS PRELOGIN encryption posture (channel-binding precondition)
dotnet run --project src/DotNetPacket.Examples -- mssql-login <[domain/]user[:password]@host> [database=master] [port=1433]   # mssqlclient: PRELOGIN -> TDS7 LOGIN7 (SQL auth) -> LOGINACK/ERROR; cleartext path (TLS login SQL-target-pending)
dotnet run --project src/DotNetPacket.Examples -- mssql-query <[domain/]user[:password]@host> <sql> [database=master] [port=1433]   # mssqlclient: login + SQL_BATCH (ALL_HEADERS transaction descriptor like a real client); row decode SQL-target-pending
dotnet run --project src/DotNetPacket.Examples -- mssql-winlogin <[domain/]user[:password]@host> [database=master] [port=1433]   # mssqlclient -windows-auth: TDS integrated NTLM login (LOGIN7 NEGOTIATE in SSPI -> TDS_SSPI CHALLENGE -> AUTHENTICATE); cleartext path (TLS SQL-target-pending)
dotnet run --project src/DotNetPacket.Examples -- dacledit <read|write|remove|backup|restore> <target> <target> [principal] [rights] [ace-type] [file]   # dacledit: read/edit an object's DACL (lab)
dotnet run --project src/DotNetPacket.Examples -- owneredit <read|write> <target> <target> [new-owner]   # owneredit: read/set an object's owner (lab)
dotnet run --project src/DotNetPacket.Examples -- rbcd <read|write|remove|flush> <target> <delegate-to> [delegate-from]   # rbcd: msDS-AllowedToActOnBehalfOfOtherIdentity (lab)
dotnet run --project src/DotNetPacket.Examples -- printerbug <target> <listener-unc>   # MS-RPRN PrinterBug: build OpenPrinter + RemoteFindFirstPrinterChangeNotificationEx coercion requests (coerces TARGET to auth to LISTENER; lab/owner-authorised)
dotnet run --project src/DotNetPacket.Examples -- par-coerce <target> <listener-unc>   # MS-PAR async-spooler coercion (SpoolSample/async-PrinterBug): hex-dump the AsyncOpenPrinter + RemoteFindFirstPrinterChangeNotificationEx requests (lab, owner-authorised)
dotnet run --project src/DotNetPacket.Examples -- ntlmrelayx <target-host> [listen-port] [victim-user victim-pass [domain]]   # ntlmrelayx: SMB->SMB NTLM relay core (lab, owner-authorised)
dotnet run --project src/DotNetPacket.Examples -- ntlmrelayx-http <target-host> [listen-port] [victim-user victim-pass [domain]]   # ntlmrelayx: HTTP->SMB NTLM relay (lab, owner-authorised)
dotnet run --project src/DotNetPacket.Examples -- ntlmrelayx-ldap <dc-host> <listen-port> <victim-user> <victim-pass> <domain-fqdn>   # ntlmrelayx: SMB->LDAP relay / ldapattack (lab, owner-authorised)
```

If `dotnet` is missing, install the .NET 8 SDK from
https://dotnet.microsoft.com/download (or your distro's package). `dotnet test`
pulls xUnit from NuGet, so the first build needs network access to nuget.org.

## Architecture: the (de)serialization engine

Everything hangs off `DotNetPacket.Core`. Two building blocks and two porting
patterns — learn these and the rest of the port is mechanical.

### `ByteReader` / `ByteWriter`

Cursor-based binary I/O with explicit endianness. Integers, raw byte blobs,
null-terminated ASCII (`z`) and UTF-16LE (`u`) strings. These are the escape
hatch: any structure can be (de)serialized by hand with these, and the reader's
`Position` is settable so you can follow NTLM-style payload offsets.

### `NetStructure` — the base class

A port of impacket's `Structure`. It supports **two patterns**:

**1. Declarative (preferred for sequential layouts).** Decorate properties with
`[Field(order, kind, ...)]`; the base class packs/unpacks them in `Order`.
See `SmbHeader` and `NetBiosSessionHeader`. This is the pattern cheaper models
should use for the many straightforward structures.

```csharp
public sealed class SmbHeader : NetStructure
{
    public override ByteOrder ByteOrder => ByteOrder.Little;

    [Field(0, FieldKind.Bytes, Length = 4)]
    public byte[] Protocol { get; set; } = (byte[])Signature.Clone();

    [Field(1, FieldKind.UInt8)]  public byte Command { get; set; }
    [Field(2, FieldKind.UInt32)] public uint Status  { get; set; }
    // ...
}
```

**2. Manual override (for pointer/offset layouts).** Override `PackInto(ByteWriter)`
and `Unpack(ByteReader)` and drive the buffer directly. Use this when fields
reference each other by offset — NTLM, some DCERPC NDR, etc. See `NtlmNegotiate`.

Supported `FieldKind`s: `UInt8/Int8/UInt16/Int16/UInt32/Int32/UInt64/Int64`,
`Bytes` (fixed `Length`, or `LengthFrom` another field, or rest-of-buffer),
`AsciiZ`, `UnicodeZ`, and nested `Structure`. A numeric field can auto-fill a
length prefix with `LengthOf = "DataField"`.

Per-field endianness is intentionally **not** supported on the declarative path:
set the structure's `ByteOrder` (uniform), and if a structure genuinely mixes
endianness across multi-byte fields, use the manual-override pattern.

## How to port a new protocol structure (the common task)

1. Open the impacket source for the structure (e.g. `impacket/smb.py`,
   `impacket/dcerpc/v5/*`). Keep the Python `structure = (...)` tuple in view.
2. Create `src/DotNetPacket.Protocols.<Area>/<Name>.cs`, one structure per file.
3. If the layout is sequential, use the **declarative** pattern; map each
   impacket field to a `[Field]` property using the table in
   `docs/PORTING_GUIDE.md`. If it is offset/pointer-based, use **manual override**.
4. Add a round-trip test and, where you have reference bytes (from a capture or
   from impacket), a known-bytes test in `tests/`.
5. Add an XML-doc comment citing the impacket class you ported.
6. Tick it off in `docs/PORTING_STATUS.md`.

## How to port an example (impacket `examples/`)

Each impacket example becomes a command in `DotNetPacket.Examples` (a `case` in
`Program.cs`, or its own class as they grow). Keep output observable: print what
is sent/received, offer a hex-dump / pcap-friendly mode. Cite the impacket
example filename in a comment.

## Verifying wire compatibility (the whole point)

A port is only useful if its bytes match what the protocol requires. Verify by:

- **Round-trip tests**: `Pack()` then `Unpack()` must reproduce field values.
- **Known-bytes tests**: assert against bytes captured from a real exchange or
  produced by stock impacket in the lab.
- **Capture diffing**: run the .NET example and the impacket original against the
  same lab host, capture both (`tcpdump`/`tshark`), and diff. Differences are the
  research output — record notable ones in `docs/PORTING_STATUS.md`.

## Conventions

- One structure/class per file; filename matches the type.
- Namespaces follow folders: `DotNetPacket.Protocols.<Area>`.
- `Nullable` is enabled; initialize byte-array/string fields (`= new byte[n]`,
  `= string.Empty`) so packing never NREs.
- Favor `byte[]`/`ReadOnlySpan<byte>` over streams for structures.
- XML-doc every ported type with its impacket origin (`module.Class`).
- No secrets, credentials, or real target hostnames in code, tests, or commits —
  tests use lab/sample values.

## Commit / branch

- Development branch for this work: `claude/tender-johnson-706edv`.
- Small, reviewable commits; do not open a PR unless the owner asks.

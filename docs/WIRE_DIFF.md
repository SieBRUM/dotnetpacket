# Wire diff: DotNetPacket vs. stock impacket

This is the research output the project exists to produce (see `CLAUDE.md` →
"Capture diffing"): running the .NET port and stock impacket against the **same**
lab server and diffing the wire fields a SOC fingerprints on. Where they differ,
a fingerprint-based detection is keying on a **runtime artifact**, not on protocol
behavior — exactly the brittleness this project studies.

The realism target is a real domain-joined **Windows** client. As of 2027-01-02,
the **third column has landed**: a Windows 11 24H2 (build 26100) machine joined
to the lab domain produced baseline SMB2/NTLM/DCERPC/Kerberos captures alongside
DotNetPacket's own traffic against the same Windows DC. See the **"Windows 11 24H2
capture comparison"** section below for the systematic field-by-field analysis.
The earlier two-column entries (DotNetPacket vs impacket) are preserved; findings
that were previously marked "Pending a Windows capture" have been resolved where
the capture provided the answer.

## How to reproduce

Capture each client against the same host, then extract and diff the fields with
`tools/fingerprint.sh`:

```bash
tcpdump -i <iface> -w netpacket.pcap 'tcp port 445' &
dotnet run --project src/DotNetPacket.Examples -- smb2-login <host> <user> <pass> <domain>
# then, stock impacket against the same host:
tcpdump -i <iface> -w impacket.pcap 'tcp port 445' &
python3 -c "from impacket.smbconnection import SMBConnection as C; \
            c=C('<host>','<host>',sess_port=445); c.login('<user>','<pass>','<domain>')"

tools/fingerprint.sh netpacket.pcap
tools/fingerprint.sh impacket.pcap   # diff the two outputs
```

Add a third capture of a **real Windows client** doing the same operation to see
which side actually matches Windows (that capture needs a Windows host, which the
current lab does not have — see the caveat at the end).

## Findings (lab: Samba 4.19, 2026-10-30)

### SMB2 NEGOTIATE request

| Field | DotNetPacket (.NET) | stock impacket | Note |
| --- | --- | --- | --- |
| Capabilities | `0x0000006f` (DFS, LEASING, LARGE_MTU, MULTI_CHANNEL, DIRECTORY_LEASING, ENCRYPTION) | `0x00000040` (ENCRYPTION only) | **Strong impacket tell.** A real Win10/11 client advertises ~`0x6f`; impacket advertises only ENCRYPTION. |
| **NegotiateContextCount** | **5** (Preauth, Encryption, Compression, Netname, Signing) | **2** (Preauth, Encryption) | **Strong impacket tell** (updated 2026-11-25). A modern Windows 10/11 client sends five contexts; impacket sends two and does not define the Signing context. See the dedicated section below. |
| Encryption ciphers | AES-128-GCM, AES-128-CCM, **AES-256-GCM, AES-256-CCM** (4, Windows order) | AES-128-CCM **only** (1) | Windows offers all four (incl. AES-256); impacket offers one CCM cipher. See the dated cipher-list note below. |
| Dialects | 2.0.2 … 3.1.1 | 2.0.2 … 3.1.1 | same |
| Preauth integrity | SHA-512 | SHA-512 | same |
| ClientGuid | **stable per-machine** (derived from /etc/machine-id; same across connections) | random per process/connection | **impacket tell (2026-11-30).** A real Windows host keeps one MachineGuid; impacket's changes every run, so "the ClientGuid changes per connection from one host" flags impacket, not a real client. Pin with `-client-guid`. |

### SMB2 NEGOTIATE contexts — the five-vs-two tell (`smb2-negotiate`) — 2026-11-25

A current Windows 10/11 client sends **five** SMB2 negotiate contexts (MS-SMB2 2.2.3.1),
8-byte aligned, in a fixed order. DotNetPacket now sends exactly that set; stock impacket
(v0.13.1) sends **two**. Captured against the same Samba DC, dissected with `tshark -O smb2`:

| Negotiate context (type) | DotNetPacket (.NET) | stock impacket | Note |
| --- | --- | --- | --- |
| PREAUTH_INTEGRITY (0x1) | SHA-512, 32-byte salt | SHA-512, 32-byte salt | same |
| ENCRYPTION (0x2) | AES-128-GCM, AES-128-CCM, AES-256-GCM, AES-256-CCM | AES-128-**CCM only** | Windows offers all four (incl. AES-256) |
| COMPRESSION (0x3) | LZNT1, LZ77, LZ77+Huffman, Pattern_V1; Flags=CHAINED | **not sent** | **impacket tell** — no compression advertised |
| NETNAME (0x5) | the dialed host (UTF-16LE) | **not sent** | **impacket tell** — Windows always announces the dialed name |
| SIGNING (0x8) | AES-128-GMAC, AES-128-CMAC | **not sent** (impacket doesn't even define it) | **impacket tell** — no signing-algorithm negotiation |
| `NegotiateContextCount` | **5** | **2** | the single clearest discriminator |

**Detection takeaway:** "SMB 3.1.1 offered with only two negotiate contexts", or "no
SIGNING_CAPABILITIES / COMPRESSION_CAPABILITIES / NETNAME context present", keys on impacket
(and most other non-Windows tooling) while *not* firing on a real Windows client — the exact
brittleness this project studies. DotNetPacket now sits on the Windows side of that line. The
contexts are settable, so a specific build's profile can be reproduced (e.g. a pre-2004 Win10
client that omits SIGNING_CAPABILITIES). Verified no crypto regression: the preauth-integrity
hash folds in the new context bytes automatically, so the signed SESSION_SETUP and a sealed
`smb2-ls sysvol` (keys derived from that hash) still succeed.

### SMB2 encryption cipher list — one-CCM tool tell vs the Windows four (`smb2-negotiate`) — 2026-12-17

Inside the ENCRYPTION context, the cipher list itself is a fingerprint. impacket hardcodes a
**single** cipher — `CipherCount = 1`, `Ciphers = \x01\x00` = **AES-128-CCM only** — and its SMB3
transform only ever does AES-CCM. A modern Windows 11 / Server 2022 client advertises **all four**
ciphers in the documented built-in "Cipher suite order":

| # | cipher id | Windows (and DotNetPacket) | stock impacket |
| --- | --- | --- | --- |
| 1 | `0x0002` AES-128-GCM | ✓ | — |
| 2 | `0x0001` AES-128-CCM | ✓ | ✓ (its only one) |
| 3 | `0x0004` AES-256-GCM | ✓ | — |
| 4 | `0x0003` AES-256-CCM | ✓ | — |

DotNetPacket now offers the full four-cipher list in that order (`Smb2NegotiateRequest.Ciphers`),
and the SMB3 TRANSFORM path (`Smb2Transform` + `Smb2Crypto`) already keys off whichever cipher the
server selects, AES-256-GCM/CCM included (key length from `Smb2Transform.KeyBits`). So this is both a
divergence from impacket (four ciphers incl. AES-256, vs one CCM) and a match to Windows. AES-256 was
added to SMB 3.1.1 in Windows 11 / Server 2022; the order is Microsoft's documented default (the
Lanman Workstation "Cipher suite order" GPO). Verified live against the Samba lab (`neg445.pcap` /
`seal445.pcap`): Wireshark shows the client `CipherCount: 4` in exactly that order; the DC selects
`AES-128-GCM`; and a sealed `smb2-ls sysvol -smb3-seal` produces 12 SMB2 TRANSFORM_HEADER messages and
returns the listing — encryption end-to-end intact. **Detection takeaway:** "SMB 3.1.1 ENCRYPTION
context offering a single AES-128-CCM cipher" keys on impacket while never firing on a real Windows
client that offers four (and no AES-256 support at all is itself a pre-Win11/Server-2022 or tool
tell). The list is settable, so a specific client profile can be reproduced.

### SMB2 CREATE contexts on a file open (`smb2-cat`) — 2026-11-29

A modern Windows client attaches create contexts to a CREATE that opens a file (MS-SMB2 2.2.13.2).
Captured against the same Samba share, dissected with `tshark -O smb2`:

| CREATE create-context | DotNetPacket (.NET) | stock impacket | Note |
| --- | --- | --- | --- |
| SMB2_CREATE_REQUEST_LEASE_V2 ("RqLs") | sent (RWH on a file, RH on a directory; Oplock=LEASE) | **not sent** | **impacket tell (2026-11-30)** — Windows requests a lease on essentially every open |
| SMB2_CREATE_QUERY_MAXIMAL_ACCESS_REQUEST ("MxAc") | sent (0-length data) | **not sent** | **impacket tell** — Windows asks for effective access on the open |
| SMB2_CREATE_QUERY_ON_DISK_ID ("QFid") | sent | **not sent** | **impacket tell** — Windows asks for the on-disk FileId/VolumeId |
| SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 ("DH2Q") | available, **off by default** (needs a lease/oplock to be realistic) | not sent | Windows sends it with a lease; shipping it alone would be an unrealistic combination |
| `CreateContextsLength` | non-zero (two contexts) | **0** (no contexts) | the discriminator |

impacket's `createFile`/`smbclient` send a CREATE with an empty context list; DotNetPacket sends
MxAc + QFid like Windows, so a detection keying on "file open with no create contexts" flags impacket
but not a real client. The server's MxAc/QFid **response** contexts are parsed (`smb2-cat` prints the
MaximalAccess mask and on-disk id). Named-pipe opens (DCERPC over IPC$) deliberately omit these
disk-oriented contexts, matching how Windows opens a pipe.

### SMB2 signing algorithm — AES-GMAC vs AES-CMAC — 2026-11-29

| Aspect | DotNetPacket (.NET) | stock impacket | Note |
| --- | --- | --- | --- |
| SIGNING_CAPABILITIES offered | AES-GMAC, AES-CMAC | **none** (context not sent) | impacket never negotiates a signing algorithm |
| Signing algorithm used | **AES-128-GMAC** when the server selects it, else AES-128-CMAC | always AES-128-CMAC | a server that honours the context picks GMAC for DotNetPacket, CMAC for impacket — an observable per-session difference, and DotNetPacket matches what a Win11/Server-2022 session uses |

(DotNetPacket implements both GMAC and CMAC and follows the server's selection; impacket implements
only CMAC, which is consistent with it not advertising the context.)

### SMB2 credit model — charge/request per PDU (`smb2-cat` of a large file) — 2026-11-29

| Aspect | DotNetPacket (.NET) | stock impacket | Note |
| --- | --- | --- | --- |
| CreditCharge on large READ/WRITE/IOCTL | `1 + (payload-1)/65536` (e.g. 16 for a 1 MiB read) | same (multi-credit) | both follow MS-SMB2 3.1.5.2 and Windows; DotNetPacket **previously sent 1** (a tell and, on large-MTU, a protocol error) — now closed |
| CreditRequest | ramps to keep a window (NEGOTIATE 1 → SESSION_SETUP 127 → maintain ~128) | ramps to 127 after the first few PDUs | both ramp like a real client; DotNetPacket previously sent a flat 1 |
| READ chunk size | up to 1 MiB (capped by MaxReadSize) | up to the negotiated max | a large read is a few big round-trips, like Windows, not many 64 KiB reads |

The old flat `CreditCharge=1` / `CreditRequest=1` was a DotNetPacket-specific signature (and wrong on a
large-MTU connection). The model now converges with both impacket and Windows. Captured live: a 2 MB
`smb2-cat` read dissects as READ CreditCharge 16 then 15 with the per-PDU CreditRequest ramping
(`smb2.credit.charge` / `smb2.credits.requested`).

### SMB2 QUERY_DIRECTORY information class (`smb2-ls`) — 2026-12-17

A real Windows client (Explorer, `dir`, the CopyFile engine) enumerates a directory with
**FileIdBothDirectoryInformation (0x25)** — it wants the 8.3 short name and the 8-byte on-disk FileId
alongside each entry. impacket does **not** use 0x25 at all: its `smb3structs` define only
`FILE_DIRECTORY_INFORMATION` (0x01), `FILE_BOTH_DIRECTORY_INFORMATION` (0x03) and
`FILE_NAMES_INFORMATION` (0x0C), and its `queryDirectory` defaults to 0x0C (names only).

| QUERY_DIRECTORY `FileInformationClass` | DotNetPacket (.NET) | stock impacket | Note |
| --- | --- | --- | --- |
| class requested | **FileIdBothDirectoryInformation (0x25)** | 0x01 / 0x03 / 0x0C (never 0x25) | 0x25 is the Windows default; impacket cannot emit it |
| per-entry extras parsed | ShortName (8.3) + FileId | n/a | we parse the richer layout and surface the FileId |

DotNetPacket previously defaulted to `FILE_DIRECTORY_INFORMATION` (0x01) — valid, but it matched one of
impacket's minimal classes rather than a real client. Now the default is 0x25 and the response parser is
class-aware (0x01/0x03/0x25 share the time/size/attribute header and differ only in the fixed fields
between `FileNameLength` and `FileName`). Verified live against Samba: `smb2-ls` lists the share and
Wireshark dissects the request as `Info Level: SMB2_FIND_ID_BOTH_DIRECTORY_INFO (37)`. Detection signal:
the directory-enumeration info class is a clean request-side discriminator — Windows/DotNetPacket send
0x25, impacket sends 0x0C/0x01/0x03.

### NTLMSSP (inside SESSION_SETUP)

| Field | DotNetPacket (.NET) | stock impacket | Note |
| --- | --- | --- | --- |
| Type 1 NegotiateFlags | `0xe2888237` (SEAL + KEY_EXCH + VERSION + **OEM**) | `0xe0888235` (SEAL + KEY_EXCH) | **near-match (2026-12-17); OEM added 2026-12-18.** Both set SEAL + KEY_EXCH; DotNetPacket additionally sets NEGOTIATE_VERSION (it also sends the Version block, which impacket omits) and, as of 2026-12-18, NEGOTIATE_OEM (`0x2`) on the Type 1 like Windows (impacket is UNICODE-only). Previously `0xa2888215` (no KEY_EXCH) — a .NET tell; see the dated notes below. |
| Type 3 EncryptedRandomSessionKey | present (RC4-wrapped random key); SMB session key = that key | present | **convergence (2026-12-17).** Windows and impacket both do NTLM key exchange; DotNetPacket previously used the raw NTLMv2 base key as the SMB session key. |
| Type 3 SPNEGO mechListMIC | **sealed** GSS signature (8-byte checksum RC4-encrypted) | sealed | matches now that SEAL + KEY_EXCH are negotiated; see the dated note. |
| Type 1 **Version block** | `10.0.19041` (NTLM rev 15) | **absent** | **Strong impacket tell.** A real Windows client always sends the OS version; impacket omits it entirely. |
| Type 3 Version block | `10.0.19041` | absent | same |
| Type 3 MIC | present | present | both send a MIC |
| Type 3 target info `MsvAvTargetName` | `cifs/<server-dns-name>` | `cifs/<server-dns-name>` | **convergence (2026-11-29).** Both match Windows; DotNetPacket previously **omitted** this pair, which was its own tell — now closed. |
| Type 3 target info `MsvAvChannelBindings` | all-zero 16-byte token (0x000A) | **not sent** on plain SMB | **impacket tell (2026-12-17).** A real Windows SMB client's NTLM SSPI always emits an all-zero MsvAvChannelBindings on a non-TLS channel ([MS-NLMP] 2.2.2.1); impacket sends the pair only when a caller passes an explicit binding (its EPA relay paths). See the dated note below. |
| Type 3 Workstation | NetBIOS-shaped host name (uppercase, ≤15, e.g. `VM`) | empty by default | **2026-12-17.** impacket leaves the workstation empty; a real Windows client sends its uppercase NetBIOS computer name. DotNetPacket previously sent `Environment.MachineName` verbatim — a lowercase/long .NET-on-Linux host name was its own platform tell; now shaped to a NetBIOS-legal name (consistent with the stable SMB2 ClientGuid). |

### NTLM key exchange on the SMB login — the exported session key + sealed mechListMIC (`smb2-login`) — 2026-12-17

A real Windows SMB client authenticates with **NTLM key exchange**: the Type 1/Type 3 set
`NEGOTIATE_KEY_EXCH` (and `NEGOTIATE_SEAL`), the client generates a random 16-byte
**ExportedSessionKey**, RC4-wraps it under the KeyExchangeKey (= the NTLMv2 SessionBaseKey) into the
Type 3's `EncryptedRandomSessionKey` field, and the **SMB session key is that random key** — not the
raw NTLMv2 base key. impacket does the same. DotNetPacket's SMB path previously skipped key exchange
(flags `0xa2888215`, no `EncryptedRandomSessionKey`), so its SMB session key was the base key — a shape
matching **neither** Windows nor impacket, i.e. a .NET-client tell. (It was dropped originally to keep
the SPNEGO mechListMIC deterministic.)

The subtlety that makes this more than a flag flip: once `NEGOTIATE_SEAL` is negotiated, the SPNEGO
**mechListMIC must be a *sealed* GSS signature** — its 8-byte HMAC-MD5 checksum is RC4-encrypted with
the client sealing key's keystream (MS-NLMP 3.4.4.1), not a plain MIC. Sending key exchange with an
*unsealed* mechListMIC gets `STATUS_ACCESS_DENIED` from Samba (observed). DotNetPacket now produces the
sealed MIC via the same `NtlmSecurityContext` it uses for DCERPC sign/seal
(`Wrap(mechTypes, toSeal: null)` at seq 0). The SMB 3.1.1 signing/encryption keys then derive from the
exported key on both sides. Verified live against the Samba lab (`kx2.pcap`): Wireshark shows the Type 3
with `Negotiate Key Exchange: Set`, a 16-byte `Session Key`, and a sealed `mechListMIC`
(`0100…<encrypted checksum>…00000000`); SPNEGO `negResult: accept-completed`; SESSION_SETUP returns
`0x00000000`; and a **signed** `smb2-ls sysvol` (signing key derived from the exported key) returns the
listing — proving both sides agree on the random key. **Detection takeaway:** this closes a .NET tell —
an SMB NTLM login that omits `EncryptedRandomSessionKey`/`NEGOTIATE_KEY_EXCH` looks like neither Windows
nor impacket.

### NTLMv2 MsvAvChannelBindings — the all-zero token Windows always sends (`smb2-login`) — 2026-12-17

Inside the Type 3 NTLMv2 response's target-info AV list, a real Windows SMB client's NTLM SSPI always
appends an **MsvAvChannelBindings** pair (AV id `0x000A`, 16 bytes). On a non-TLS channel — plain
SMB over TCP — the value is the documented **all-zero** token: [MS-NLMP] 2.2.2.1 defines an all-zero
MD5 hash as the signal for "no channel bindings", and Windows fills exactly that in when the
authentication is not TLS-bound (confirmed on Windows 10/11; the native client sends it on SMB and
RPC alike). impacket's `computeResponseNTLMv2` only adds the pair when the caller passes a non-empty
`channel_binding_value` (its EPA relay paths for LDAPS/HTTPS) — so on an ordinary SMB login impacket
sends **no** MsvAvChannelBindings at all. Its absence is therefore an impacket/non-Windows tell.

DotNetPacket now emits the all-zero 16-byte pair on the SMB/SPNEGO login path
(`NtlmClient.IncludeChannelBindings`, turned on by `Smb2Client`); the DCERPC sign/seal, LDAP and relay
paths are intentionally left on their established impacket-mirroring blobs until each is separately
validated (a wrong non-zero binding would break an EPA-enforcing target, and the relay path must
forward the victim's own bytes). The pair sits in the target info that feeds the NTProofStr, so the
server recomputes over it transparently. Verified live against the Samba lab (`cbt445.pcap`):
Wireshark shows `Channel Bindings (0x000a)`, length 16, value `00000000000000000000000000000000`,
immediately followed by `Target Name: cifs/vm.lab.local`, and `smb2-login` still reaches Round 2
`STATUS_SUCCESS` / AUTHENTICATED. **Detection takeaway:** "NTLMv2 SMB AUTHENTICATE with no
MsvAvChannelBindings pair" keys on impacket (and most non-Windows tooling) while never firing on a
real Windows client, which always includes it.

### NTLMSSP_NEGOTIATE_OEM on the Type 1 — the charset capability Windows offers and impacket omits — 2026-12-18

The NTLMSSP NEGOTIATE (Type 1) advertises which character sets the client supports. A real Windows
SSPI client offers **both** `NTLMSSP_NEGOTIATE_UNICODE` (`0x1`) and `NTLMSSP_NEGOTIATE_OEM` (`0x2`) —
the MS-NLMP §4.2.1 worked NEGOTIATE example carries `NTLMSSP_NEGOTIATE_OEM`. impacket's Type 1 sets
UNICODE only (`ntlm.py` `NTLMAuthNegotiate.__init__` flag set — no OEM), and DotNetPacket did the same.
DotNetPacket now sets OEM on the Type 1 as well.

| NTLM Type 1 charset flags | DotNetPacket now | was | stock impacket | Windows |
| --- | --- | --- | --- | --- |
| `NEGOTIATE_UNICODE` (0x1) | set | set | set | set |
| `NEGOTIATE_OEM` (0x2) | **set** | not set | not set | set |
| resulting Type 1 flag word (SMB/DCERPC, KEY_EXCH on) | `0xe2888237` | `0xe2888235` | `0xe0888235` | — |

- **Scoped to the Type 1.** OEM is added to the NEGOTIATE flag word only, not to the persistent flag set
  used for the Type 3 AUTHENTICATE. Once the server selects UNICODE (Samba/AD and Windows always do),
  the negotiated charset is Unicode, and a modern Windows AUTHENTICATE carries the agreed UNICODE-only
  charset — so the **Type 3 flags stay `…35` (no OEM)**, and only the Type 1 gains it. Whether a modern
  Windows *Type 3* re-asserts OEM is capture-dependent, so we deliberately leave it off there rather than
  guess. The MIC in the Type 3 covers the remembered Type 1 bytes, so it accounts for the OEM bit.
- **Why it is safe.** OEM is a capability *advertisement*; when the server picks UNICODE (its CHALLENGE
  sets `NEGOTIATE_UNICODE`), the OEM offer is ignored and all strings stay UTF-16LE. Authentication,
  signing and sealing are unaffected.
- **Impacket source:** `impacket/ntlm.py` — `NTLMAuthNegotiate` default flags set `NTLMSSP_NEGOTIATE_UNICODE`
  but not `NTLMSSP_NEGOTIATE_OEM`.
- **DotNetPacket source:** `NtlmClient.CreateNegotiate` (`type1Flags = Flags | NegotiateOem`).
- **Tests:** a unit test pins that the Type 1 flag word has both UNICODE and OEM while the Type 3 flag
  word (offset 60) keeps UNICODE and omits OEM; 360 tests pass. Validated live against the Samba DC:
  `smb2-login` reaches AUTHENTICATED, `rpc-samrdump` (sealed DCERPC) enumerates, and `get-adcomputers`
  (LDAP NTLM sign+seal bind) enumerates — all with OEM offered in the Type 1.
- **Scope note.** This is the one remaining fully-groundable NTLM Type 1 tell; the rest of the NTLM
  client surface (the exact modern-Windows full flag word, SPNEGO mechTypes fronting NEGOEX/Kerberos,
  Type 3 DomainName casing) is capture-dependent and deferred, like PA-PAC-OPTIONS.

## Findings (lab: Samba AD DC, 2026-10-31)

These cover the DCERPC paths added since: authenticated sign/seal, DCERPC over
TCP (`ncacn_ip_tcp`), and the endpoint mapper. Captured with `rpc-samr-tcp` /
`rpc-epm-map` vs impacket's `hept_map` + a sealed samr bind, against the same
Samba AD DC (`tools/lab-addc.sh`).

### DCERPC BIND presentation contexts (`rpc-shares` and every plain-bind call) — 2026-12-01

A modern Windows RPC runtime offers three presentation contexts on a bind (NDR v2 + NDR64 + BTFN);
impacket offers one (NDR v2 only). DotNetPacket offers two (NDR v2 + BTFN) — NDR64 is intentionally
omitted because we have no NDR64 stub encoder: when NDR64 is offered alongside NDR v2, Windows
prefers NDR64 and **rejects** NDR v2, causing `RPC_X_BAD_STUB_DATA` when our NDR v2 stubs land on
the NDR64 context. The explicit NDR64 probe (`rpc-getarch`) still offers NDR64 as a second context
via `SecondTransferSyntax`.

| Bind presentation context | DotNetPacket (.NET) | stock impacket | Real Windows | Note |
| --- | --- | --- | --- | --- |
| ctx 0 — interface / 32-bit NDR v2 | offered (and used) | offered (and used) | offered | the context calls actually run on |
| ctx 1 — interface / 64-bit NDR64 | **not offered** | **not offered** | offered | requires NDR64 stub encoder (not implemented) |
| ctx 1 — Bind Time Feature Negotiation (`6cb71c2c-…`, features `0x03`) | offered | **not offered** | offered (as ctx 2) | **impacket tell** — Windows always offers BTFN |
| `n_context_elem` | **2** | **1** | **3** | DotNetPacket sits between: 2-context bind vs 1 (impacket) vs 3 (Windows) |

We transact over ctx 0 (NDR v2). BTFN is offered for realism (and Samba negotiate-ACKs it).
**The authenticated (NTLMSSP) and Kerberos DCE-style sealed binds offer the same two contexts**
(2027-01-02) — matching the unauthenticated path. For the Kerberos three-leg bind the
`ALTER_CONTEXT` third leg repeats the same context list as the `BIND`.

### DCERPC authenticated BIND — NTLMSSP over RPC (sign/seal)

| Field | DotNetPacket (.NET) | stock impacket | Note |
| --- | --- | --- | --- |
| `n_context_elem` (sign/seal bind) | **2** (NDR v2 + BTFN) | **1** | **impacket tell** — Windows offers 3 (adds NDR64); DotNetPacket omits NDR64 (no stub encoder) (2027-01-02) |
| Type 1 NegotiateFlags | `0xe2888237` | `0xe0888235` | `NEGOTIATE_VERSION` (`0x02000000`) + `NEGOTIATE_OEM` (`0x2`, added 2026-12-18); see the NTLM OEM note. |
| Type 1 / Type 3 Version block | `10.0.19041` (NTLM rev 15) | **absent** | **impacket tell**, same as on the SMB path: impacket sends no OS version; a real Windows client does. |
| SEAL + KEY_EXCH | set | set | both negotiate key exchange and sealing |
| Sealed REQUEST layout | sign whole PDU minus verifier; seal stub only | identical | **durable behavioral signal** — the NTLM2 "sign-all / seal-data" shape is the same in both runtimes |
| `sec_trailer.auth_context_id` | **0** (Windows) | `747920` on the bind, `_ctx+79231` on each request | **new divergence (2026-12-18)** — see below |
| auth-pad fill | **`0x00`** (Windows) | `0xBB` on the request (`0xFF` on the bind) | **new divergence (2026-12-18)** — see below |

### Endpoint mapper `ept_map` request (ncacn_ip_tcp:135)

| Field | DotNetPacket (.NET) | stock impacket | Note |
| --- | --- | --- | --- |
| Protocol tower (5 floors, 75-byte octet string) | identical | identical | interface UUID + NDR + RPC-CO + TCP + IP floors are byte-for-byte the same |
| `obj` referent id | `0x00020000` (first pointer; later pointers `+4`) | `0x00000001` | DotNetPacket assigns referents sequentially from `0x00020000` incrementing by 4, the MIDL / Windows scheme; impacket uses its own numbering. Both non-null; server accepts either. |
| NDR conformant-struct pad fill | `0x00` | `0xAB` | **impacket tell.** impacket fills NDR alignment padding with `0xAA/0xBB`-family bytes; DotNetPacket zero-fills (closer to Windows). |
| `max_towers` requested | `1` | `4` | cosmetic request-size difference |

### Endpoint mapper `ept_map` response (server-side tell)

| Field | value on Samba DC | on Windows | Note |
| --- | --- | --- | --- |
| Returned tower host floor (IP) | `0.0.0.0` | the server's actual address | A **server** fingerprint (not a client one): Samba's mapper returns `0.0.0.0`, Windows returns the real IP. Useful for telling the responder apart, independent of the client. |

### DCERPC sec_trailer `auth_context_id` + auth-pad fill — tool tells vs Windows (`rpc-shares-sealed`, `dcsync`) — 2026-12-18

The 8-byte `sec_trailer` (auth verifier header, MS-RPCE 2.2.2.11) carries an
`auth_context_id` that pairs the verifier with the security context it belongs
to, and sealed/signed PDUs prepend an alignment pad before the trailer. Two of
those bytes were per-runtime tells, and ours was a third distinct value — now
aligned to what a real Windows SSPI client emits.

| Field | DotNetPacket (.NET) now | was | stock impacket | real Windows |
| --- | --- | --- | --- | --- |
| `sec_trailer.auth_context_id` | **`0`** | random 32-bit per run | `747920` (`0x000B69D0`) on the BIND; `_ctx + 79231` (= `79231` for the first context) on every REQUEST | **`0`** for the single/primary security context on the connection |
| auth-pad fill (stub→4-byte alignment) | **`0x00`** | `0xBB` | `0xBB` on the request (`rpcrt.py` `_transport_send`: `pduData += b'\xBB'*pad`); `0xFF` only on the BIND (`rpcrt.py` `bind`) | **`0x00`** (zero-fill) |

- **Why this is safe.** `auth_context_id` only has to be *consistent* within a
  connection so the receiver can pair a verifier with its context; `0` is the
  correct id when a client opens exactly one context, which is what every one
  of our sealed/signed binds does. The pad bytes are explicitly **ignored on
  receipt** (MS-RPCE 2.2.2.11), so their value never affects correctness — it is
  pure fingerprint surface.
- **Detection value.** impacket's `auth_context_id` is a pair of famous
  constants (`747920` on the bind, `79231`-offset on requests) that a detection
  can key on directly; our old random value was itself a .NET-only signal (a
  fresh 32-bit number each run, and never Windows' `0`). The pad fill is a
  different shape: on the **request** PDU impacket fills `0xBB` and our old value
  `0xBB` *matched* it, so moving to `0x00` diverges from impacket toward Windows
  (impacket uses `0xFF` only on the BIND pad, not the request). Matching Windows
  on both the context id and the pad removes an auth_context_id tell and converts
  a request-pad byte that had matched impacket into a Windows-matching one, so the
  sealed-RPC traffic diffs cleanly against a real client.
- **Impacket source:** `impacket/dcerpc/v5/rpcrt.py` — `('auth_ctx_id','<L=747920')`
  (sec_trailer default), `sec_trailer['auth_ctx_id'] = self._ctx + 79231`
  (per-request); the request auth pad is `rpc_packet['pduData'] += b'\xBB'*pad`
  (`_transport_send`), while `packet['pduData'] += b'\xFF'*pad` is the BIND pad.
- **DotNetPacket source:** `DcerpcPipe.cs` (`_authContextId = 0`),
  `DcerpcRequest.cs` (pad fill `0x00`).

### DumpNTLMInfo credential-less recon (`smb-ntlminfo`, SMB2 path) — 2026-11-05

Both tools pull the same host facts from the server's NTLM CHALLENGE (NetBIOS name `VM`,
domain `LAB`, DNS `lab.local` / `vm.lab.local`, OS `Windows NT 6.1 Build 0`) and both get
`Null Session = True`. The difference is entirely in *our* request shape:

| Field | DotNetPacket (`smb-ntlminfo`) | stock impacket (`DumpNTLMInfo.py`) | Note |
| --- | --- | --- | --- |
| SMB2 NEGOTIATE dialects offered | 2.0.2, 2.1, 3.0, 3.0.2, **3.1.1** (+ 3.1.1 negotiate contexts) | 2.0.2, 2.1, 3.0 + an SMB2 **wildcard (`0x02ff`)** probe | **impacket tell.** Its custom `SMB2Negotiate` hardcodes a dialect list capped at 3.0, so the DC selects **SMB 3.0**; DotNetPacket offers the full modern set and the DC selects **SMB 3.1.1**, like a real Win10/11 client. |
| Negotiated dialect (result) | **3.1.1** | **3.0** | direct consequence of the row above — a rule keying on "NTLM-recon that lands on SMB 3.0 with a `0x02ff` wildcard offer" catches impacket, not DotNetPacket or a real client. |
| Null-session AUTHENTICATE (Type 3) | NT response empty, LM `00`, user NULL, `NEGOTIATE_ANONYMOUS` | NT response empty, LM `00`, user NULL | **same** — a true anonymous bind looks identical in both (and in Windows); the anonymous shape is not a usable tell. |
| SMBv1 probe | one SMB1 NEGOTIATE offering only `NT LM 0.12` | same | both detect SMBv1 the same way (server answered → enabled). |

The takeaway mirrors the other SMB findings: the **host-disclosure result is identical**
(it comes from the server), while impacket's **limited dialect offer** is the fingerprint —
and DotNetPacket diverges from it by looking *more* like Windows, not by evasion.

### Get-GPPPassword SYSVOL crawl (`gpp-passwords`) — 2026-11-05

Both tools authenticate, crawl the share for `*.xml`, and decrypt any `cpassword` with the
same published GPP key — recovering byte-identical plaintext (`Passw0rd!Lab` from a planted
Groups.xml). The decryption is offline and identical; the wire difference is the transport:

| Aspect | DotNetPacket (`gpp-passwords`) | stock impacket (`Get-GPPPassword.py`) | Note |
| --- | --- | --- | --- |
| SMB3 encryption of the crawl | **off** — all 112 SMB2 messages cleartext (signed) | **on** — 168 `SMB2_TRANSFORM` (encrypted) messages; tree/filenames opaque to tshark | **Biggest difference.** impacket encrypts the whole SYSVOL crawl, so a network sensor cannot see which files are read or that a cpassword crossed the wire. Ours is observable by design (lab-first) — and reflects the known SMB3-encryption gap (tracked in PORTING_STATUS). A *real* Windows client would encrypt when the server offers it, so here impacket is closer to Windows; the SOC should treat the cleartext crawl as a lab convenience, not the on-wire truth. |
| Negotiated dialect | SMB 3.1.1 | SMB 3.1.1 | same (unlike DumpNTLMInfo, this path uses the full modern negotiate in both) |
| Pre-crawl `srvsvc` share enumeration | not sent | `list_shares()` (NetrShareEnum over IPC$) before crawling | cosmetic recon step impacket prints; not part of the GPP read itself |
| Directory walk | BFS QUERY_DIRECTORY from the share root, READ each `*.xml` | BFS `listPath` + `getFile` (streamed, no mount) | same behavioral shape |
| cpassword decryption | AES-256-CBC, published key, zero IV, offline | identical | the key is public (MS14-025); not a secret and not on the wire |

The durable detection signal here is **behavioral and partly host/endpoint-side**: an
authenticated client doing a recursive SYSVOL walk that opens GPP `*.xml` files. On the wire
that is only visible when the session is unencrypted; against an encrypting client (impacket
or Windows) the network sees an SMB3 session to SYSVOL and little else, so GPP-cpassword
detection leans on SYSVOL file-access auditing / the file content at rest rather than payload
inspection.

### GetADComputers LDAP search (`get-adcomputers`) — 2026-11-05

No stock-impacket diff was possible here: this Samba lab **rejects impacket's NTLM-over-LDAP
bind with `data 52e`** (SMB NTLMv2 with the same credentials succeeds — an environment quirk,
not an impacket bug), so impacket never reaches the search. DotNetPacket binds **simple** over
389 (the lab was set to `ldap server require strong auth = no` to allow it) and the SearchRequest
was instead validated against Wireshark's LDAP dissector:

| Aspect | DotNetPacket (`get-adcomputers`) | Note |
| --- | --- | --- |
| Bind | simple bind, UPN `user@domain`, password in `simple [0]` | lab path. A real/default DC requires sign/seal or LDAPS; impacket uses NTLM-sealed bind (deferred here, and un-validatable on this lab). The *search* that follows is identical regardless of bind. |
| SearchRequest | base `dc=lab,dc=local`, scope wholeSubtree, deref never, filter `(&(objectCategory=computer)(objectClass=computer))`, attrs sAMAccountName/dNSHostName/operatingSystem/operatingSystemVersion | Wireshark decodes it exactly as intended; the BER (context-tagged `and [0]` of two `equalityMatch [3]`, attrs as `SEQUENCE OF OCTET STRING`) is what any RFC-4511 encoder — impacket's `ldapasn1` included — emits for this filter. |
| Paging | none (unpaged) | impacket sends a `SimplePagedResultsControl(size=100)`; ours omits it. On a large directory this is a visible difference (no `1.2.840.113556.1.4.319` control, single result set). Tracked as deferred. |

The durable detection signal is the **search shape**: an authenticated client doing a subtree
search for `(&(objectCategory=computer)(objectClass=computer))` returning OS/DNS attributes —
identical whatever the bind or runtime. Visible on the wire only for an unencrypted bind (ours);
an NTLM-sealed or LDAPS bind (impacket / a real client) hides the filter and results, pushing
detection to LDAP server-side query logging.

### GetADUsers LDAP search (`get-adusers`) — 2026-11-06

Same bind situation as GetADComputers (simple bind; impacket's NTLM LDAP bind fails `data 52e`
on this lab), so the diff is again at the search layer, and again validated by hand + Wireshark +
server acceptance rather than an impacket capture. Two filters, both accepted by the DC
(searchResDone resultCode 0):

| Mode | Filter sent | Note |
| --- | --- | --- |
| default | `(&(sAMAccountName=*)(mail=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))` | mirrors impacket — present + `not [2]` + `extensibleMatch [9]` (matchingRule `1.2.840.113556.1.4.803`, type `userAccountControl`, value `2`). Note Wireshark's LDAP dissector hits a recursion-depth assertion on the extensibleMatch and won't render it, but the raw BER is exactly the MatchingRuleAssertion and the server honours it. |
| `all` | `(&(sAMAccountName=*)(objectCategory=user))` | lists every user object. |

Attributes requested (both): `sAMAccountName`, `pwdLastSet`, `mail`, `lastLogon` — identical to
impacket. The only cosmetic nit: impacket's default filter string literally spells
`UserAccountControl`; LDAP attribute names are case-insensitive, so the chosen case is not a
usable fingerprint. Detection takeaway is the same as GetADComputers: the durable signal is the
**user-enumeration search shape**, visible only when the bind is unencrypted.

### GetLAPSPassword LDAP search (`get-laps`) — 2026-11-06

Same simple-bind lab path as the other LDAP examples. The LAPS search filter
`(&(objectCategory=computer)(|(msLAPS-EncryptedPassword=*)(ms-MCS-AdmPwd=*)(msLAPS-Password=*)))`
and the six LAPS attributes are identical to impacket; the DC accepted the search (searchResDone
resultCode 0) and returned nothing (Samba carries no LAPS schema). Wireshark confirmed the nested
`and`/`or`/`present` structure. The one deliberate divergence is at the decrypt layer, not the
wire: impacket decrypts `msLAPS-EncryptedPassword` (DPAPI-NG / MS-GKDI), while this port observes
and reports the blob but does not decrypt it (deferred). The cleartext paths (ms-Mcs-AdmPwd,
msLAPS-Password JSON) are read directly, identically to impacket. Detection signal: a client
searching computer objects for LAPS attributes — visible on the wire only for an unencrypted bind.

### GetNPUsers AS-REP roast (`get-npusers`) — 2026-11-06

The new Kerberos path. The LDAP discovery half is the usual simple-bind + extensible-match
search; the diff of interest is the **AS-REQ** we put on TCP/88. Wireshark decodes it identically
to what impacket sends:

| Field | DotNetPacket AS-REQ | Note |
| --- | --- | --- |
| kdc-options | `40810010` (forwardable + renewable + canonicalize + renewable-ok) | the Windows logon set — **diverges** from impacket's `50800000` (see the dated kdc-options note below) |
| pa-data | single `PA-PAC-REQUEST` (include-pac TRUE) | same |
| etype | `[23]` (RC4-HMAC) first, AES256/128 on `KDC_ERR_ETYPE_NOSUPP` | same two-step as impacket |
| cname / sname / realm | `roastme` / `krbtgt/LAB.LOCAL` / `LAB.LOCAL`, NT-PRINCIPAL | same |

Both tools get the **same** reply from this lab: `KRB-ERROR KDC_ERR_PREAUTH_REQUIRED` — the
Samba 4.19 KDC does not honour `UF_DONT_REQUIRE_PREAUTH`, so no pre-auth-less AS-REP is produced
here for either runtime (a real Windows DC would return the roastable AS-REP). The detection
signal is the **AS-REQ with no encrypted pre-auth for a TGT** — identical on the wire whatever the
runtime; the roast hash only appears when the target DC actually allows it. A real Windows capture
would add the AS-REP side as the third column.

### getTGT AS exchange with pre-auth (`kerb-tgt`) — 2026-11-06

The TGT foundation. Our AS-REQ carries a PA-ENC-TIMESTAMP (RC4-HMAC) + PA-PAC-REQUEST, same as
impacket's getTGT; Wireshark decodes it as `krb-as-req` with both pa-data, and the KDC returns a
`krb-as-rep`. Both DotNetPacket and impacket obtain a TGT for the same account, and the recovered
RC4 session key decrypts cleanly. The RC4-HMAC crypto (string-to-key, encrypt/decrypt, key-usage
mapping) is **byte-for-byte identical to impacket's `_RC4`** (known-answer tests), so there is no
client fingerprint to distinguish the runtimes here — the diff, when a Windows capture lands, will
be the **etype choice** (we request RC4; a modern Windows client prefers AES256) and the pa-data
ordering, not the crypto. Detection signal: an AS-REQ with PA-ENC-TIMESTAMP for a TGT — normal
Kerberos, so detection keys on context (volume, source), not the bytes.

### GetUserSPNs Kerberoast (`get-userspns`) — 2026-11-06

A rare case where **DotNetPacket is more correct than impacket, and it shows on the wire.** Both
build a TGS-REQ whose PA-TGS-REQ wraps an AP-REQ (the TGT + an authenticator). The difference is
the **authenticator checksum over the KDC-REQ-BODY**:

| | DotNetPacket (`get-userspns`) | stock impacket (`GetUserSPNs.py`) |
| --- | --- | --- |
| TGS authenticator `cksum [3]` | **present** — HMAC-MD5 (cksumtype -138) over the req-body, key usage 6, per RFC 4120 5.5.1 | **absent** — impacket omits it |
| Result on this Samba 4.19 (Heimdal) KDC | service ticket returned; `$krb5tgs$` hash produced and verified to crack to the service password | `KRB_AP_ERR_INAPP_CKSUM` (error 50) — **fails to roast** |

Against real Windows AD impacket's omission is tolerated, which is why it normally works; the
stricter Heimdal KDC rejects it. DotNetPacket includes the checksum a real Windows client sends,
so it is both RFC-correct and succeeds here. Everything else matches: kdc-options `40810010`,
sname as the SPN (NT-SRV-INST), RC4 etype, and the `$krb5tgs$` format (incl. the `:`→`~` in the
SPN) is byte-compatible with impacket's. Detection signal: a flurry of TGS-REQs for many SPNs from
one client — behavioral, independent of the checksum nuance.

### Kerberos SMB login with AES-256 (`-k`) — 2026-11-16

The headline parity feature: `-k` now authenticates to SMB with **AES-256** (impacket's default),
not just RC4. Capture: `dotnetpacket-kerberos-aes256.pcap`. The full exchange on the wire matches a
modern Windows/impacket client:

| Stage | DotNetPacket (`-k`, password) | Note |
| --- | --- | --- |
| AS probe | AS-REQ etype `[18, 17, 23]`, no pre-auth | same list + order impacket offers (AES-256 first) |
| KDC reply | `KDC_ERR_PREAUTH_REQUIRED` + PA-ETYPE-INFO2 (etype 18, salt `LAB.LOCALAdministrator`) | we read the salt from here, as impacket does |
| AS-REQ #2 | PA-ENC-TIMESTAMP encrypted **aes256-cts-hmac-sha1-96**, etype `[18, 17, 23, 24]` | key = RFC 3962 string-to-key(password, salt, 4096); we pre-auth with 18 but advertise the full Windows list (see below) |
| TGS-REQ | AP-REQ authenticator + req-body checksum both **AES** (enc usage 7, cksumtype 16 usage 6) | etype-driven by the TGT session key |
| AP-REQ | SPNEGO(MS KRB5) `[APPLICATION 0]{krb5-OID, 0x0001, AP-REQ}`, authenticator usage 11, `mutual-required` | byte-structure unit-tested |
| AP-REP | server returns `krb-ap-rep`; we decrypt EncAPRepPart (usage 12) → **acceptor subkey** | the SMB session key under AES |
| SESSION_SETUP | single round → **STATUS_SUCCESS**; signing key = KDF(AP-REP subkey) | signed `srvsvc` then succeeds |

**The subtle, important finding.** Authenticating is not enough: the first AES attempt reached
`STATUS_SUCCESS` but every *signed* follow-up (TREE_CONNECT, the `srvsvc` pipe) was rejected, and
Samba logged **`Bad SMB2 (sign_algo_id=1) signature for message`**. The earlier RC4 `-k` work had
mis-attributed this to "Samba RC4 PAC hardening" — but AES failed *identically*, which ruled that
out. The real cause is [MS-KILE] 3.1.1.2: when the client requests **mutual authentication** (we do),
the GSS/SMB session key is the **subkey in the server's AP-REP**, not the ticket session key — and
*for AES the two differ* (for RC4 they happen to coincide, which is why RC4 "looked" authenticated).
Keying SMB signing on the recovered AP-REP subkey fixes authorization for **both** RC4 and AES; a
signed `srvsvc NetrShareEnum` now returns the share list, matching an NTLM admin session.

**Crypto fidelity.** The aes128/aes256-cts-hmac-sha1-96 profiles (`AesCtsCrypto`) are verified
**byte-for-byte against stock impacket** (encrypt + keyed-checksum known-answer tests with a fixed
confounder) and against the **RFC 3962 Appendix B** string-to-key vectors; n-fold matches the MIT
krb5 reference (note: the widely-copied `be07…` n-fold value for `"012345678"` is wrong — MIT and
impacket both produce `a928a426e3e36b30`). So there is no client crypto fingerprint separating the
runtimes on the AES path. Detection signal: ordinary Kerberos — AS/TGS/AP-REQ sequences and volume,
not bytes.

### AS-REQ etype list — single-etype tool tell vs Windows logon — 2026-12-17

A real Windows logon advertises a **full ordered etype list** in the AS-REQ req-body — AES-256,
AES-128, RC4-HMAC, RC4-HMAC-EXP (and Microsoft-specific negative etypes) — even though the KDC only
selects one. impacket's `getKerberosTGT` advertises a **single** etype (its `supportedCiphers` is a
one-tuple of the cipher it is using). Our pre-auth AS-REQ used to do the same (`etype [18]`), matching
impacket — a single-etype AS-REQ is therefore an impacket/tool tell.

| AS-REQ req-body `etype` | DotNetPacket (password) | stock impacket getTGT | Note |
| --- | --- | --- | --- |
| list length | **4** (`[18, 17, 23, 24]`) | **1** (e.g. `[18]`) | the discriminator — Windows sends many, impacket one |
| order | AES-256, AES-128, RC4, RC4-EXP | the single cipher used | we match the Windows preference order |
| PA-ENC-TIMESTAMP etype | `18` (the one we pre-auth with) | `18` | the encrypted timestamp is still a single etype in both |

We advertise the list **only on the password path** (`KerberosClient.GetTgt`): there we hold the
password and the KDC still selects the account's strongest etype — exactly the one we pre-authed and
derived a key for (nothing stronger exists for the account, per PA-ETYPE-INFO2), so the enc-part stays
decryptable. Overpass-the-hash (`-hashes` → RC4 only / `-aesKey` → one AES key) deliberately keeps the
single etype it holds a key for: advertising a *stronger* etype there would make the KDC reply in an
etype we cannot decrypt. Verified live against the Samba KDC (`asreq2.pcap`): Wireshark shows the
pre-auth AS-REQ etype list as `eTYPE-AES256/AES128/ARCFOUR-HMAC/ARCFOUR-HMAC-56`, the KDC replies
AES-256, and `kerb-tgt` / `dcsync-k` complete end-to-end. A real Windows client additionally lists
negative Microsoft etypes (e.g. `-135`); we keep to the standard RFC etypes to avoid lab edge-cases —
the standing divergence from impacket (one etype vs many) is the detection point.

### AS-REQ kdc-options — proxiable tool tell vs Windows logon — 2026-12-17

A second fingerprint in the same AS-REQ req-body: the **kdc-options** bit flags. impacket's
`getKerberosTGT` sets `forwardable | proxiable | renewable` → **`0x50800000`**. A real Windows
logon (and Microsoft's own KDC clients) instead request
`forwardable | renewable | canonicalize | renewable-ok` → **`0x40810010`**: it does **not** set
`proxiable`, and it **does** set `canonicalize` (name canonicalization) and `renewable-ok`. Our
AS-REQ builder (`AsReq.cs`, both the no-preauth `Build` and the PA-ENC-TIMESTAMP `BuildPreauth`) used
to emit impacket's `0x50800000`; it now emits the Windows `0x40810010`, matching the value our own
TGS-REQ already used (see GetUserSPNs above, kdc-options `40810010`) — so the whole Kerberos path is
now internally consistent and Windows-shaped.

| kdc-options | DotNetPacket AS-REQ | stock impacket AS-REQ | Windows logon |
| --- | --- | --- | --- |
| value | **`0x40810010`** | `0x50800000` | `0x40810010` |
| proxiable (bit 3) | **off** | on | off |
| canonicalize (bit 15) | **on** | off | on |
| renewable-ok (bit 27) | **on** | off | on |

The `proxiable`-without-`canonicalize` combination is the impacket tell; setting neither-proxiable
nor the two Windows bits is what a Python tool does and a logging DC can key on. Verified live against
the Samba KDC (`kdcopt.pcap`): Wireshark decodes the pre-auth AS-REQ kdc-options as `40810010`
(forwardable / renewable / canonicalize / renewable-ok, proxiable **False**), the KDC still returns a
TGT, and `kerb-tgt` → AES-256 TGT plus `dcsync-k` (getTGT → TGS host/vm → sealed DRSUAPI replication)
both complete end-to-end. Standard, RFC-legal bits only (no Microsoft-proprietary options), so nothing
new breaks in the lab — the divergence from impacket is the detection point.

### AS-REQ sname name-type — NT-PRINCIPAL tool tell vs Windows NT-SRV-INST — 2026-12-17

A third fingerprint in the AS-REQ req-body: the **sname** (the requested service, `krbtgt/REALM`)
carries a `name-type`. impacket's `getKerberosTGT` builds that principal with
`PrincipalNameType.NT_PRINCIPAL` (**1**); a real Windows client requests the TGT service with
`NT-SRV-INST` (**2**, "service and instance", the correct type for a two-label SPN like
`krbtgt/LAB.LOCAL`). DotNetPacket's `AsReq` (both the no-preauth `Build` and the PA-ENC-TIMESTAMP
`BuildPreauth`) used to emit `NT-PRINCIPAL` for the sname like impacket; it now emits **`NT-SRV-INST`**,
matching Windows and matching what our own **TGS-REQ** sname already used (so the Kerberos path is
internally consistent). The **cname** stays `NT-PRINCIPAL` (1), as it should.

| AS-REQ sname `krbtgt/REALM` | DotNetPacket | stock impacket | Windows |
| --- | --- | --- | --- |
| name-type | **NT-SRV-INST (2)** | NT-PRINCIPAL (1) | NT-SRV-INST (2) |

The KDC ignores/normalizes the sname name-type (it resolves by name string), so this is a pure wire
divergence with no behaviour change — a logging DC or Kerberos sensor that records the AS-REQ sname
name-type sees `1` for impacket and `2` for Windows / DotNetPacket. Verified live against the Samba KDC:
`kerb-tgt` still returns an AES-256 TGT and `get-npusers` (which fires the no-preauth AS-REQ after its
LDAP enumeration) completes; the two AS-REQ known-bytes tests were updated (sname `...a003020102...`).

### AS-REQ / TGS-REQ `till` + `rtime` — now+1day tool tell vs the Windows forever sentinel — 2026-12-18

A fourth req-body fingerprint, shared by the AS-REQ and TGS-REQ: the requested ticket end-time
(`till` [5]) and, in the AS-REQ, the requested renew-till (`rtime` [6]). impacket's
`getKerberosTGT`/`getKerberosTGS` set these to `now + timedelta(days=1)`, and DotNetPacket used the
same `now + 1 day` — so the two tools agreed on a value a real Windows logon never sends. A Windows
client requests the fixed far-future sentinel **`20370913024805Z`** (2037-09-13 02:48:05 UTC), the
long-standing "KerbLifetime forever" marker, for both `till` and `rtime`. DotNetPacket now emits that
sentinel from every request builder (`KerberosClient.WindowsForeverTill`): GetTgt / overpass-the-hash,
the ETYPE-INFO2 probe, GetServiceTicket, S4U2self, S4U2proxy, Kerberoast, and the GetNPUsers AS-REP
roast path.

| AS-REQ / TGS-REQ req-body | DotNetPacket now | was | stock impacket | Windows |
| --- | --- | --- | --- | --- |
| `till` [5] | **`20370913024805Z`** | `now + 1 day` | `now + 1 day` | `20370913024805Z` |
| `rtime` [6] (AS-REQ) | **`20370913024805Z`** | `now + 1 day` | `now + 1 day` | `20370913024805Z` |

- **Why it is safe.** `till`/`rtime` are *requested* times only (RFC 4120 §5.4.1); the KDC clamps the
  actual ticket lifetime to account/domain policy. So the far-future request is accepted, not honoured
  verbatim — the returned ticket's endtime is still whatever the DC's policy allows.
- **Detection value.** A one-day requested lifetime is itself a tool signal (no Windows client asks for
  it); the sentinel is what a real logon carries. This also removes a *time-varying* artifact — our old
  value moved with the wall clock, the sentinel is constant like Windows.
- **Impacket source:** `impacket/krb5/kerberosv5.py` — `now + datetime.timedelta(days=1)` in
  `getKerberosTGT`/`getKerberosTGS`.
- **DotNetPacket source:** `KerberosClient.WindowsForeverTill`, used at every request-builder call site.
- **Tests:** the parameterized known-bytes vectors pass an explicit `till`, so they are unchanged; a new
  behavioral test pins the constant and asserts the ASCII `20370913024805Z` lands in both `till` and
  `rtime` of a built AS-REQ. 357 tests pass. Validated live: `kerb-tgt` still returns an AES-256 TGT and
  `get-userspns` completes against the Samba KDC.

### TGS-REQ req-body etype — single-etype tool tell vs the Windows AES-first list — 2026-12-18

The TGS-REQ req-body `etype` [8] is the client's offered cipher list for the *service* ticket. A real
Windows client offers the AES-first list **`[18, 17, 23]`** (AES-256, AES-128, RC4) and lets the KDC
pick the strongest the service account supports. impacket offers an RC4-first *legacy* list
(`[23, 16, 3, cipher.enctype]` — RC4, DES3, DES, then the TGT cipher). DotNetPacket used to send a
**single** etype (the TGT session key's), which is a third, too-minimal shape — a tool tell, since no
real client narrows the offer to one cipher on a normal request.

| TGS-REQ etype [8] | DotNetPacket now | was | stock impacket | Windows |
| --- | --- | --- | --- | --- |
| normal service ticket | **`[18, 17, 23]`** | single etype (TGT's) | `[23, 16, 3, cipher]` (RC4-first) | `[18, 17, 23]` |
| Kerberoast | `[23]` (forced single RC4) | `[23]` | `[23]` | n/a (attack-only) |

- **Kerberoast is deliberately preserved.** `GetUserSPNs`/Kerberoast passes `serviceEtype = RC4 (23)`
  to force a single RC4 service ticket whose enc-part (encrypted with the target account's RC4 key) is
  crackable — that forced single etype is the intended Kerberoast signal and is unchanged. Only the
  *normal* service-ticket path (GetServiceTicket, and the `-k` AP-REQ ticket) now offers the list.
- **Why it is safe.** The TGS-REP enc-part is decrypted with the *TGT* session key (key usage 8),
  independent of the req-body etype, so the reply is always decryptable. The returned service-session
  key etype is whatever the KDC picks from our offer; the `-k` AP-REQ / SMB-signing path already reads
  the ticket's own etype, so an AES-256 service ticket (what the lab DC returns) signs correctly.
- **Impacket source:** `impacket/krb5/kerberosv5.py` `getKerberosTGS` — the RC4-first `etype` list.
- **DotNetPacket source:** `TgsReq.Build` (normal → `Krb5Constants.DefaultEtypes` = `[18,17,23]`;
  Kerberoast → single `serviceEtype`).
- **Tests:** `TgsReqFixed` updated (etype [8] tail `a80b3009020112020111020117`); a new decode test
  asserts the normal path offers `[18,17,23]` and Kerberoast offers `[23]`. 358 tests pass. Validated
  live: `dcsync-k` obtained an **etype-18** service ticket for `host/vm.lab.local` and replicated the
  krbtgt secrets, so the AES-first offer + the `-k` consumption path both work against the Samba KDC.

### Sealed Kerberos LDAP (`-k` for the LDAP tools) — 2026-11-16

Extends `-k` to the LDAP half of the tool (GetADUsers, GetADComputers, findDelegation, …). Capture:
`dotnetpacket-ldap-kerberos-sealed.pcap`. The SASL GSS-SPNEGO bind rides in the clear; afterwards
every LDAP PDU is GSS-wrapped and Wireshark labels them **"SASL GSS-API Privacy"** (confidentiality):

| Stage | DotNetPacket (`-k`) | Note |
| --- | --- | --- |
| bind | `bindRequest` SASL `GSS-SPNEGO`, mechToken = SPNEGO(MS KRB5) AP-REQ for `ldap/<host>` | AES-256 ticket |
| bind resp | `bindResponse success`, serverSaslCreds = SPNEGO(accept-completed **+ AP-REP**) | mutual auth |
| search+ | each PDU = `[4-byte len][CFX Wrap 0x0504 header][sealed ciphertext]`, key usage 24/22 | AES CFX, RFC 4121 |

**The research finding (and a real divergence from impacket).** A Kerberos bind authenticates fine,
but the DC then *seals* the channel, and the seal key is where implementations differ. impacket's
native `ldap.py` sends a **non-mutual** AP-REQ (empty ap-options) and seals with the **ticket session
key**; real Windows AD tolerates this. This Samba 4.19 DC does **not**: it accepts the bind, then
`FIN`s the first sealed search with no reply (the CFX Wrap header's AcceptorSubkey flag is set, but no
acceptor subkey exists). Per **[MS-KILE] 3.1.1.2** the GSS context key for a mutual exchange is the
**AP-REP acceptor subkey**. DotNetPacket therefore requests **mutual auth**, recovers the acceptor
subkey from the AP-REP in the bind's SASL creds, and seals with it — which is both MS-KILE-correct and
accepted by Samba. (We could not cross-check with impacket's own LDAP `-k` here: impacket omits the
TGS authenticator checksum, so its `getKerberosTGS` fails against this Heimdal KDC before it ever
binds — the same `KRB_AP_ERR_INAPP_CKSUM` quirk documented under Kerberoast above.)

**Crypto fidelity.** Both wrap profiles (`KerberosGssContext`) are byte-for-byte equal to impacket
(fixed-confounder known-answer tests): the AES CFX Wrap (`GSSAPI_AES256.GSS_Wrap_LDAP`) and the RC4-HMAC
Wrap (`GSSAPI_RC4.GSS_Wrap_LDAP`, RFC 1964 — the MechIndepToken GSS framing, the `key ^ 0xF0` seal key,
the RC4-encrypted sequence/confounder). So LDAP `-k` now completes the matrix: password/`-aesKey` seal
with AES, `-hashes` (overpass-the-hash) seals with RC4 — the RC4 path validated live (`-k -hashes` →
sealed `get-adusers`). Detection signal: a Kerberos LDAP bind followed by GSS-API-Privacy traffic on
389 — LDAP a sensor can no longer read in clear; the tell is the bind + the switch to sealed buffers,
not the (encrypted) contents. (RC4-sealed LDAP is itself a weak-crypto signal on a modern network.)

### S4U / constrained delegation (`get-st`) — 2026-11-16

The abuse half of delegation (findDelegation finds the targets; `get-st` uses them). Capture:
`dotnetpacket-s4u.pcap`. A service account's TGT drives two back-to-back TGS-REQs that are highly
distinctive on the wire:

| TGS-REQ | What makes it an S4U request | DotNetPacket |
| --- | --- | --- |
| **S4U2self** | a 2nd pa-data **PA-FOR-USER (129)** naming another user, sname = the service itself (NT-UNKNOWN), kdc-options `40810000` | matches getST |
| → reply | the returned ticket's **cname is now the impersonated user** | — |
| **S4U2proxy** | **PA-PAC-OPTIONS (167)** RBCD flag `10000000`, kdc-options `40830000` (adds **cname-in-addl-tkt**), an **additional-ticket** (the S4U2self ticket), sname = the target SPN | matches getST |

The one subtlety worth recording: the **PA-FOR-USER checksum is always KERB_CHECKSUM_HMAC_MD5
(cksumtype -138), keyed with the TGT session key at key usage 17 — even when the TGT is AES-256**
(MS-SFU 2.2.1). So an all-AES exchange still carries one HMAC-MD5 checksum here; DotNetPacket computes
it exactly as impacket's `_HMACMD5.checksum` does (byte-for-byte known-answer test). Everything else
(authenticator usage 7, req-body checksum usage 6) is the normal etype. Detection signal: the
PA-FOR-USER / PA-PAC-OPTIONS pa-data and the additional-ticket + cname-in-addl-tkt option in a TGS-REQ
— a strong behavioral marker of S4U, independent of the runtime; the impersonated cname appearing in a
ticket the requester did not authenticate as is the tell.

Lab note: this Samba 4.19 restricts `msDS-AllowedToActOnBehalfOfOtherIdentity` (RBCD) writes to SYSTEM,
so the scenario was set up with **classic** constrained delegation (`msDS-AllowedToDelegateTo` + the
`TRUSTED_TO_AUTH_FOR_DELEGATION` UAC flag). The request still carries the PA-PAC-OPTIONS RBCD flag,
as impacket's getST sends it unconditionally.

### getPac — S4U2self + PAC parse (`getpac`) — 2026-11-19

Recovers and decodes the PAC a ticket carries. On the wire the request half is an ordinary S4U2self
TGS-REQ (the same PA-FOR-USER (129) pattern documented under `get-st`): a service account requests a
ticket to itself on behalf of an impersonated user, and because that ticket is encrypted under the
service's own long-term key, the tool decrypts it (key usage 2) and reads the impersonated user's PAC.
The captured flow (`getpac-s4u2self.pcap`) is AS-REQ/AS-REP (service TGT) → TGS-REQ (S4U2self,
PA-FOR-USER) → TGS-REP; nothing new on the wire beyond the S4U2self marker already covered.

**No client fingerprint to diverge — this is a *decode* path, and the research output is the PAC content
itself.** The MS-PAC parser (`Pac.cs`) is verified **byte-for-byte against impacket's `krb5.pac`
VALIDATION_INFO** on a real lab PAC (Administrator via `svcroast`): identical buffer table, EffectiveName,
RID (500), primary group (513), group RIDs {513,512,518,519,520}, LogonDomainId
(`S-1-5-21-3303064197-558132970-3683154743`), ExtraSids ({`S-1-18-2`, `S-1-5-21-0-0-0-497`}), and the two
PAC checksums (SERVER = HMAC-MD5 type −138 on an RC4 ticket; KDC = HMAC-SHA1-96 type 16 under krbtgt's AES
key). Because the parse is identical to impacket's, there is no runtime tell here; the value is the
**content a detection reads**:

- **The PAC's group RIDs and ExtraSids are the golden/silver-ticket and SID-history tells.** A ticket whose
  PAC carries the privileged RIDs (512 Domain Admins, 519 Enterprise Admins, 518 Schema Admins, 516 Domain
  Controllers) or an ExtraSid naming a privileged group — especially when it does not match what the
  account is actually a member of — is the classic forged-PAC signal. `getpac` lets the SOC pull a real PAC
  and read exactly these fields.
- **The two checksums are the forgery check — and `getpac` now verifies them.** `Pac.Verify` recomputes
  the SERVER_CHECKSUM over the whole PAC under the service key and the KDC_CHECKSUM over that server
  signature under the krbtgt key ([MS-KILE] 3.4.5.3, key usage 17); `getpac` prints VALID/INVALID for
  each. A genuine KDC-issued PAC passes both (confirmed live: the lab Administrator PAC verifies under
  svcroast's NT hash + krbtgt's AES-256 key, and matches an impacket oracle byte-for-byte); a hand-forged
  PAC (mimikatz golden/silver ticket built without the real keys, pre-KB5008380) fails them. This is the
  runtime-independent forged-PAC detection — a ticket whose PAC signatures don't verify under the real
  keys was not minted by the KDC.
- **Etype mix is itself informative.** On this lab the `svcroast` service ticket is RC4 (so SERVER_CHECKSUM
  is HMAC-MD5) while the KDC signature is AES — an RC4 service ticket on a modern domain is a weak-crypto
  signal in its own right, independent of the PAC contents.

### ccache (`KRB5CCNAME`) — off the wire, 2026-11-17

No wire fingerprint: the MIT ccache is a local file, not a protocol. It earns a line here only because
it is the **interop substrate for this whole document** — the way to feed the *same* ticket to
DotNetPacket and to stock impacket so their on-wire behavior can be diffed. `-k` now loads a TGT from
`-ccache` / `KRB5CCNAME` exactly as impacket does (so a ticket obtained once drives many tools), and
`kerb-tgt -save-ccache` emits a ccache that impacket reads back intact (`describeTicket.py`: correct
session key, principals and the `0x50e10000` flag set). The only behavior change on the wire is a
*negative* one — with a loaded TGT the AS exchange simply does not happen, which is itself a useful
detection note (a Kerberos service access with no preceding AS-REQ from that client = a cached/replayed
or injected ticket).

### secretsdump DCSync (DRSUAPI replication) (`dcsync`) — 2026-11-17

The highest-value detection target in this whole port: replicating an account's secrets out of a DC
with the directory replication service, the way a second DC would — [MS-DRSR] `IDL_DRSGetNCChanges`
with `ulExtendedOp = EXOP_REPL_OBJ`. DotNetPacket drives the full sealed sequence over ncacn_ip_tcp:
`DsBind(0) → DsGetDomainControllerInfo(16) → DsCrackNames(12) → DsGetNCChanges(3) → DsUnbind(1)`,
and Wireshark decodes every request as a valid DRSUAPI operation.

**The behavioral signature (the whole point).** DCSync's tell is not a string — it is *who* is
replicating. A `DsGetNCChanges` from a source IP that is **not a domain controller** (not in the
DC's own replication topology / not a member of `Domain Controllers`) is the classic detection, and
on a well-run network it fires regardless of the tool's language or TLS/seal state. Secondary tells
in the same flow: the `DsBind` carries a `DRS_EXTENSIONS_INT` with `dwExtCaps = 0xFFFFFFFF` and the
`GETCHGREQ_V8`/`GETCHGREPLY_V6` capability bits a replication partner advertises; the `DsCrackNames`
immediately before resolves the single victim account (`DS_NT4_ACCOUNT_NAME → DS_UNIQUE_ID_NAME`);
and `cMaxObjects = 1` + `EXOP_REPL_OBJ` marks a *single-object* pull (secretsdump's `-just-dc-user`),
distinct from a full-domain sync. DotNetPacket emits all of these faithfully.

**Sealed on the wire, like the real thing.** The bind negotiates NTLMSSP **packet privacy**, so the
`DsGetNCChanges` request stub and the reply (the ENCRYPTED_PAYLOAD-wrapped hashes) are encrypted —
a sensor sees the opnum/sequence and the non-DC source, not the cleartext attributes. This matches
real DCSync; detection keys on behavior, not payload bytes.

**Request marshalling vs impacket.** Byte-for-byte identical to impacket's `DRSGetNCChanges` V8 stub
*except* the two already-documented, Windows-matching divergences (see *NDR request-marshalling
choices*): sequential MIDL referent ids (vs impacket's heap-ish ids) and `0x00` NDR alignment pad
(vs impacket's `0xAB`/`0xEE` filler — the V8 struct is 8-aligned because it carries `hyper` fields).
Verified against impacket's own `getData()` for identical inputs (`scratchpad/cmp_req.py`). One
deliberate protocol choice differs from a naive impacket port: DotNetPacket sends an **empty request
prefix map** and the **canonical well-known ATTRTYP ids** (unicodePwd `0x9005A`, …) rather than a
MakeAttid-built custom prefix table — Samba rejects a custom remote prefixMap and silently returns
zero objects, while the empty-map/canonical-attid form is what both Samba and Windows DCs resolve via
their own base schema. (`PrefixTable.MakeAttid` is still ported and unit-tested for fidelity.)

**Crypto.** The recovered secrets prove correctness: Administrator decrypts to the known NT hash
`ac8d0d3c9858659864b8493a51050efd` (RID 500). Two layers, both ported faithfully from impacket:
`MD5(DCERPC seal session key ‖ salt) → RC4 → CRC-32` (ENCRYPTED_PAYLOAD) then per-RID single-DES
(MS-SAMR). No divergence here — the bytes must match or the hash is wrong.

**Kerberos keys (supplementalCredentials).** DCSync also returns the directory's *stored* Kerberos
keys, which `dcsync` decrypts and prints after the hash line — the aes256-cts/aes128-cts/des-cbc-md5
keys from the `Primary:Kerberos-Newer-Keys` property of the MS-SAMR USER_PROPERTIES blob (and the
cleartext password where one is stored). A second correctness oracle: Administrator's replicated
AES-256/AES-128 keys match the keys derived independently from the known password + salt via PBKDF2.
These keys are reusable for pass-the-key (Silver/Golden tickets) without cracking, so pulling them is
the same high-value, non-DC-source detection as pulling the hashes — same sealed GetNCChanges, nothing
extra on the wire (supplementalCredentials is just another attribute in the already-requested set).

### Whole-domain DCSync (`dcsync-all`) — 2026-11-17

The default secretsdump behavior: dump *every* account, not one named target. impacket does this by
**enumerating the accounts first (SAMR/LDAP) and then DCSync'ing each one individually** with
`EXOP_REPL_OBJ` — it does not issue a single whole-NC replication. `dcsync-all` mirrors that exactly:
a sealed SAMR `SamrEnumerateUsersInDomain` to list the RIDs, then one `DsGetNCChanges` per account
addressed **by SID** (impacket's `DRSGetNCChangesSid`), which skips the per-account `DsCrackNames`.

**Detection signature.** The tell is a *burst* of `DsGetNCChanges` / `EXOP_REPL_OBJ` requests from one
non-DC source in quick succession (one per principal), optionally preceded by a SAMR enumeration from the
same host — a stronger, noisier version of the single-object DCSync signature. All sealed at packet
privacy, as before; detection keys on the call pattern and source, not payload.

**Fragmentation is normal here, and is a wire characteristic worth noting.** A DC's GetNCChanges reply
for an account with `supplementalCredentials` exceeds the DCERPC fragment size, so the reply comes back
as PFC_FIRST_FRAG … PFC_LAST_FRAG across several PDUs (visible in the capture as `cn_flags` 0x01 then
0x02, versus 0x03 for a single-PDU reply). DotNetPacket reassembles these the way any conformant client
must — read until PFC_LAST_FRAG, unseal/verify each fragment independently (sign/seal is per-PDU), then
concatenate. No divergence from impacket or Windows on the wire; the fragment boundaries are the server's
choice, not the client's.

### Kerberos (-k) DCSync — DCE-style GSS-authenticated DRSUAPI (`dcsync-k`) — 2026-11-17

DCSync authenticated with a Kerberos ticket instead of NTLM (`secretsdump -k`). The DCERPC bind uses
RPC_C_AUTHN_GSS_NEGOTIATE with the Microsoft DCE-style three-leg handshake — distinct from the single-leg
NTLM bind and a strong behavioral signal in itself:

`AS-REQ/AS-REP` (or a cached TGT) → `TGS-REQ/TGS-REP` for `host/<dc-fqdn>` → `BIND` (GSS AP-REQ,
ap-options mutual-required, GSS checksum flags incl. **DCE_STYLE 0x1000**) → `BIND_ACK` (AP-REP) →
`ALTER_CONTEXT` (the client's mutual-auth completion AP-REP + SPNEGO mechListMIC) → `ALTER_CONTEXT_RESP`
→ sealed `DsGetNCChanges`. Per-PDU protection is RFC 4121 AES CFX `GSS_Wrap` (the acceptor subkey from the
AP-REP), the same CFX machinery as the sealed Kerberos LDAP bind but with the DCERPC token split (sealed
stub in the PDU, 16-byte header + rotated front slice in the auth verifier).

**Detection.** Two tells stack on the EXOP_REPL_OBJ-from-a-non-DC signature: the replication is now
preceded by a Kerberos service-ticket request for the DC's `host/` SPN, and the DCERPC bind is a
DCE-style GSS-NEGOTIATE three-leg exchange (BIND→ALTER_CONTEXT) rather than NTLM. A `host/<dc>` TGS
followed by a sealed DRSUAPI replication from a workstation is a crisp DCSync-over-Kerberos pattern.

**vs impacket (a real divergence worth recording).** impacket's `getKerberosType3` sends **no**
SPNEGO mechListMIC in the ALTER_CONTEXT. Against Samba 4.19.5's strict SPNEGO that leaves the context
accept-incomplete and the first sealed request faults `nca_s_proto_error`; DotNetPacket sends the client
mechListMIC (a GSS MIC over the offered MS-KRB5 MechTypeList) and completes the bind. Doing so surfaced
two impacket bugs that are latent because real DCs don't require the mechListMIC: its
`GSSAPI_AES.GSS_GetMIC` adds a `_calculateMICPad` that is wrong for a CFX MIC token (a correct MIC
checksums `data || header` with no pad), and the MIC must be over the MS-KRB5 OID (`1.2.840.48018.1.2.2`)
as offered, not the canonical KRB5 OID. DotNetPacket emits the RFC-correct, Samba-accepted form.

### DRSBind signature divergence — client DSA GUID + Pid (`dcsync*`) — 2026-11-19 (deliberate)

A signature-divergence pass over the DCSync family (`dcsync`, `dcsync-all`, `dcsync-k`, `dcsync-all-k`),
which was shipped faithful-to-impacket and had not yet been through the audit below. Two discretionary
identifiers in the `IDL_DRSBind` request were tool fingerprints, not protocol structure, so they now
diverge — and in both cases the divergence makes us look like a **real replicating DC**, not like the
tool. Everything load-bearing (the DRS_HANDLE flow, the EXOP_REPL_OBJ request, the two decryption layers)
is unchanged; validated live — Administrator still decrypts to `ac8d0d3c9858659864b8493a51050efd`.

| Field (DRSBind) | impacket / mimikatz / ntdsapi | DotNetPacket | Why diverging is *more* realistic |
| --- | --- | --- | --- |
| `puuidClientDsa` | fixed **`e24d201a-4fd6-11d1-a3da-0000f875ae0d`** (the NTDSAPI client GUID, hardcoded in impacket's `secretsdump`, mimikatz `lsadump::dcsync`, and `ntdsapi.dll`) | a **fresh per-run GUID** | A real DC-to-DC replication client identifies with its own unique DSA objectGUID, never a shared constant. A rule keying on the literal `e24d201a…` flags impacket/mimikatz/ntdsapi tools (and false-positives on legit ntdsapi admin tooling), but **misses** this port and misses genuine DC replication. |
| `DRS_EXTENSIONS_INT.Pid` | `0` (impacket hardcodes it) | the client's **real process id** | No real process has PID 0; a `Pid=0` in the bind extensions is a tool tell. A real client puts its PID there. |

**Why this is divergence, not evasion.** Each is a single protocol-valid field whose value the client is
free to choose; nothing is obfuscated, encoded, or varied per-call to dodge a sensor. The **behavioral**
DCSync detection is deliberately untouched and still fires identically: a `DsGetNCChanges` with
`ulExtendedOp = EXOP_REPL_OBJ` from a **source IP that is not a domain controller**. The point of the
pass is exactly the project's thesis — a brittle rule matching the `e24d201a…` GUID (or `Pid=0`) misses a
reimplementation, while the who-is-replicating behavioral rule survives it. The old constant is retained
in source (`Drsuapi.NtdsApiClientGuid`) for reference and is asserted **absent** from the bind stub by a
test; the per-run GUID (`Drsuapi.ClientDsaGuid`) is asserted present. Note the DRSBind rides the
NTLMSSP/GSS **sealed** pipe, so these fields are not in cleartext on the wire — the divergence matters for
decrypted-RPC / directory-service logging and for any unsealed capture, not for a payload sniff.

### addcomputer SAMR machine-account creation (`rpc-addcomputer`) — 2026-11-06

The first **write**. The SAMR stub rides the sealed SAMR-over-SMB pipe, so the request is encrypted
on the wire (SMB3 + NTLMSSP seal) — not readable from a capture, same as the other sealed RPC
calls. What a sensor sees is the sealed DCERPC to `\samr` and the SMB3 session; the detectable
event is behavioral: a client calling **SamrCreateUser2InDomain** with AccountType
WORKSTATION_TRUST_ACCOUNT (0x80). DotNetPacket's request NDR matches impacket's
`hSamrCreateUser2InDomain` (name as an RPC_UNICODE_STRING with **no trailing NUL**, AccountType 0x80,
DesiredAccess MAXIMUM_ALLOWED), validated by the DC accepting it and by a pinned known-bytes test.
Difference from impacket: impacket follows the create with SamrSetPasswordInternal4New + an enable
and leaves a usable account; this port creates then immediately **deletes** (lab hygiene), so the
on-wire sequence is CreateUser2 → DeleteUser rather than CreateUser2 → SetInformationUser2(×2).
The password-set is deferred (see PORTING_STATUS).

### attrib DOS-attribute query/set (`smb-attrib`) — 2026-11-06

Benign SMB2. The query is SMB2 QUERY_INFO FileBasicInformation; the set is SMB2 SET_INFO
FileBasicInformation with the four timestamps 0 ("unchanged") and the new FileAttributes. The
SET_INFO body matches impacket's (StructureSize 0x21, InfoType File, class 4, BufferOffset 0x60,
40-byte FILE_BASIC_INFORMATION) and the DC applied it (ReadOnly+Hidden round-tripped). This rides
the ordinary signed SMB2 session (not encrypted here), so the fields are visible on the wire; no
client-fingerprint divergence from impacket on this call.

### smbexec svcctl command exec (`smbexec`) — 2026-11-12  (deliberate signature divergence)

Remote command execution via a one-shot svcctl service (psexec-without-RemComSvc). This is the one
example where byte-for-byte fidelity would be **wrong**: smbexec's service binary path is a
heavily-signatured tool IOC, not a protocol structure. A genuine reimplementation in another
language would not reproduce impacket's exact command string, so DotNetPacket keeps the **behaviour**
and diverges on the **surface tokens** — the "same behaviour, different fingerprint" this whole
project exists to produce. (Not evasion: a fixed, documented alternative construction, no
obfuscation/encoding/per-call dodging.)

| Token | impacket `RemoteShell.execute_remote` | DotNetPacket `SmbExecCommand` |
| --- | --- | --- |
| interpreter | `%COMSPEC% /Q /c` | `cmd.exe /c` |
| temp script | `%SYSTEMROOT%\<r8>.bat` | `%TEMP%\<r16>.cmd` |
| output file | `__output_<r8>` | `<r16>` (no fixed prefix) |
| random names | 8 chars, `string.ascii_letters` (letters only) | 10/16 chars, **alphanumeric** |
| service name | `<r8>` letters | `<r10>` alphanumeric |

impacket binPath:
`%COMSPEC% /Q /c echo <cmd> ^> \\%COMPUTERNAME%\<share>\__output_<r8> 2^>^&1 > %SYSTEMROOT%\<r8>.bat & %COMSPEC% /Q /c %SYSTEMROOT%\<r8>.bat & del %SYSTEMROOT%\<r8>.bat`

DotNetPacket binPath (observed in `dotnetpacket-smbexec.pcap`, frame 47):
`cmd.exe /c echo <cmd> ^> \\%COMPUTERNAME%\<share>\<r16> 2^>^&1 > %TEMP%\<r16>.cmd & cmd.exe /c %TEMP%\<r16>.cmd & del %TEMP%\<r16>.cmd`

**Behavioural invariants a detection should key on instead** (these survive the rewrite and match
both tools): a `svcctl` `RCreateServiceW` (opnum 12) with `dwStartType=SERVICE_DEMAND_START`, whose
binary path drives a command interpreter that echoes a redirecting line into a throwaway script,
runs it, and redirects output (`2>&1`) to a file on a readable share; the service is started (and
times out — it is not a real service) and **deleted within seconds** on the same handle. A SIGMA-style
rule matching the *literal* `%COMSPEC% /Q /c`, `__output_`, or the `.bat` under `%SYSTEMROOT%` will
**miss this port** — which is the measurable result the lab is meant to demonstrate.

**On the wire (lab):** Samba's svcctl does not implement service creation, so both DotNetPacket **and
stock impacket smbexec** get DCERPC fault `0x1C010002` (`nca_s_op_rng_error`) on the CreateServiceW.
DotNetPacket's CreateServiceW rides a cleartext+signed pipe, so its binPath is fully visible in the
capture (frame 47) — service name `RDY8tkW8MR`, the DotNetPacket-flavoured binPath above, none of
impacket's tokens. **impacket's own binPath is not visible on the wire here** because impacket
encrypts the pipe (SMB3 transform — the separately-documented SMB3-encryption gap), so its string is
referenced from source/oracle, not its capture; that impacket encrypts while this port is observable
is itself part of the diff. End-to-end execution + the output-file grab need a Windows target. The
`SERVER`-mode local SMB server, the semi-interactive shell, and the powershell `-Enc` encoder are not
ported. The CreateServiceW stub itself also carries the already-documented NDR referent-id / pad
choices (see the NDR section below).

### atexec Task Scheduler exec (`atexec`) — 2026-11-06, divergence pass 2026-11-13

Remote command execution via MS-TSCH (`\atsvc`). Samba doesn't implement the service, so this
can't run end-to-end on the lab — the `\atsvc` open returns STATUS_OBJECT_NAME_NOT_FOUND (visible
in the capture; the detectable behavior on this target is just a client *attempting* to open
`\atsvc`). The request encoding was validated against the **impacket tsch encoder** instead of a
server.

**Deliberate signature divergence (2026-11-13).** The task XML and the command line are heavily-
signatured tool IOCs (not protocol structures), so — like smbexec — the behaviour is kept and the
signaturable constants diverge from impacket. A brittle rule matching impacket's famous
`StartBoundary>2015-07-15T20:35:13.2757294`, `P3D`, or the `/C … > %windir%\Temp\….tmp 2>&1`
command will **miss this port**; a behavioural detection (a **hidden LocalSystem task created, run,
and deleted within seconds whose action spawns a command interpreter that redirects output to a Temp
file**) still catches it.

| Token | impacket `atexec.py` | DotNetPacket |
| --- | --- | --- |
| task `StartBoundary` | `2015-07-15T20:35:13.2757294` | `2019-05-02T14:00:00` |
| `ExecutionTimeLimit` | `P3D` | `PT72H` |
| `Priority` | `7` | `5` |
| trailing whitespace after `</Task>` | present (8 spaces) | none |
| command | `cmd.exe /C <cmd> > %windir%\Temp\<r8>.tmp 2>&1` | `cmd.exe /c <cmd> 1> %SystemRoot%\Temp\<r12>.log 2>&1` |
| temp name | 8 `ascii_letters`, `.tmp` | 12 alphanumeric, `.log` |
| task vs output name | **same** 8-letter name reused | **independent** random names |

The schema element order is unchanged so Windows Task Scheduler still accepts the XML; the divergence
is pinned by unit tests (impacket's IOC constants absent, behaviour present) since the XML never
reaches the wire on Samba.

For SchRpcRegisterTask / Run / Delete / GetLastRunInfo the stubs match impacket's
structure byte-for-byte except:

| Field | DotNetPacket | impacket |
| --- | --- | --- |
| LPWSTR/pointer referent ids | `0x00020000`+ (MIDL/Windows sequential) | random per-process |
| NDR alignment pad fill | `0x00` | `0xAB` / `0xBF` |
| trailing align after the last string | present (we always align) | omitted |

All three are the project's existing, documented anti-fingerprint / Windows-faithful choices, not
new divergences. The task XML (hidden task, LocalSystem, run-on-demand, `cmd.exe /C … > tmp 2>&1`)
is a verbatim port of impacket's template. The durable detection signal is behavioral: an `\atsvc`
bind + SchRpcRegisterTask → SchRpcRun → SchRpcDelete burst — identical in shape whatever the
runtime; a Windows capture would add the on-wire third column.

### changepasswd SAMR self-service password change (`rpc-changepw`) — 2026-11-06

Benign SAMR over the sealed pipe. SamrUnicodeChangePasswordUser2 carries the new password
RC4-encrypted under the old NT hash and the old NT hash DES-encrypted under the new NT hash — all
**deterministic for fixed passwords** (no random salt), so the crypto buffers are byte-identical to
impacket's (NT hashes, SamEncryptNTLMHash all match). The request is sealed on the wire, so a
sensor sees the sealed `\samr` call, not the fields; the server validated the old-password proof
and the new password (it returned STATUS_PASSWORD_RESTRICTION under the default 1-day min password
age, then succeeded once that was relaxed). The NDR framing differs from impacket only in the
documented referent-id scheme and zero pad-fill; total request length is identical (616 bytes).

### badsuccessor dMSA / LDAP writes (`badsuccessor`) — 2026-11-08

Adds the LDAP write path (AddRequest [APP 8], ModifyRequest [APP 6], DelRequest [APP 10]) over the
same simple-bind connection, plus an MS-DTYP security-descriptor parser/builder. All validated
against the lab: Add/Modify/Delete of a real OU return result 0; the SD parser reads Samba's real
OU `nTSecurityDescriptor`s; and the SID binary + the `msDS-GroupMSAMembership` SD this tool builds
are **byte-for-byte identical to impacket's** (same DACL-first self-relative layout, Control 0x8004,
ACE masks 0x000F01FF + GenericAll). The dMSA object create cannot complete on Samba (no Server-2025
schema), but the DC parses the AddRequest and rejects it on the object class, confirming the wire
encoding. Detection signal: the `search` path is read-only LDAP; the attack itself is an LDAP
**add** of an `msDS-DelegatedManagedServiceAccount` with `msDS-ManagedAccountPrecededByLink` set —
a high-signal write a SOC can key on, identical on the wire whatever the runtime.

### ntlmrelayx SMB→LDAP relay / ldapattack (`ntlmrelayx-ldap`) — 2026-11-12

Relays the victim's NTLM to the DC's LDAP as a GSS-SPNEGO SASL bind, the highest-impact ntlmrelayx
chain (a relayed LDAP bind as a privileged user enables RBCD writes, machine-account creation, DCSync
grants, …). The wire sequence against the lab DC:

- `bindRequest(1)` NTLMSSP_NEGOTIATE (the relayed victim Type 1) → `bindResponse(1) saslBindInProgress`
  NTLMSSP_CHALLENGE (the DC's Type 2, relayed back to the victim).
- `bindRequest(2)` NTLMSSP_AUTH, `User: LAB\Administrator` (the relayed victim Type 3) →
  `bindResponse(2) success`. **The relay is now authenticated to LDAP as the victim.**
- The follow-on `searchRequest(3)` over `dc=lab,dc=local` is answered with a **TCP RST** from the DC.

**The mitigation on the wire:** the bind succeeds, but the NTLM bind negotiated signing/sealing and the
DC enforces LDAP integrity on *operations*. The relay holds no session key, so it cannot seal the
search, and the DC resets it. This is exactly why LDAP signing + channel binding (LDAPS/EPA) is the
defence against LDAP relay: the authentication relays, but the session is unusable for the actual
attack. The port reproduces both halves — the successful relayed bind and the reset operation — and
reports the reset as the mitigation rather than swallowing it. (A DC without signing, or an LDAPS
target, would let the post-bind writes through; that case is tracked in PORTING_STATUS.) The relay
reuses the same `IRelayTarget` bridge as the SMB and HTTP servers, so the inbound victim side is
unchanged and the cross-session challenge-reuse signal still holds.

### ntlmrelayx HTTP→SMB relay (`ntlmrelayx-http`) — 2026-11-10

The second relay server and a new inbound protocol surface: HTTP NTLM (the coerced-auth vector behind
PetitPotam/PrinterBug over HTTP/WebDAV). The victim side is plain HTTP/1.1 with connection-oriented
NTLM: GET → `401 WWW-Authenticate: NTLM` → GET `Authorization: NTLM <b64 Type1>` →
`401 WWW-Authenticate: NTLM <b64 Type2>` → GET `Authorization: NTLM <b64 Type3>` → `200`. Unlike SMB,
HTTP carries **bare base64 NTLMSSP** (no SPNEGO), so the server decodes the tokens straight from the
header and the outbound `IRelayTarget` re-wraps them in SPNEGO for the SMB target. The detection signal
is identical to the SMB relay and now spans two *different* protocols: in the lab capture the same
server challenge (`e594e3ca950f30bb`) appears in the HTTP victim session (:8081) and the SMB target
session (:445) at the same instant.

- **The MIC is the mitigation, shown on the wire.** A bare-HTTP victim does not (and cannot) carry a
  SPNEGO mechListMIC, and the relay cannot forge one because it never holds the session key. So the
  relay only succeeds when the victim's Type 3 does **not** assert an NTLM MIC (the MsvAvFlags MIC
  bit): with `IncludeMic=true` the Samba target answers `STATUS_MORE_PROCESSING_REQUIRED` (it still
  wants a MIC-backed SPNEGO completion); with `IncludeMic=false` — realistic for bare HTTP NTLM — it
  answers `STATUS_SUCCESS`. This is exactly why enabling MIC/EPA enforcement breaks cross-protocol
  relay, and the port reproduces both outcomes faithfully rather than hiding the failing one.
- **Server realism tell:** the HTTP server returns a `Server: Microsoft-IIS/10.0` banner (as impacket
  mimics) and minimal headers; a SOC can profile the response shape, but the durable signal remains the
  cross-session challenge reuse, not the banner.

### ntlmrelayx SMB→SMB relay (`ntlmrelayx`) — 2026-11-09

The first *server* in the port, and the single highest-signal relay artifact a SOC can key on. The
relay server speaks SMB2 to a victim and bridges the NTLM SPNEGO handshake to a target SMB server:

- **Victim session:** victim→server NEGOTIATE; server answers SMB 2.1 with an SPNEGO NegTokenInit
  advertising NTLMSSP. Victim→server SESSION_SETUP #1 carries NTLM Type 1; server→victim returns a
  NegTokenResp (negState=accept-incomplete) wrapping a **challenge it did not generate**. Victim→
  server SESSION_SETUP #2 carries the Type 3 the victim computed against that challenge.
- **Target session (concurrent):** server→target NEGOTIATE; server→target SESSION_SETUP #1 forwards
  the victim's Type 1; target→server returns its real Type 2 challenge — the one the server handed the
  victim. Server→target SESSION_SETUP #2 forwards the victim's Type 3; target returns SUCCESS.

**The detection signal** is the challenge correlation: the identical 8-byte NTLM server challenge
appears in two different TCP connections at nearly the same instant (one inbound from the victim, one
outbound to the target). In the lab capture both the victim session (:4455) and the target session
(:445) carry server challenge `1f51fcab07af7d21`. This correlation is *runtime-independent* — it holds
whether the relay is impacket, this .NET port, or anything else — which is exactly why it is a durable
behavioral detection rather than a tool fingerprint. A SOC can also key on the server side looking
"off": here the relay downgrades to SMB 2.1 and presents a freshly-generated ServerGuid with a minimal
NEGOTIATE (no 3.1.1 negotiate contexts), because it holds no session key and cannot complete 3.1.1
preauth/signing — a realism gap worth noting as its own tell (documented, not hidden; CLAUDE.md forbids
closing such gaps with evasion). The victim's AUTHENTICATE is also harvested as a NetNTLMv2 hashcat
line (`NtlmAuthenticate` + `NetNtlmv2.Format`, byte-identical to impacket's `outputToJohnFormat`) — not
a wire artifact but the offline-crackable output every operator collects; the hash binds the victim's
user/domain to the relayed (target's) challenge. Scope: SMB→SMB core only; the other relay servers,
attack modules and SOCKS reuse are deferred (PORTING_STATUS).

### rbcd delegation read/edit (`rbcd`) — 2026-11-08

The third SD-editing LDAP tool, but with a telling wire difference from dacledit/owneredit: the
security descriptor lives in a **plain attribute** (`msDS-AllowedToActOnBehalfOfOtherIdentity`), not
`nTSecurityDescriptor`, so the modify carries **no SD-flags control** at all. On the wire it is a bare
`modifyReplace` of that attribute with a self-relative SD value. When the attribute is absent the tool
builds impacket's `create_empty_sd()` (Control 0x8004, owner `S-1-5-32-544`, empty DACL) and appends
one ALLOW ACE (mask `0xF01FF`) for the delegate-from SID — our bytes are identical to impacket's
`getData()` (known-bytes tests). Detection signal: an LDAP **modifyReplace of
msDS-AllowedToActOnBehalfOfOtherIdentity** on a computer object, with a value that decodes to an SD
whose DACL names the attacker SID — a clean, language-independent RBCD marker; the follow-on attack is
a Kerberos S4U2Proxy, out of this tool's scope. Lab note: Samba refuses the write over LDAP (result
19, "can only be modified as system"), so the read/parse path was validated live against an attribute
set through the system path with impacket's exact bytes, and the write bytes against impacket's
encoder; same simple-bind-over-389 divergence as the other LDAP ports.

### owneredit owner read/set (`owneredit`) — 2026-11-08

The owner-attribute sibling of dacledit, and it reuses the same `NtSecurityDescriptor` model and
SD-flags control — only the flag differs: **sdflags=0x01** (OWNER_SECURITY_INFORMATION), control value
`30 03 02 01 01`. The DC then returns/accepts an **owner-only** descriptor (Control 0x8001,
OffsetOwner=20, group/sacl/dacl offsets 0), so the write re-serializes just a 20-byte header + the new
OwnerSid. Our parse of that owner-only SD and the re-serialized write SD are byte-identical to
impacket's `getData()`, verified by a known-bytes test and live against the DC (owner changed, then
read back). Detection signal: a **modifyReplace of nTSecurityDescriptor carrying the OWNER SD-flags
control (0x01)** — distinct from dacledit's DACL control (0x04) and a clean behavioral marker for a
take-ownership step, identical on the wire whatever the runtime. Same one intentional divergence as the
other LDAP ports: a simple bind over 389 in the lab vs. ldap3's NTLM/Kerberos bind.

### dacledit DACL read/edit (`dacledit`) — 2026-11-08

Reuses the badsuccessor LDAP write path but adds two things with real on-wire signature:

- **The LDAP_SERVER_SD_FLAGS control.** Both the `read` search and the `write`/`remove` modify carry
  an LDAPMessage-level `controls [0]` holding OID `1.2.840.113556.1.4.801` with controlValue
  `30 03 02 01 04` (SEQUENCE { INTEGER 0x04 } = DACL_SECURITY_INFORMATION) and **no criticality**
  (left at DEFAULT FALSE). This is **byte-identical to ldap3's `security_descriptor_control(sdflags=0x04)`**,
  which stock dacledit uses — verified by capturing both and by a known-bytes test. The control makes
  the DC return/replace only the DACL (owner/group/sacl offsets 0), which is why our round-trip never
  has to reproduce those parts.
- **The re-serialized security descriptor.** Our `NtSecurityDescriptor.GetData()` reproduces impacket
  `ldaptypes.SR_SECURITY_DESCRIPTOR.getData()` exactly: self-relative body order Sacl, Dacl, Owner,
  Group; `NtAce.Serialize()` mirrors impacket's `ACE.getData()` including its AceSize recompute and
  4-byte alignment, and re-emits SIDs minimally (dropping any trailing pad the DC included). A real
  50-ACE DACL parses and re-serializes identically; appending a DCSync pair (two object ACEs with
  CONTROL_ACCESS mask and GUIDs `1131f6aa…`/`1131f6ad…`) produces exactly impacket's bytes.

Detection signal: a `write` is an LDAP **modifyReplace of nTSecurityDescriptor carrying the SD-flags
control** — a high-signal, runtime-independent artifact. The added ACEs themselves (e.g. the DCSync
GUID pair, or a FullControl `0x000F01FF` allow ACE for a non-admin principal) are the payload a SOC
keys on, identical on the wire whatever language emits them. One intentional divergence from impacket
is inherited from our LDAP stack and already documented above: the bind is a **simple bind over 389**
(lab), where stock dacledit uses ldap3's NTLM/Kerberos bind — the SD-flags control and the SD bytes
are identical regardless.

### srvsvc NetrSessionEnum session recon (`rpc-sessions` / `netview`) — 2026-11-30

Enumerates the SMB sessions to a server (opnum 12) — the `net session` / netview "who is connected
here" recon. The request/NDR is a faithful port (same opnum, same level-union-over-container shape as
NetrShareEnum), so it is not itself a divergence; the enumeration *is* the detectable behavior and
stays faithful. Two notes from the lab:

- **Server-type discriminator (level support).** This Samba 4.19 DC implements NetrSessionEnum levels
  **0 and 1** only, returning **WERR_INVALID_LEVEL (0x7C)** for levels 2, 10 and 502 — confirmed
  against the impacket oracle (level 10 → 0x7C; level 1 → one session). A real Windows server supports
  all of those levels, so "which NetrSessionEnum info levels succeed" separates Samba from Windows.
  DotNetPacket uses level 1 (Samba-supported; Windows `net session` prefers 10/502).
- **Parity check.** Against the same DC, `rpc-sessions` and impacket's `hNetrSessionEnum` level 1 both
  return the caller's own session with identical `cname` (`127.0.0.1`), `username`
  (`LAB\Administrator`) and `num_opens` (0). (`sesi1_time` is a per-session runtime value Samba
  computes at query time — it can read `0xFFFFFFFF` for a just-created session — so it legitimately
  differs between two separate client connections and is not a marshalling difference.)

### checkMSSQLStatus TDS PRELOGIN (`mssql-cbt`) — 2026-11-08

First non-SMB, non-DCERPC protocol in the port: MS-TDS over TCP/1433. The example sends a single
PRELOGIN (option table + VERSION/ENCRYPTION/INSTANCE/THREADID) and reads back the server's
`ENCRYPTION` byte to judge whether TLS — and therefore channel binding / Extended Protection — can be
enforced. The PRELOGIN payload our `TdsPreLogin.Build` emits is **byte-for-byte identical to stock
impacket's `tds.TDS_PRELOGIN`** (verified against the impacket encoder as a byte-oracle and pinned by
a known-bytes test): same option offsets, the same advertised client VERSION `08 00 01 55 00 00`
(8.0.341), INSTANCE `"MSSQLServer\0"`, and the THREADID packed little-endian. A live loopback capture
dissects in Wireshark as a clean *TDS7 pre-login message*, so on the wire this looks like a legitimate
TDS client, not a minimal probe.

- **No discretionary fields.** Unlike the DCERPC paths, PRELOGIN has no NDR referent ids or pad bytes
  to choose, so there is nothing here to diverge from impacket on; the bytes are fully determined by
  the option layout. The only per-run variable is THREADID (we seed it from the process id, as
  impacket seeds it from the client PID) — not a stable fingerprint either way.
- **Deferred (documented, not a divergence):** impacket's `checkMSSQLStatus` goes on to attempt two
  full LOGIN7/SSPI logins — one offering channel-binding, one without — to observe which the server
  accepts, which is the actual CBT-enforcement verdict. We implement only the PRELOGIN
  encryption-posture leg (`ENCRYPT_REQ` ⇒ TLS forced ⇒ CBT can be enforced). The LOGIN7 leg needs the
  full TDS login record + NTLM-over-TDS SSPI token plumbing and a live SQL Server to validate; it is
  tracked for a later pass. A SOC keying on PRELOGIN alone already sees the encryption negotiation.
- **Validation ceiling:** the lab has no SQL Server, so the end-to-end posture read was exercised
  against a loopback TDS responder that answers `ENCRYPT_REQ`; our client reported it correctly.
  Capturing against a real MSSQL instance (and the Windows `sqlcmd`/.NET `SqlClient` PRELOGIN as the
  third column) is the remaining diff work.

### LDAP recon bind: GSS-SPNEGO NTLM sign-and-seal, not cleartext simple bind (`get-adusers` et al.) — 2026-12-17

The default bind for every password-based (non-`-k`), non-`-ldaps` LDAP recon command — GetADUsers,
GetADComputers, findDelegation, GetLAPSPassword, and anything else routed through
`LdapAuth.ConnectAndBind` — changed from an LDAP **simple bind** to a **GSS-SPNEGO NTLMSSP
sign-and-seal bind**.

- **Before (the tell):** DotNetPacket sent a `bindRequest` with `authentication = simple [0]` carrying
  the account password in cleartext on plaintext 389, then every `searchRequest` and
  `searchResEntry` (DNs, `sAMAccountName`, `userAccountControl`, SPNs, security descriptors…) in
  cleartext BER. No real Windows LDAP client does this, and impacket's `LDAPConnection` defaults to
  `signing=True` (NTLM sign+seal), so a cleartext simple bind was a divergence from **both** Windows
  and impacket, and a signing-required DC rejects it with `strongerAuthRequired` (result 8).
- **After:** a three-leg SASL `GSS-SPNEGO` bind — NTLM Type 1 (flags
  `KEY_EXCH|SIGN|ALWAYS_SIGN|SEAL|TARGET_INFO|NTLM|EXTENDED_SESSIONSECURITY|UNICODE|REQUEST_TARGET|128|56|VERSION`
  = `0xE2888235`, the same flag word impacket's LDAP Type 1 sends) → the DC's Type 2 → Type 3 (NTLMv2 +
  MIC + random exported key RC4-wrapped under the session base key) with a **sealed** SPNEGO
  `mechListMIC`. All subsequent PDUs are signed-and-sealed: on the wire each is a 4-byte big-endian
  length, a 16-byte NTLM signature, then the RC4-sealed LDAPMessage. `NtlmLdapSealer` ports impacket's
  `spnego.SPNEGOCipher`: the mechListMIC is signed at sequence 0, the sealing handles are then reset,
  and the first wrapped PDU rides a fresh keystream at sequence 1.
- **Divergence from impacket (carried in the Type 3 blob, same as the SMB path):** impacket's LDAP
  Type 3 sends an **empty Workstation** (`type1.getWorkstation()` is `''`) and **no**
  MsvAvChannelBindings pair on a non-TLS bind (`channel_binding_value=b''`). DotNetPacket sends a
  NetBIOS-shaped Workstation name and the documented **all-zero 16-byte MsvAvChannelBindings** pair a
  real Windows SSPI always emits off-TLS, plus the `ldap/<dns-name>` MsvAvTargetName. So the sealed
  bind is simultaneously (a) a realism fix — the password and queries no longer cross the wire in
  cleartext, matching Windows and impacket's default — and (b) still distinguishable from the Python
  tool on the Type 3 fields.
- **Flags:** `-ldap-simple-bind` forces the old cleartext simple bind (an escape hatch, and the way to
  produce a side-by-side cleartext-vs-sealed byte comparison); `-ldaps` keeps a TLS simple bind (the
  channel already seals the password, as impacket does with `signing=False` under TLS); `-k` keeps the
  Kerberos GSS bind.
- **Validation:** live against the Samba DC (LAB.LOCAL) — `get-adusers all` returns the 3 accounts,
  `get-adcomputers` the DC machine account, `find-delegation` the unconstrained-delegation computer, all
  through the sealed bind; a raw scan of the exchange finds **zero** cleartext `sAMAccountName` / account
  names on the wire (the search is sealed), whereas `-ldap-simple-bind` returns the same results over a
  cleartext bind. (Loopback packet capture is unavailable in the current lab container, so sealing was
  confirmed functionally — the DC accepts the sealed mechListMIC and the sealed/unsealed search
  round-trips to the exact expected results — plus the absence of cleartext markers; a Wireshark
  `sasl buffer` dissection remains the third-column work.) Three `NtlmLdapSealer` unit tests pin the
  wrap layout, the sealed checksum, the mechListMIC reset-and-advance, and keystream-synced unwrap.

### LDAP RootDSE `defaultNamingContext` discovery probe before enumerating — 2026-12-18

A real Windows LDAP client, bound serverless (no explicit base DN), issues a RootDSE discovery query
*before* it enumerates: a base-scoped search (`baseObject = ""`, `scope = baseObject(0)`,
`filter = (objectClass=*)`) requesting the operational attribute `defaultNamingContext`, and uses the
returned domain DN as its search base (MS-ADTS 3.1.1.3.2.1). impacket's recon examples never send this
probe — GetADUsers/GetADComputers/findDelegation/GetLAPSPassword derive the base DN locally from the
`domain` argument (`'dc=' + domain.replace('.', ',dc=')`) and go straight to the enumeration search.
DotNetPacket did the same. It now emits the probe first.

| LDAP session opening | DotNetPacket now | impacket recon | real Windows |
| --- | --- | --- | --- |
| first searchRequest after bind | **RootDSE `defaultNamingContext` probe** (base "", scope 0), then the enumeration | enumeration search straight away | RootDSE probe, then enumeration |

- **Where:** `LdapConnection.ProbeDefaultNamingContext()` (base-scoped search, returns the DN and caches
  it on `DefaultNamingContext`), fired once from `LdapAuth.ConnectAndBind` after a successful bind, so
  every LDAP recon command carries it on the wire. It rides the bound/sealed channel like every other
  search (message id 1, before the enumeration's id 2). Best-effort: a probe failure is logged and the
  command continues on the domain-derived base DN, so results never depend on it.
- **Why it is a clean divergence.** The query is standard RootDSE (RFC 4511 4.5.1 / MS-ADTS); only the
  *presence of the probe in the recon flow* is the tell — Windows always does the serverless discovery,
  impacket never does. The minimal single-attribute (`defaultNamingContext`) form is shipped; the fuller
  attribute set a Windows client sometimes requests (other naming contexts, `dnsHostName`,
  `supportedControl`, …) is capture-dependent and left for the third-column work.
- **Impacket source:** the recon examples' local base-DN computation (e.g. `GetADUsers.py`,
  `GetADComputers.py`) — no RootDSE search; RootDSE discovery appears only in the ntlmrelayx ldap3 path.
- **DotNetPacket source:** `LdapConnection.ProbeDefaultNamingContext`, wired in `Examples/LdapAuth.cs`.
- **Tests:** a known-bytes test pins the probe's exact SearchRequest
  (`303b020101633604000a01000a0100020100020100010100870b…`); 359 tests pass. Validated live against the
  Samba DC: `get-adusers all` prints `defaultNamingContext = DC=lab,DC=local` from the sealed probe, then
  returns the accounts — the discovery query precedes enumeration exactly as on a Windows client.
- **Related doc fix (same change):** the `WriteControls` XML-doc previously claimed the simple
  paged-results control is sent "criticality TRUE, as impacket sends it." That is wrong — impacket
  leaves the paged control's criticality **FALSE** (ldap3 default); DotNetPacket sends it **TRUE**
  (the stricter, Windows-leaning posture), so we already diverge from impacket here. The exact
  criticality a given Windows client sends is capture-dependent, so the value is pinned as a deliberate
  choice, not asserted byte-identical; the comment now says so.

### SMB2 CLOSE flags + READ padding — 2026-12-18

Two per-operation SMB2 request fields brought in line with a real Windows client:

- **CLOSE `Flags` = `SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB` (0x0001)** (MS-SMB2 2.2.15). A real Windows
  redirector sets this on essentially every CLOSE, asking the server to return the file's final
  attributes; **impacket always sends `Flags = 0`** (`smb3.py` `smbClose['Flags'] = 0`), and DotNetPacket
  used to as well. We now set POSTQUERY_ATTRIB on `Smb2Client.Close()`. The only on-wire effect beyond the
  flag is that the server populates the (otherwise zero) attribute block in the CLOSE response, which we
  ignore — so this is a clean divergence from impacket toward Windows at no functional cost.
- **READ `Padding` = `0x50`** (MS-SMB2 2.2.19). This byte is the offset from the SMB2 header at which the
  client asks the server to place the read data; the natural value is `0x50` = 64-byte header + 16-byte
  READ-response fixed part. **Both Windows and impacket send `0x50`** (`smb3.py` `smbRead['Padding'] = 0x50`);
  DotNetPacket used to send `0`, which matched *neither* — a DotNetPacket-only tell on every read. Fixed to
  `0x50`. (This one is a realism/fingerprint fix, not an impacket divergence — we were the odd one out.)

Validated live against the Samba server: `smb2-ls sysvol` (open+close) and `rpc-shares` (IPC$ named-pipe
reads at padding 0x50 + pipe close) both still return their data; unit tests pin READ `body[2] == 0x50` and
CLOSE `Flags == 0x0001`. 356 tests pass.

### DCOM activation blob — NDR referent ids + alignment pad — 2026-12-18

The DCOM activation stack (RemoteCreateInstance / RemoteGetClassObject, the substrate under
wmiexec/wmiquery/dcomexec) assembles its `pActProperties` activation BLOB from TypeSerialization1-wrapped
property structures. impacket builds those structures with isolated `getData()` calls and embeds the raw
bytes, so the **low word of every NDR referent id comes from uninitialized Python memory** — a
non-deterministic value that varies run to run and goes out on the wire verbatim (confirmed: 8 runs,
5 referent spans differ each time). DotNetPacket emits **clean sequential referent ids** (`0x00020000`,
`+4`), the same MIDL-style scheme a real Windows COM client uses and the scheme already applied across the
rest of the NDR surface (see the NDR request-marshalling table below). This is the one deliberate
divergence in the activation blob: a known-answer test (`DcomActivationTests`) asserts DotNetPacket's
416-byte blob and 464-byte RemoteCreateInstance stub are **byte-for-byte identical to impacket v0.13.1
except those referent spans**, which it verifies carry our clean ids. Everything else — the
TypeSerialization1 headers (`01 10 08 00 CC CC CC CC`), the four property CLSIDs and pSizes, the 0xFA
8-byte padding, `thisSize`=0, and even impacket's `0xAAAA` NDR alignment filler inside
customREMOTE_REQUEST_SCM_INFO — is reproduced exactly. (The `thisSize`=0 and `0xAAAA` pad are impacket
artifacts kept for a faithful port; whether a real Windows client sets `thisSize` to the real size and
zero-fills alignment is a third-column item pending a Windows capture — tracked in PORTING_STATUS.md.)
Full wire validation of the activation exchange is Windows-target-pending: the lab Samba DC serves no
IObjectExporter/activator.

### WMI request surface (wmiquery/wmiexec/dcomexec) — 2026-12-18

Layer D puts the WMI/DCOM example commands on the wire up to the CIM-codec boundary. The three ORPC
request stubs — `IWbemLevel1Login::NTLMLogin` (opnum 6), `IWbemServices::ExecQuery` (opnum 20),
`IWbemServices::GetObject` (opnum 6) — are built with the same two deliberate, Windows-matching NDR
divergences already applied across the DCERPC/DCOM surface: **sequential MIDL-style referent ids**
(`0x00020000`, `+4`; impacket emits its own heap-ish numbering) and **`0x00` alignment pad** (impacket
emits `0xAAAA`/filler). Known-answer tests (`WmiRequestTests`) assert each stub is **byte-for-byte
identical to impacket v0.13.1 except exactly those referent/pad spans**. Everything protocol-dictated —
the ORPCTHIS prefix (flags=0, COMVERSION 5.7), the LPWSTR/BSTR layouts (`//./root/cimv2`, `WQL` + the
query text, `Win32_Process`), the flag/ctx NULLs — is reproduced exactly. The target interface IPID
rides as the DCERPC ORPC object UUID (PFC_OBJECT_UUID), as every DCOM ORPC call requires.

The behavioural signal for a SOC is unchanged by the referent/pad cosmetics: a WMI exec shows DCOM
activation of `CLSID_WbemLevel1Login` on TCP/135 → OXID resolve → a sealed bind to `IWbemLevel1Login` at
a dynamic port → `NTLMLogin` → `IWbemServices` calls; `dcomexec` instead activates
`CLSID_MMC20.Application` for `IDispatch`. A detection keyed on that activation/ORPC sequence fires
regardless of client runtime; one keyed on impacket's referent-id bytes does not.

**Windows-target-pending (not yet on the wire):** the MS-WMIO encoded-CIM-object codec that decodes
`IEnumWbemClassObject::Next` rows (wmiquery output) and builds the `Win32_Process::Create` /
`ExecuteShellCommand` method in-params (wmiexec/dcomexec *execution*), plus the IDispatch/VARIANT codec.
These are the large codecs with no lab oracle (Samba serves no WMI; no Windows target), tracked in
PORTING_STATUS.md; the request/activation surface they sit on is ported and byte-checked.

## Windows 11 24H2 capture comparison — the "third column" (2027-01-02)

A Windows 11 24H2 (build 26100) domain-joined client (`WIN-CLIENT01`, domain `LAB.LOCAL`) produced
baseline pcapng captures of real SMB2/NTLM/DCERPC/Kerberos traffic against a Windows Server 2025 DC
(`DC01.lab.local`). DotNetPacket then ran the same examples against the same DC and captured that
traffic. Both pcapngs were analysed field-by-field with tshark filters. The findings below drove the
commit `62d618a` which aligned DotNetPacket to Windows on every actionable difference.

### NTLM Type 1 (NEGOTIATE) flags — FIXED

| Field | Windows 11 SMB | DotNetPacket (before) | DotNetPacket (after) |
| --- | --- | --- | --- |
| Flags | `0xe20882b7` | `0xe2888237` | `0xe20882b7` |
| Key difference | has `NEGOTIATE_LM_KEY` (0x80), lacks `NEGOTIATE_TARGET_INFO` (0x800000) | had `TARGET_INFO`, lacked `LM_KEY` | **matched** |

A real Windows SMB client sets `NEGOTIATE_LM_KEY` in its Type 1 and omits `NEGOTIATE_TARGET_INFO`
(the server provides target info anyway via the challenge). Both flags are flipped in the Type 3
(Authenticate) — `TARGET_INFO` is added, `LM_KEY` is removed — which DotNetPacket now also does.
impacket's SMB Type 1 sends `TARGET_INFO` without `LM_KEY`, so a detection keying on the Type 1
flag word still separates impacket from both Windows and DotNetPacket.

The LDAP bind Type 1 (`0xe2188297`) was already correct — it matches Windows LDAP exactly.

### NTLM Type 3 (AUTHENTICATE) flags — already correct

| Field | Windows 11 SMB | DotNetPacket |
| --- | --- | --- |
| Flags | `0xe2888235` | `0xe2888235` |

No change needed — already matched.

### NTLM VERSION block (build number) — FIXED

| Field | Windows 11 | DotNetPacket (before) | DotNetPacket (after) |
| --- | --- | --- | --- |
| Version | 10.0.26100 rev 0x0F | 10.0.19041 rev 0x0F | **10.0.26100** rev 0x0F |

The build number was a placeholder from Windows 10 20H1. Updated to Windows 11 24H2 (build 26100)
to match the captured client exactly.

### SMB2 NEGOTIATE SecurityMode — FIXED

| Field | Windows 11 | DotNetPacket (before) | DotNetPacket (after) |
| --- | --- | --- | --- |
| SecurityMode | `0x02` (SigningEnabled) | `0x01` (SigningEnabled) | `0x03` (SigningEnabled\|SigningRequired) |

Windows 11 sends `0x02`; DotNetPacket now sends `0x03` (`SigningEnabled | SigningRequired`), which is
the more conservative posture. Both differ from impacket's `0x01` (SigningEnabled only). The
`SigningRequired` bit is a deliberate, documented choice — it is the default for modern Windows domain
members and stronger than what impacket sends. A detection keying on "SigningEnabled-only NEGOTIATE"
matches impacket and misses both Windows and DotNetPacket.

### SMB2 NEGOTIATE Capabilities — ALIGNED (minor residual)

| Field | Windows 11 | DotNetPacket (before) | DotNetPacket (after) | impacket |
| --- | --- | --- | --- | --- |
| Capabilities | `0xFF` | `0x6F` | `0x7F` | `0x40` (DFS only) |

DotNetPacket added `SMB2_GLOBAL_CAP_PERSISTENT_HANDLES` (0x10), raising from `0x6F` to `0x7F`.
Windows sends `0xFF` which includes an **undocumented bit 0x80** — not in MS-SMB2 and not added
here to avoid undefined behaviour. The remaining gap (`0x7F` vs `0xFF`) is a single undocumented
bit; all documented capabilities match.

### SMB2 NEGOTIATE general — already correct

| Field | Windows 11 | DotNetPacket |
| --- | --- | --- |
| Dialect count | 5 | 5 |
| ClientGuid | stable per-machine | stable per-machine |
| Negotiate contexts | preauth + encryption + compression + transport caps | preauth + encryption + netname |

Both send 5 dialects (`0x0202, 0x0210, 0x0300, 0x0302, 0x0311`). The negotiate context set differs
slightly — Windows includes compression and transport-capabilities contexts; DotNetPacket includes a
netname context — but both include the critical preauth integrity and encryption contexts. The
difference in context set is a minor fingerprint (context presence, not values).

### DCERPC sealed bind: SPNEGO wrapping — FIXED

| Field | Windows 11 | DotNetPacket (before) | DotNetPacket (after) | impacket |
| --- | --- | --- | --- | --- |
| Auth type | `0x09` (GSS_NEGOTIATE) | `0x0A` (NTLMSSP) | `0x09` (GSS_NEGOTIATE) | `0x0A` (NTLMSSP) |
| NTLM wrapping | SPNEGO NegTokenInit/Resp | bare NTLMSSP | SPNEGO NegTokenInit/Resp | bare NTLMSSP |
| AUTH3 mechListMIC | present | absent | present | absent |

This was the most significant fix. A real Windows client wraps NTLM in SPNEGO for DCERPC
packet-privacy binds (auth type `RPC_C_AUTHN_GSS_NEGOTIATE` = 0x09), not bare NTLMSSP (0x0A).
The Windows DC actually **rejects** raw NTLMSSP at packet-privacy level with BIND_NAK reason 8,
so this was both a correctness fix and a realism fix. The SPNEGO mechListMIC in AUTH3 completes
the three-leg GSS exchange. impacket uses raw NTLMSSP (0x0A) and happens to work against Samba
but fails against a strict Windows DC — a divergence from Windows and a detection point.

**Detection implication:** a DCERPC BIND with auth_type=0x0A (raw NTLMSSP) at packet-privacy level
is a strong impacket/tool fingerprint. A real Windows client always uses 0x09 (SPNEGO). DotNetPacket
now matches Windows; impacket does not.

### DCERPC BIND context count — known residual

| Field | Windows 11 | DotNetPacket | impacket |
| --- | --- | --- | --- |
| p_context_elem count | 3 (NDR32 + NDR64 + BTFN) | 2 (NDR32 + BTFN) | 1 (NDR32 only) |

DotNetPacket intentionally omits NDR64 (no stub encoder; Windows rejects NDR v2 when NDR64 is
co-offered without a complete NDR64 implementation). impacket offers only NDR32. The 2-vs-3 context
count is a known residual difference vs Windows; DotNetPacket is closer to Windows than impacket
(2 vs 1 vs 3).

### smbexec on Windows — Defender detection finding

When `smbexec` was run against the Windows DC, Windows Defender detected and blocked it:
`STATUS_VIRUS_INFECTED` was returned. This confirms the example's behavioural fidelity — the
detection fires on the svcctl create-start-delete *pattern*, not on impacket-specific string tokens
(which DotNetPacket deliberately diverges from). This is exactly the kind of behavioural detection
the project aims to study: Defender's rule fires regardless of the tool's command-line syntax,
service names, or temp-file conventions. impacket smbexec would trigger the same rule. The finding
is recorded here, not fixed — evasion is out of scope.

### rpc-shares-sealed (NTLM sealed pipe) — FIXED

The `rpc-shares-sealed` example previously failed against Windows with BIND_NAK because it used
raw NTLMSSP (auth type 0x0A). The SPNEGO wrapping fix (above) resolved this — sealed RPC pipes
now authenticate via GSS-NEGOTIATE (0x09) with full SPNEGO, matching Windows.

### Example validation summary

~85 of the ported examples passed against the Windows DC. Notable findings:
- **4 expected failures** (features the DC/Samba doesn't support): rpc-eventlog (MS-EVEN not
  available), rpc-sessions-ts (MS-TSTS not available), rpc-changepw (password policy restriction),
  ldap-signing (expected behaviour).
- **2 bugs under investigation**: rpc-reginfo (ERROR_INVALID_PARAMETER), wmiquery/wmiexec (NTLMLogin
  returned no IWbemServices pointer — Windows-target CIM codec boundary).

## Signature-divergence audit (2026-11-15)

A full sweep of `src/` for places where DotNetPacket could accidentally carry an
impacket/Python fingerprint or copy a tool-specific IOC verbatim. Verdict: the
protocol *structures* stay faithful (that is the protocol), but every *tool payload*
and *runtime fingerprint* either already diverges or was made to. Summary:

| Surface | impacket / Python tell | DotNetPacket | Verdict |
| --- | --- | --- | --- |
| smbexec service binPath | `%COMSPEC% /Q /c echo … 2^>^&1 … \__output_… .bat` | `cmd.exe /c … %TEMP%\<r16>.cmd`, alphanumeric names | diverged (2026-11-12) |
| atexec task XML / command | `StartBoundary 2015-07-15T20:35:13.2757294`, `P3D`, `/C … %windir%\Temp\<r8>.tmp` | `2019-05-02T14:00:00`, `PT72H`, `cmd.exe /c … %SystemRoot%\Temp\<r12>.log` | diverged (2026-11-13) |
| **HTTP relay `Server:` banner** | **`BaseHTTP/0.6 Python/3.x`** (stdlib default — a blatant Python/impacket tell) | `Microsoft-IIS/10.0` | already realistic + divergent |
| NTLM `VERSION` block | impacket default `0.0.0` rev `0x0F` (or absent) | `10.0.26100` rev `0x0F` (Windows 11 24H2 — matched to real capture) | already realistic + divergent |
| SMB2 `ClientGuid` | random per run/connection | **stable per-machine** (derived from /etc/machine-id; `-client-guid` to pin) | diverged + realistic (2026-11-30) |
| NTLM `Workstation` | tool-set or empty | the real .NET host NetBIOS name (what Windows sends) | realistic (observable by design) |
| svcctl demo service name | n/a (impacket psexec drops RemComSvc) | `DotNetPacketLab` — our *own* benign, branded, self-deleting marker | intentionally non-impacket |
| **DRSBind `puuidClientDsa`** | fixed **`e24d201a-…-0000f875ae0d`** (NTDSAPI GUID; impacket + mimikatz + ntdsapi) | **per-run GUID** (like a real DC's unique DSA objectGUID) | diverged (2026-11-19) |
| **DRSBind `DRS_EXTENSIONS_INT.Pid`** | `0` (impacket hardcodes) | real process id (no real process is PID 0) | diverged (2026-11-19) |
| **`BaseRegEnumKey` `lpClassIn`** | **64 literal space chars** as the class *input* (impacket `hBaseRegEnumKey`) | **empty** class input (Length 0) with a sized buffer, like `lpNameIn` / a real `RegEnumKeyExW` | diverged (2026-11-19) |
| **`BaseRegCreateKey` `dwOptions`** | **`0x00000001`** (REG_OPTION_VOLATILE — impacket `hBaseRegCreateKey` default; the key vanishes on reboot) | **`0`** (REG_OPTION_NON_VOLATILE — what a real `reg add` sends for a persistent key) | diverged + realistic (2026-12-18) |
| **TDS LOGIN7 `ClientID`** | **`01:02:03:04:05:06`** (impacket `tds.TDS_LOGIN` hardcoded fake MAC — a blatant static tool tell) | **stable per-machine locally-administered unicast MAC** (derived from /etc/machine-id, like `ClientGuid`) | diverged + realistic (2026-12-23) |
| **TDS LOGIN7 `TDSVersion`** | **`0x00000071`** (TDS 7.1 / SQL Server 2000 — impacket's non-TDS8 default) | **`0x04000074`** (TDS 7.4 / SQL Server 2012+, what a modern SqlClient/ODBC driver negotiates; sets `OptionFlags3` bit `0x08`) | diverged + realistic (2026-12-23) |
| **TDS SQL_BATCH ALL_HEADERS** | **omitted** on impacket's default 7.x path (no stream header before the SQL text) | **present** — the ALL_HEADERS TRANSACTION_DESCRIPTOR a real TDS 7.2+ client always sends (byte-identical to impacket's TDS-8.0 path) | diverged + realistic (2026-12-23) |
| NDR referent ids / pad fill | random ids, `0xAB`/`0xBF` pad | MIDL-style `0x00020000+`, zero pad | diverged (anti-fingerprint pass) |
| hashcat/john formats (`$krb5*$`, NetNTLMv2) | format is the *consumer contract* | identical (must match hashcat) | faithful by necessity |
| GPP AES key, MS-DTYP SD/ACE/SID bytes, NDR stubs, Kerberos ASN.1 | protocol-mandated bytes | identical | faithful by necessity |

Rule of thumb applied everywhere: **a wire *structure* dictated by the protocol stays
byte-faithful; a *payload* the tool author invented (command lines, script/task templates,
hardcoded names, dates, banners) gets a fixed, documented divergence** — same behaviour,
different fingerprint. Not evasion: nothing here obfuscates, encodes, or dodges per-call;
the goal is to let a SOC prove a brittle string rule misses a reimplementation while a
behavioural rule still fires. Each divergence is pinned by a test asserting impacket's
tokens are absent and the behaviour is present.

### Kerberos (-k) SMB authentication — 2026-11-16

`-k` swaps the whole SMB auth fingerprint from NTLM to Kerberos: instead of NTLMv2 SESSION_SETUP
rounds, the wire shows AS-REQ/REP → TGS-REQ/REP (service ticket for `cifs/<host>`) → a single
SESSION_SETUP carrying SPNEGO(**MS KRB5** mechType) wrapping a GSS `[APPLICATION 0]` AP-REQ (standard
KRB5 OID, TOK_ID 0x0001). That is the durable behavioural signal — a detection keyed on NTLMSSP in
SESSION_SETUP misses a Kerberos login entirely; one keyed on "SMB SESSION_SETUP with a Kerberos
AP-REQ" catches it regardless of the client runtime. The AP-REQ authenticator carries the RFC-1964
GSS checksum (type 0x8003) with impacket's SMB flag word **minus `GSS_C_DCE_STYLE`**: with DCE_STYLE
(impacket's value, aimed at Windows) Samba returns `accept-incomplete` and demands a second SPNEGO
leg, so DotNetPacket omits it and completes in one round, which Samba answers STATUS_SUCCESS.

**Enctype divergence:** DotNetPacket's Kerberos is **RC4-HMAC**; impacket defaults to **AES256**. Both
produce a valid AP-REQ, but the ticket etype differs on the wire (a defender can see RC4 vs AES in the
AS-REP/TGS-REP). On modern Samba the RC4 session authenticates (non-guest, signed) but the PAC groups
are not applied to the token, so privileged shares/RPC return ACCESS_DENIED — Samba's RC4 hardening,
and the reason AES is the remaining parity work.

## What this means for detections

- A rule matching SMB2 NEGOTIATE **Capabilities == `0x40`** or **a single
  AES-128-CCM cipher** is fingerprinting *impacket's defaults*, not attacker
  behavior. It would **miss** DotNetPacket — and, more importantly, miss a real
  Windows client or any reimplementation that mirrors Windows.
- A rule matching **"NTLMSSP NEGOTIATE with no Version field"** is likewise an
  impacket (and some other tool) artifact. DotNetPacket includes the Version block,
  so it evades that rule by *looking more like Windows* — not by evasion tricks.
- The durable signal is **behavioral**: the sequence NEGOTIATE → SESSION_SETUP
  (NTLMv2) → TREE_CONNECT(IPC$) → BIND(svcctl) → CreateServiceW is the same
  whether the client is Python or .NET. Detections keyed on that call sequence and
  its state machine survive a tool being rewritten; detections keyed on the fields
  above do not.
- A rule keying on **`0xAA`/`0xBB` NDR padding bytes** in DCERPC stubs is an
  impacket marshaller artifact — DotNetPacket zero-fills (as Windows tends to), so
  that rule misses it. Likewise **"NTLMSSP on the RPC auth trailer with no Version
  field"** is the same impacket tell as on the SMB path.
- Over TCP the durable signal is again the **sequence**: EPM `ept_map` on port 135
  → connect to the returned dynamic port → authenticated BIND → the interface's
  calls. That mapper→dynamic-port→bind flow is identical for impacket, DotNetPacket,
  and Windows; the per-field tells above (version block, pad fill, referent ids) are
  what separate the runtimes, and they do **not** separate DotNetPacket from Windows.

## NDR request-marshalling choices (anti-fingerprint pass, 2026-11)

A deliberate pass to make request-side NDR look like a Windows client rather than
either impacket *or* a DotNetPacket-specific shape:

| Choice | DotNetPacket | impacket | Windows (MIDL) | Status |
| --- | --- | --- | --- | --- |
| Referent ids | sequential `0x00020000` + 4 per pointer | heap/randomish request ids | sequential `0x00020000` + 4 | **matched to Windows.** Previously a single constant `0x00020000` for every pointer — a DotNetPacket-only tell that also aliased distinct pointers. Now distinct and MIDL-style. |
| NDR alignment pad fill | `0x00` | `0xAA`/`0xBB` | `0x00` | matched to Windows (see above). |
| `LsarLookupSids2` / `LsarLookupNames2` ClientRevision | `2` | `1` | `2` | matched to Windows. impacket's `hLsarLookupSids2`/`hLsarLookupNames2` default ClientRevision to 1 (pre-Win2003); a modern Windows client sends 2, so DotNetPacket sends 2. |

Calls with **no** request-side discretion (fully determined by the handle + inputs, so
nothing to fingerprint and nothing to revisit): `LsarEnumerateAccountRights` (opnum 36) —
the request is the policy handle plus the account SID marshalled as an embedded conformant
RPC_SID, with no referent pointers, no pre-sized out-buffers, and no option/revision fields.
DotNetPacket's bytes here are identical to impacket's and to what Windows must send.
`LsarLookupPrivilegeValue` (opnum 31) and `LsarLookupPrivilegeName` (opnum 32) are the same:
the request is the policy handle plus either a privilege name (an RPC_UNICODE_STRING, exact-count
buffer, no NUL — Length/MaxLength 32, MaxCount/ActualCount 16 for `SeDebugPrivilege`, matching
impacket byte-for-byte) or a LUID. The only per-field difference from impacket is the string's
referent id (impacket's heap-ish value vs DotNetPacket's sequential `0x00020000`), already covered
by the referent-id row above — i.e. a point where DotNetPacket matches Windows/MIDL, not impacket.

### Pending further Windows capture analysis (currently ≈ impacket; revisit)

**Note (2027-01-02):** The Windows 11 24H2 capture landed and resolved the top-level
fingerprint items (NTLM flags, build number, SMB2 SecurityMode/Capabilities, DCERPC
SPNEGO wrapping — see the comparison section above). The items below are deeper
request-side *discretionary* values that were not exercised in the baseline capture
(they need targeted per-RPC captures or Windows-side ETW tracing). They remain
flagged for a second-pass capture:

- **`BaseRegEnumKey` `lpClassIn`** — **resolved 2026-11-19 (diverged).** impacket sends 64 literal
  space characters as the class *input* (a tool tell: the class is an OUTPUT, so a real client has no
  reason to fill the input with spaces). DotNetPacket now sends an **empty** class input (Length 0) with
  a sized buffer, exactly like its `lpNameIn` field and like a real `RegEnumKeyExW`. Validated live
  against the Samba DC (`rpc-regkeys` still returns the subkeys) and confirmed on the wire
  (`regenumkey-classdiverge.pcap`: the `BaseRegEnumKey` request loop carries no 64-space UTF-16 blob).
  The **`lpNameIn` buffer = 1024 bytes** first-guess is left ≈ impacket (see the deliberate-non-divergence
  note below).

**Deliberately left ≈ impacket (not a guess worth making without a Windows capture).** The remaining
items below were evaluated in the 2026-11-19 pass and *intentionally not* diverged, because the only
honest realistic alternative is unknown and changing them blindly would risk creating a fresh
*DotNetPacket-only* fingerprint — the opposite of this project's goal — or making the server truncate/
fault. They stay flagged for a real Windows capture rather than churned into guesses:
  - the `0xFFFFFFFF` "return everything" length sentinels (`SamrEnumerate*`, `SamrQueryDisplayInformation`):
    Windows paging tools often send bounded values, but Windows "slurp" wrappers send `0xFFFFFFFF` too, so
    this is a coin-flip, not a known tell; diverging also needs an `EnumerationContext` paging loop added to
    the `Enumerate*` path (today single-shot) or it would truncate a large domain — correctness risk on the
    `dcsync-all` enumeration for no proven realism gain.
  - samr open-handle `DesiredAccess = MAXIMUM_ALLOWED`: common and legitimate on real Windows too, so not a
    clean tell; requesting a narrower specific mask risks under-granting and breaking the follow-on call.
  - the `BaseRegEnumValue`/`BaseRegQueryValue` first-guess buffer sizes: a discretionary size behind a
    grow-on-`ERROR_MORE_DATA` loop; the realistic value is derived from `RegQueryInfoKey`, which we don't
    call, so any fixed guess is as arbitrary as impacket's.
- **`BaseRegEnumValue` / `BaseRegQueryValue` pre-allocated buffer sizes** (256 / 512
  bytes, then grow on `ERROR_MORE_DATA`). The two-call grow pattern itself is
  protocol-driven and Windows-like; the exact first-guess size is a discretionary
  value copied from impacket/reg.exe convention.
- **`SamrQueryDisplayInformation` `EntryCount` / `PreferredMaximumLength` = `0xFFFFFFFF`.** Taken
  from impacket's `hSamrQueryDisplayInformation` defaults — the "return as much as fits" sentinels,
  which make the DC return the whole display list in one call. A real Windows admin tool typically
  pages with a bounded `PreferredMaximumLength` and `SamrGetDisplayEnumerationIndex`. The paging
  *loop* DotNetPacket implements (resume from the last Index on STATUS_MORE_ENTRIES) is Windows-like
  and protocol-driven; the one-shot `0xFFFFFFFF` first request is the discretionary bit left ≈ impacket
  until a Windows capture shows a real page size.
- **`LsarLookupPrivilegeDisplayName` `ClientLanguage` / `ClientSystemDefaultLanguage` = `0x0409` (en-US).**
  The call takes the caller's preferred and system-default LANGIDs; impacket has no helper/default,
  so DotNetPacket sends en-US. A real Windows client sends its actual locale (and the server's
  `LanguageReturned` echoes what it could supply). Protocol-valid and the server returns English
  regardless on this lab; revisit if a Windows capture shows a different default locale.
- **samr open-handle `DesiredAccess` = `MAXIMUM_ALLOWED` (`0x02000000`).** All the samr open
  calls (SamrConnect, SamrOpenDomain, SamrOpenUser, SamrOpenAlias) request MAXIMUM_ALLOWED, taken
  from impacket convention. It is protocol-valid and the server grants whatever the caller is
  entitled to, but a real Windows admin tool often requests a *specific* access mask (e.g.
  ALIAS_LIST_MEMBERS `0x0004` for a members read) rather than MAXIMUM_ALLOWED. Left ≈ impacket
  across all the opens for consistency; revisit when a Windows capture shows the real masks.
- **`SamrLookupNamesInDomain` / `SamrLookupIdsInDomain` array `MaxCount` = 1000.** This
  one is **IDL-mandated** (`size_is(1000)`) — every client including Windows sends
  1000, so it is *not* a fingerprint. Noted here only to record that it was checked.
- **Conformant-varying string NUL handling.** DotNetPacket appends and counts a NUL
  terminator for `[string]` buffers (as Windows does for NUL-counted strings) but
  sends exact-count (no-NUL) buffers for the samr name arrays (matching what the
  server returned in captures). Believed correct per MS-DTYP; revisit if a Windows
  capture shows otherwise.

## Caveat

These diffs are DotNetPacket vs. impacket, now validated against a **real Windows 11
24H2 capture** (the "third column"). Where DotNetPacket differs from impacket it is
confirmed *closer* to Windows — see the **"Windows 11 24H2 capture comparison"**
section above. Known remaining gaps where DotNetPacket itself still differs from
Windows are tracked in `PORTING_STATUS.md` and in the comparison section (SMB2
Capabilities bit 0x80, DCERPC NDR64 context count). SMB2 CREATE create-contexts
(MxAc/QFid) and a stable ClientGuid were closed earlier; NTLM flags, build number,
SMB2 SecurityMode, and DCERPC SPNEGO wrapping were closed by the 2027-01-02 capture
comparison pass.

## samr: SamrConnect5 (opnum 64) vs impacket's SamrConnect / SamrConnect2

A current Windows SAMR client opens the SAM server with **SamrConnect5** (opnum 64),
passing `InVersion = 1` and a `SAMPR_REVISION_INFO_V1` with `Revision = 3`. impacket's
`samrdump`/SAMR helpers use the older **SamrConnect** (opnum 0) or **SamrConnect2**
(opnum 57). DotNetPacket now issues **SamrConnect5** as its default connect (falling back
to opnum 0 only if the server faults), so the opening SAM call looks like Windows rather
than impacket. `ServerName` is ignored by the server (MS-SAMR 3.1.5.1.2), so an empty
string is sent; the fingerprint that matters is the opnum, `InVersion`, and the
`SAMPR_REVISION_INFO` revision. Detections keyed on "opnum 0 / opnum 57 opens SAM" will
not match this client; a Windows-like detection keyed on opnum 64 will.

## Kerberoast: RC4-downgrade vs AES request etype (get-userspns)

The classic Kerberoast requests the service ticket with an RC4 (etype 23) req-body etype list to
coax a crackable RC4-encrypted ticket out of accounts that still hold an RC4 key — a well-known
attacker downgrade and a strong detection signal (a TGS-REQ whose req-body etype is RC4-only).
DotNetPacket's get-userspns sends that RC4 downgrade by default, matching impacket's GetUserSPNs,
and now also offers an `aes` toggle that requests AES-256 (etype 18) / AES-128 (etype 17) like a
legitimate modern client. The ticket's actual enc-part etype is the service account's key etype
(an AES-only account yields $krb5tgs$18 regardless of the request), so the research value is the
*request* etype on the wire: a detection keyed on the RC4-downgrade req-body fires on the default
path and not on the `aes` path, letting the SOC capture and diff both profiles from this client.

# Realism doctrine

The research goal of DotNetPacket is to emit traffic that looks like a **legitimate,
modern Windows / .NET client** performing the same operation — *not* like impacket,
and *not* like a minimal protocol demo. Detections built against realistic traffic
generalize; detections built against tool quirks are brittle (that brittleness is
the exact problem this project exists to study).

Treat this as a hard requirement when porting anything that goes on the wire.

## Principles

1. **Speak the dialects a real client speaks.**
   Modern Windows does not use SMB1 — SMB1 traffic is itself an anomaly on a
   current network. Prefer SMB2/3. When offering SMB 3.1.1, send the negotiate
   contexts a real client sends (see below); offering 3.1.1 *without* contexts is
   a tell.

2. **Populate client fields the way Windows does, not with library defaults.**
   impacket and other tools ship recognizable constant values (client GUIDs,
   capability flags, workstation names). Fill these to match a real client:
   - **ClientGuid**: real clients use a *stable per-machine* GUID. DotNetPacket
     now derives one stable per-machine GUID (`Smb2ClientIdentity`, from
     `/etc/machine-id` or the hostname) and reuses it across connections, instead
     of the old random-per-connection value (which impacket also uses — "the GUID
     changes every connection" is a tool tell). Pin a specific host identity with
     `-client-guid <guid>` for a study.
   - **Capabilities / SecurityMode**: use the set a real Windows workstation
     advertises (DFS, LEASING, LARGE_MTU, MULTI_CHANNEL, DIRECTORY_LEASING,
     ENCRYPTION; signing enabled). Don't invent combinations.
   - **Names / domains**: use plausible lab hostnames and casing, not `WORKGROUP`
     placeholders or tool defaults, unless that is what you are testing.

3. **Order and sizes match the spec exactly.**
   Field order, structure sizes (including SMB2's "+1" `StructureSize` quirk),
   padding, and 8-byte alignment of negotiate contexts must match MS-SMB2. A
   capture that is one pad byte off is a fingerprint.

4. **Sequence and pacing look like a session, not a script.**
   MessageId increments, credit request/charge values, and the request/response
   cadence should resemble a real client's. Avoid firing structurally valid but
   behaviorally odd sequences unless that is the thing under study. The SMB2
   client runs a real **credit window** (implemented 2026-11-29): it charges
   multiple credits for large READ/WRITE/IOCTL (MS-SMB2 3.1.5.2), advances
   MessageId by the charge, and ramps CreditRequest to keep a window topped up —
   not a flat CreditCharge/CreditRequest of 1. Large reads use ~1 MiB chunks, so
   the read pattern looks like Windows (a few big reads) rather than a tool
   streaming 64 KiB at a time.

5. **No evasion.** Realism here means *indistinguishable from a normal client*,
   never *engineered to defeat a sensor*. If a change's purpose is to dodge
   detection rather than to faithfully mimic a legitimate client, it does not
   belong here (see `CLAUDE.md`).

## SMB 3.1.1 negotiate contexts — the realistic set

A current Windows 10/11 client sends these negotiate contexts on the SMB2
NEGOTIATE request (MS-SMB2 2.2.3.1), 8-byte aligned, in roughly this order:

| Context | Type | Notes | In DotNetPacket |
| --- | --- | --- | --- |
| Preauth Integrity Capabilities | 0x0001 | SHA-512, 32-byte random salt | **implemented** |
| Encryption Capabilities | 0x0002 | AES-128-GCM, AES-128-CCM (Win11 adds AES-256) | **implemented** |
| Compression Capabilities | 0x0003 | LZNT1, LZ77, LZ77+Huffman, Pattern_V1 (CHAINED) | **implemented** |
| Netname Negotiate Context Id | 0x0005 | the server name the client dialed, as UTF-16LE | **implemented** |
| Signing Capabilities | 0x0008 | AES-128-GMAC, AES-128-CMAC | **implemented** |

`Smb2NegotiateRequest` sends all five contexts a modern Windows 10/11 client sends,
in the order above (8-byte aligned, MS-SMB2 2.2.3.1). The netname carries the host
the client dialed (set by `Smb2Client.Negotiate` to the connection target). This is a
deliberate, detection-relevant divergence from impacket, which sends **only** the first
two contexts (Preauth + Encryption) — see `docs/WIRE_DIFF.md` for the pinned capture
diff. The contexts are settable on `Smb2NegotiateRequest`, so a specific Windows build's
profile (e.g. a Win10 pre-2004 client with no signing context) can be reproduced for a
given study.

## Authentication & signing realism

- NTLMv2 inside SPNEGO is implemented with a Windows-like flag set, a version
  block, the server's echoed target info, a message MIC, and the SPNEGO
  mechListMIC. SMB 3.1.1 message signing (preauth integrity + SP800-108 KDF)
  is implemented for **both** AES-128-CMAC and AES-128-GMAC, and the client follows
  the algorithm the server selects from the SMB2_SIGNING_CAPABILITIES negotiate
  context (a Win11/Server-2022 session uses AES-GMAC). Validated against a
  signing-mandatory server. Note: advertise a signing algorithm only if it is
  implemented — offering AES-GMAC while signing with CMAC makes every signed PDU
  fail on a server that honours the context.
- **CREATE create contexts.** A real client attaches create contexts to a file
  open; `Smb2CreateRequest` sends MxAc (maximal access) + QFid (on-disk id) like
  Windows. DH2Q (durable handle v2) is available but off by default because a real
  client only sends it with a lease/oplock — offering it alone is exactly the kind
  of "invented combination" to avoid. The lease context (RqLs v2) is sent on
  file opens — read+handle+write on a file, read+handle on a directory (never
  write-caching on a directory), with RequestedOplockLevel = LEASE — like Windows.
- The NTLMv2 AUTHENTICATE target info adds the `MsvAvTargetName` pair a real client
  sends (the server SPN `cifs/<server-dns-name>`, built from the DNS computer name in
  the CHALLENGE), alongside the MIC-present `MsvAvFlags` bit. As of 2026-12-17 the SMB
  login also sends the all-zero `MsvAvChannelBindings` (0x000A, 16 bytes) that Windows'
  NTLM SSPI always emits on a non-TLS channel ([MS-NLMP] 2.2.2.1) — a real TLS binding
  value would be supplied for an LDAPS/HTTPS EPA bind.
- NTLM **key exchange** is done on the SMB login as of 2026-12-17: `NEGOTIATE_KEY_EXCH`
  + `NEGOTIATE_SEAL` are set, a random ExportedSessionKey is RC4-wrapped into the Type 3,
  and — because SEAL is negotiated — the SPNEGO mechListMIC is a **sealed** GSS signature
  (checksum RC4-encrypted via `NtlmSecurityContext`). This matches Windows/impacket; our
  old base-key shape matched neither. See docs/WIRE_DIFF.md (2026-12-17).
- **LDAP recon no longer binds in cleartext** (2026-12-17). The default bind for the
  password-based LDAP commands (GetADUsers/GetADComputers/findDelegation/GetLAPSPassword…)
  on plaintext 389 is a GSS-SPNEGO **NTLM sign-and-seal** bind, then every PDU is sealed —
  as a real Windows client and impacket (`signing=True`) do. A cleartext LDAP simple bind
  (the old default) matched neither and is refused by a signing-required DC; it is now only
  used under `-ldaps` (TLS already seals it) or when forced with `-ldap-simple-bind`. The
  sealed Type 3 carries the same Windows-shaped, impacket-divergent fields as the SMB path
  (NetBIOS Workstation, all-zero MsvAvChannelBindings, `ldap/<host>` target name). The seal
  layer (`NtlmLdapSealer`) ports impacket's `spnego.SPNEGOCipher`. See docs/WIRE_DIFF.md
  (2026-12-17, LDAP sealed-bind note).
- Remaining auth realism gap (a potential discriminator): Kerberos is not offered inside
  SPNEGO on the NTLM path (a domain-joined Windows client prefers Kerberos over NTLM —
  NTLM-only is itself a signal in an AD environment; the dedicated `-k` path does use
  Kerberos).

## How to check realism

For any ported exchange, capture it and compare against a real client:

```bash
# capture the lab exchange
tcpdump -i any -w capture.pcap 'tcp port 445'

# inspect what actually went on the wire
tshark -r capture.pcap -O smb2
```

Then diff against a capture of a genuine Windows client doing the same thing.
Record differences (and whether they are detection-relevant) in the
"Wire-compatibility notes" section of `PORTING_STATUS.md`. Those diffs are the
research output.

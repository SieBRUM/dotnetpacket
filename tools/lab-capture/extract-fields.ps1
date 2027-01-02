# 05-extract-fields.ps1
# Run on WIN-CLIENT01 after 03 and 04 complete.
# Uses tshark (if installed) or pktmon to extract key protocol fields
# from both captures for side-by-side comparison.
#
# If tshark is not installed:
#   winget install Wireshark.Wireshark --accept-source-agreements --accept-package-agreements
# OR install Npcap + Wireshark silently.
#
# Output: C:\lab-captures\fields-windows.txt
#         C:\lab-captures\fields-dotnetpacket.txt

$ErrorActionPreference = 'Continue'
$outDir = 'C:\lab-captures'

# Try to find tshark
$tshark = Get-Command tshark -ErrorAction SilentlyContinue
if (-not $tshark) {
    $candidates = @(
        "${env:ProgramFiles}\Wireshark\tshark.exe",
        "${env:ProgramFiles(x86)}\Wireshark\tshark.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { $tshark = $c; break }
    }
}

if (-not $tshark) {
    Write-Host "[-] tshark not found. Install Wireshark first:"
    Write-Host "    winget install Wireshark.Wireshark --accept-source-agreements --accept-package-agreements"
    Write-Host ""
    Write-Host "Or install via Chocolatey:"
    Write-Host "    choco install wireshark -y"
    Write-Host ""
    Write-Host "Alternatively, just open the .pcapng files in Wireshark on another machine."
    exit 1
}

$ts = if ($tshark -is [string]) { $tshark } else { $tshark.Source }
Write-Host "[+] Found tshark at: $ts"

function Extract-Fields {
    param([string]$Pcap, [string]$OutFile)

    "=== SMB2 NEGOTIATE ===" | Out-File $OutFile
    & $ts -r $Pcap -Y "smb2.cmd == 0 && smb2.flags.response == 0" -T fields -e smb2.dialect_count -e smb2.security_mode -e smb2.capabilities -e smb2.client_guid -e smb2.negotiate_context_count 2>$null | Out-File $OutFile -Append

    "`n=== SMB2 NEGOTIATE RESPONSE ===" | Out-File $OutFile -Append
    & $ts -r $Pcap -Y "smb2.cmd == 0 && smb2.flags.response == 1" -T fields -e smb2.dialect -e smb2.server_guid -e smb2.capabilities -e smb2.max_trans_size -e smb2.max_read_size -e smb2.max_write_size 2>$null | Out-File $OutFile -Append

    "`n=== NTLM NEGOTIATE (Type 1) ===" | Out-File $OutFile -Append
    & $ts -r $Pcap -Y "ntlmssp.messagetype == 1" -T fields -e ntlmssp.negotiate.flags -e ntlmssp.negotiate.domain -e ntlmssp.negotiate.workstation 2>$null | Out-File $OutFile -Append

    "`n=== NTLM CHALLENGE (Type 2) ===" | Out-File $OutFile -Append
    & $ts -r $Pcap -Y "ntlmssp.messagetype == 2" -T fields -e ntlmssp.negotiate.flags -e ntlmssp.challenge.target_name 2>$null | Out-File $OutFile -Append

    "`n=== NTLM AUTHENTICATE (Type 3) ===" | Out-File $OutFile -Append
    & $ts -r $Pcap -Y "ntlmssp.messagetype == 3" -T fields -e ntlmssp.negotiate.flags -e ntlmssp.auth.domain -e ntlmssp.auth.username -e ntlmssp.auth.hostname 2>$null | Out-File $OutFile -Append

    "`n=== DCERPC BIND ===" | Out-File $OutFile -Append
    & $ts -r $Pcap -Y "dcerpc.pkt_type == 11" -T fields -e dcerpc.cn_num_ctx_items -e dcerpc.cn_bind_if_id -e dcerpc.cn_bind_trans_id 2>$null | Out-File $OutFile -Append

    "`n=== DCERPC BIND_ACK ===" | Out-File $OutFile -Append
    & $ts -r $Pcap -Y "dcerpc.pkt_type == 12" -T fields -e dcerpc.cn_num_results 2>$null | Out-File $OutFile -Append

    "`n=== KERBEROS AS-REQ ===" | Out-File $OutFile -Append
    & $ts -r $Pcap -Y "kerberos.msg_type == 10" -T fields -e kerberos.etype -e kerberos.kdc_options -e kerberos.till -e kerberos.rtime 2>$null | Out-File $OutFile -Append

    "`n=== KERBEROS AS-REP ===" | Out-File $OutFile -Append
    & $ts -r $Pcap -Y "kerberos.msg_type == 11" -T fields -e kerberos.etype -e kerberos.ticket.realm 2>$null | Out-File $OutFile -Append

    "`n=== KERBEROS TGS-REQ ===" | Out-File $OutFile -Append
    & $ts -r $Pcap -Y "kerberos.msg_type == 12" -T fields -e kerberos.etype -e kerberos.kdc_options -e kerberos.sname 2>$null | Out-File $OutFile -Append

    "`n=== LDAP BIND ===" | Out-File $OutFile -Append
    & $ts -r $Pcap -Y "ldap.protocolOp == 0" -T fields -e ldap.version -e ldap.authentication 2>$null | Out-File $OutFile -Append

    "`n=== SPNEGO ===" | Out-File $OutFile -Append
    & $ts -r $Pcap -Y "spnego" -T fields -e spnego.MechType 2>$null | Out-File $OutFile -Append

    Write-Host "[+] Fields extracted to $OutFile"
}

# Extract from both captures
if (Test-Path "$outDir\windows-baseline.pcapng") {
    Extract-Fields -Pcap "$outDir\windows-baseline.pcapng" -OutFile "$outDir\fields-windows.txt"
} else {
    Write-Host "[-] windows-baseline.pcapng not found — run 03 first"
}

if (Test-Path "$outDir\dotnetpacket-all.pcapng") {
    Extract-Fields -Pcap "$outDir\dotnetpacket-all.pcapng" -OutFile "$outDir\fields-dotnetpacket.txt"
} else {
    Write-Host "[-] dotnetpacket-all.pcapng not found — run 04 first"
}

Write-Host ""
Write-Host "=== Done ==="
Write-Host "Compare: diff C:\lab-captures\fields-windows.txt C:\lab-captures\fields-dotnetpacket.txt"
Write-Host "Or open both .pcapng files in Wireshark side-by-side."

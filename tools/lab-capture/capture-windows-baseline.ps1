# 03-capture-windows-baseline.ps1
# Run on WIN-CLIENT01 (the domain-joined member VM) as Administrator.
# Captures what a REAL Windows client puts on the wire when doing the same
# operations DotNetPacket examples exercise.
#
# Output: C:\lab-captures\windows-baseline.pcapng  (the reference pcap)
#         C:\lab-captures\env-metadata.txt          (VM identity/config)

$ErrorActionPreference = 'Continue'
$outDir = 'C:\lab-captures'

# ── 1. Prep ──────────────────────────────────────────────────────────────
New-Item -ItemType Directory -Path $outDir -Force | Out-Null

"=== Environment metadata ===" | Out-File "$outDir\env-metadata.txt"
whoami                          >> "$outDir\env-metadata.txt"
hostname                        >> "$outDir\env-metadata.txt"
ipconfig /all                   >> "$outDir\env-metadata.txt"
systeminfo | Select-String "OS Name|OS Version|System Type" >> "$outDir\env-metadata.txt"
Write-Host "[+] Metadata saved"

# ── 2. Disable NIC offloads for clean capture ────────────────────────────
Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object {
    $n = $_.Name
    Disable-NetAdapterLso -Name $n -ErrorAction SilentlyContinue
    Disable-NetAdapterRsc -Name $n -ErrorAction SilentlyContinue
    Write-Host "[+] Disabled offloads on $n"
}

# ── 3. Install RSAT AD tools (for Get-ADUser, Get-ADComputer, etc.) ─────
Write-Host "[*] Installing RSAT AD tools (may take a minute)..."
Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0 -ErrorAction SilentlyContinue
if (Get-Command Get-ADUser -ErrorAction SilentlyContinue) {
    Write-Host "[+] RSAT installed"
} else {
    Write-Host "[-] RSAT not available, LDAP captures will use net commands instead"
}

# ── 4. Clear cached state for fresh captures ─────────────────────────────
Write-Host "[*] Clearing Kerberos tickets and SMB sessions..."
klist purge 2>$null
net use * /delete /yes 2>$null

# ── 5. Start pktmon capture ──────────────────────────────────────────────
Write-Host "[*] Starting packet capture..."
pktmon start --capture --pkt-size 0 --file-name "$outDir\windows-baseline.etl"
Start-Sleep -Seconds 2

# ── 6. Exercise protocols ────────────────────────────────────────────────

# --- SMB2 (negotiate + session setup + tree connect + file ops) ---
Write-Host "[*] SMB2: net use + dir NETLOGON/SYSVOL..."
net use \\DC01.lab.local\NETLOGON /user:LAB\Administrator LabAdmin!2026
dir \\DC01.lab.local\NETLOGON
dir \\DC01.lab.local\SYSVOL
type \\DC01.lab.local\NETLOGON\dummy.txt 2>$null  # intentional read attempt
net use \\DC01.lab.local\NETLOGON /delete /yes
Start-Sleep -Seconds 1

# --- srvsvc (share enumeration) ---
Write-Host "[*] srvsvc: net view..."
net view \\DC01.lab.local
Start-Sleep -Seconds 1

# --- LDAP (AD queries) ---
Write-Host "[*] LDAP: AD queries..."
if (Get-Command Get-ADUser -ErrorAction SilentlyContinue) {
    Get-ADUser -Filter * -Server DC01.lab.local -Properties sAMAccountName,mail,pwdLastSet,lastLogon 2>$null | Out-Null
    Get-ADComputer -Filter * -Server DC01.lab.local -Properties sAMAccountName,dNSHostName,operatingSystem 2>$null | Out-Null
    Get-ADGroup -Filter * -Server DC01.lab.local -Properties sAMAccountName,groupScope,groupCategory 2>$null | Out-Null
    Get-ADDomain -Server DC01.lab.local 2>$null | Out-Null
    Write-Host "[+] RSAT LDAP queries done"
} else {
    # Fallback: basic LDAP via nltest/dsquery if available
    nltest /dsgetdc:lab.local 2>$null
    Write-Host "[*] RSAT not available, used nltest instead"
}
Start-Sleep -Seconds 1

# --- svcctl (service enumeration) ---
Write-Host "[*] svcctl: sc.exe query..."
sc.exe \\DC01.lab.local query | Out-Null
sc.exe \\DC01.lab.local queryex type=service state=all | Out-Null
Start-Sleep -Seconds 1

# --- winreg (remote registry) ---
Write-Host "[*] winreg: reg query..."
reg query \\DC01.lab.local\HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion /v ProgramFilesDir 2>$null
reg query \\DC01.lab.local\HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion 2>$null | Out-Null
Start-Sleep -Seconds 1

# --- Kerberos (fresh TGT + TGS) ---
Write-Host "[*] Kerberos: TGT/TGS via IPC$..."
klist purge 2>$null
net use \\DC01.lab.local\IPC$ /user:LAB\Administrator LabAdmin!2026
klist > "$outDir\klist-output.txt" 2>&1
net use \\DC01.lab.local\IPC$ /delete /yes
Start-Sleep -Seconds 1

# --- WMI/DCOM ---
Write-Host "[*] WMI: Get-WmiObject..."
$cred = New-Object PSCredential('LAB\Administrator', (ConvertTo-SecureString 'LabAdmin!2026' -AsPlainText -Force))
Get-WmiObject -ComputerName DC01.lab.local -Credential $cred Win32_OperatingSystem 2>$null | Out-Null
Get-WmiObject -ComputerName DC01.lab.local -Credential $cred Win32_ComputerSystem 2>$null | Out-Null
Start-Sleep -Seconds 1

# --- Task Scheduler ---
Write-Host "[*] Task Scheduler: schtasks..."
schtasks /query /s DC01.lab.local /u LAB\Administrator /p LabAdmin!2026 /fo LIST 2>$null | Out-Null
Start-Sleep -Seconds 1

# ── 7. Stop capture & convert ────────────────────────────────────────────
Write-Host "[*] Stopping capture..."
pktmon stop
pktmon etl2pcap "$outDir\windows-baseline.etl" --out "$outDir\windows-baseline.pcapng"
Start-Sleep -Seconds 1

# ── 8. Summary ───────────────────────────────────────────────────────────
Write-Host ""
Write-Host "=== Capture complete ==="
Get-ChildItem $outDir | Format-Table Name, Length -AutoSize
Write-Host ""
Write-Host "Files are at: $outDir"
Write-Host "Next: run 04-run-dotnetpacket-examples.ps1 to capture DotNetPacket traffic."

# 04-run-dotnetpacket-examples.ps1
# Run on WIN-CLIENT01 as Administrator.
# Exercises every DotNetPacket example against DC01.lab.local, capturing traffic.
#
# Output: C:\lab-captures\dotnetpacket-all.pcapng  (the comparison pcap)
#         C:\lab-captures\examples-output.txt       (stdout/stderr of every command)

$ErrorActionPreference = 'Continue'
$outDir   = 'C:\lab-captures'
$repoDir  = 'C:\netpacket'
$project  = "$repoDir\src\DotNetPacket.Examples"
$log      = "$outDir\examples-output.txt"
$dc       = 'DC01.lab.local'
$target   = "LAB/Administrator:LabAdmin!2026@$dc"
$ldapTarget = "lab.local/Administrator:LabAdmin!2026@$dc"

New-Item -ItemType Directory -Path $outDir -Force | Out-Null
"" | Out-File $log

# ── Auto clone / pull / build ────────────────────────────────────────────
if (-not (Test-Path "$repoDir\.git")) {
    Write-Host "[*] Cloning repository..."
    git clone https://github.com/SieBRUM/netpacket.git $repoDir
    Push-Location $repoDir
    git checkout claude/tender-johnson-706edv
    Pop-Location
} else {
    Write-Host "[=] Repository exists, pulling latest..."
    Push-Location $repoDir
    git pull
    Pop-Location
}

$dll = "$repoDir\src\DotNetPacket.Examples\bin\Release\net8.0\DotNetPacket.Examples.dll"
$needsBuild = $true
if (Test-Path $dll) {
    $dllAge  = (Get-Item $dll).LastWriteTime
    $srcAge  = (Get-ChildItem "$repoDir\src" -Recurse -Include *.cs,*.csproj | Sort-Object LastWriteTime -Descending | Select-Object -First 1).LastWriteTime
    if ($dllAge -ge $srcAge) {
        Write-Host "[=] Build is up to date, skipping"
        $needsBuild = $false
    }
}
if ($needsBuild) {
    Write-Host "[*] Building..."
    Push-Location $repoDir
    dotnet build -c Release
    Pop-Location
}

function Run-Example {
    param([string]$Name, [Parameter(ValueFromRemainingArguments)][string[]]$ExtraArgs)
    $allArgs = @('run', '--project', $project, '--no-build', '-c', 'Release', '--', $Name) + $ExtraArgs
    $argStr = ($ExtraArgs -join ' ')
    $line = "=== $Name $argStr ==="
    Write-Host $line
    $line | Out-File $log -Append
    try {
        $output = & dotnet @allArgs 2>&1
        $output | Out-String | Out-File $log -Append
    } catch {
        "ERROR: $_" | Out-File $log -Append
    }
    "---" | Out-File $log -Append
}

# ── Clear cached state ───────────────────────────────────────────────────
klist purge 2>$null
net use * /delete /yes 2>$null

# ── Start capture ────────────────────────────────────────────────────────
Write-Host "[*] Starting packet capture..."
pktmon start --capture --pkt-size 0 --file-name "$outDir\dotnetpacket-all.etl"
Start-Sleep -Seconds 2

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 1: SMB2 (no auth, then NTLM auth)
# ═══════════════════════════════════════════════════════════════════════════
Run-Example smb2-negotiate $dc
Run-Example smb-ntlminfo  $dc
Run-Example smb2-login    $target
Run-Example smb2-connect  $target "NETLOGON"
Run-Example smb2-ls       $target "SYSVOL"
Run-Example smb2-info     $target "NETLOGON"

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 2: DCERPC over named pipes (ncacn_np)
# ═══════════════════════════════════════════════════════════════════════════
Run-Example dcerpc-bind     $target
Run-Example rpc-dump        $target
Run-Example rpc-shares      $target
Run-Example rpc-shares-sealed $target "seal"
Run-Example rpc-shares2     $target
Run-Example rpc-sessions    $target
Run-Example rpc-srvinfo     $target
Run-Example rpc-remotetime  $target
Run-Example rpc-hostinfo    $target
Run-Example rpc-loggedon    $target

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 3: LSARPC / LSAT
# ═══════════════════════════════════════════════════════════════════════════
Run-Example rpc-lsa          $target
Run-Example rpc-lookupsid    $target
Run-Example rpc-lookupsid2   $target
Run-Example lookupsid        $target "1100"
Run-Example rpc-privs        $target
Run-Example rpc-auditpol     $target
Run-Example rpc-lsarole      $target
Run-Example rpc-whoami       $target
Run-Example rpc-lookupnames  $target "Administrator,Guest"
Run-Example rpc-lookupnames2 $target "Administrator,Guest"
Run-Example rpc-lookupnames3 $target "Administrator,Guest"
Run-Example rpc-privlookup   $target "SeDebugPrivilege"
Run-Example rpc-accountrights $target "S-1-5-32-544"
Run-Example rpc-rightholders $target "SeDebugPrivilege"

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 4: SAMR
# ═══════════════════════════════════════════════════════════════════════════
Run-Example rpc-enumusers    $target
Run-Example rpc-enumgroups   $target
Run-Example rpc-dispinfo     $target
Run-Example rpc-dispgroups   $target
Run-Example rpc-domaininfo   $target
Run-Example rpc-samrdump     $target
Run-Example rpc-passpol      $target
Run-Example rpc-userinfo     $target "Administrator"
Run-Example rpc-userpwpol    $target "Administrator"
Run-Example rpc-lookuprid    $target "Administrator,Guest,labuser"
Run-Example rpc-lookupid     $target "500,501,1000"
Run-Example rpc-aliasmem     $target "Administrators"
Run-Example net              $target "user"
Run-Example net              $target "group"
Run-Example net              $target "localgroup"

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 5: Services (svcctl)
# ═══════════════════════════════════════════════════════════════════════════
Run-Example rpc-services     $target
Run-Example rpc-svcctl       $target

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 6: Registry (winreg)
# ═══════════════════════════════════════════════════════════════════════════
Run-Example rpc-reg          $target
Run-Example rpc-regquery     $target "SOFTWARE\Microsoft\Windows\CurrentVersion" "ProgramFilesDir"
Run-Example rpc-regenum      $target "SOFTWARE\Microsoft\Windows\CurrentVersion"
Run-Example rpc-regkeys      $target "SOFTWARE\Microsoft\Windows\CurrentVersion"
Run-Example rpc-reginfo      $target "SOFTWARE\Microsoft\Windows\CurrentVersion"

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 7: LDAP (needs domain FQDN, not NetBIOS)
# ═══════════════════════════════════════════════════════════════════════════
Run-Example ldap-whoami      $ldapTarget
Run-Example ldap-rootdse     $ldapTarget
Run-Example get-adusers      $ldapTarget all
Run-Example get-adcomputers  $ldapTarget
Run-Example get-adgroups     $ldapTarget
Run-Example get-adspns       $ldapTarget
Run-Example get-gpos         $ldapTarget
Run-Example get-adous        $ldapTarget
Run-Example get-adprivusers  $ldapTarget
Run-Example get-addomain     $ldapTarget
Run-Example ldap-signing     $dc "lab.local"

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 8: Kerberos
# ═══════════════════════════════════════════════════════════════════════════
Run-Example get-npusers      "lab.local/noauth:LabPass!2026@$dc"
Run-Example kerb-tgt         $ldapTarget
Run-Example get-userspns     $ldapTarget

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 9: DCERPC over TCP (ncacn_ip_tcp) — needs epmapper on 135
# ═══════════════════════════════════════════════════════════════════════════
Run-Example rpc-dump-tcp     $dc
Run-Example rpcmap           $dc
Run-Example rpc-getarch      $dc
Run-Example rpc-epm-map      $dc
Run-Example machine-role     $target
Run-Example rpc-dclocator    $target "lab.local"

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 10: Registry write ops (winreg MS-RRP)
# ═══════════════════════════════════════════════════════════════════════════
Run-Example rpc-regadd       $target "SOFTWARE\DnpTest" "TestVal" "sz" "hello"
Run-Example rpc-regquery     $target "SOFTWARE\DnpTest" "TestVal"
Run-Example rpc-regdel       $target "SOFTWARE\DnpTest" "TestVal"
Run-Example rpc-regdel       $target "SOFTWARE\DnpTest"
# Registry save (the secretsdump hive-grab mechanism)
Run-Example rpc-regsave      $target "SAM" "C:\Windows\Temp\dnp-sam.hiv"
Run-Example rpc-regsave      $target "SYSTEM" "C:\Windows\Temp\dnp-system.hiv"
Run-Example rpc-regsave      $target "SECURITY" "C:\Windows\Temp\dnp-security.hiv"

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 11: DCOM / WMI (Windows-target-only for full response decode)
# ═══════════════════════════════════════════════════════════════════════════
Run-Example dcom-ping        $dc
Run-Example wmiquery         $target "SELECT Caption FROM Win32_OperatingSystem"
Run-Example wmiexec          $target "whoami"
Run-Example dcomexec         $target "whoami"

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 12: Windows-only protocols (Task Scheduler, Event Log, TS)
# ═══════════════════════════════════════════════════════════════════════════
Run-Example atexec              $target "whoami"
Run-Example rpc-schtasks-list   $target
Run-Example rpc-eventlog        $target "Security"
Run-Example rpc-sessions-ts     $target

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 13: smbexec (service-based exec, Windows-only)
# ═══════════════════════════════════════════════════════════════════════════
Run-Example smbexec          $target "whoami"

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 14: SAMR write ops (lab-only)
# ═══════════════════════════════════════════════════════════════════════════
Run-Example rpc-addcomputer  $target "DNPTEST01$"
Run-Example rpc-changepw     $ldapTarget "TempLabPw!99"
# Change the password back to the original
Run-Example rpc-changepw     "lab.local/Administrator:TempLabPw!99@$dc" "LabAdmin!2026"

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 15: SMB2 write ops (smbclient; lab-only)
# ═══════════════════════════════════════════════════════════════════════════
Run-Example smb2-mkdir       $target "NETLOGON" "dnp-test-dir"
Run-Example smb2-put         $target "NETLOGON" "$repoDir\CLAUDE.md" "dnp-test-dir\test.txt"
Run-Example smb2-ls          $target "NETLOGON" "dnp-test-dir"
Run-Example smb2-rm          $target "NETLOGON" "dnp-test-dir\test.txt"
Run-Example smb2-rmdir       $target "NETLOGON" "dnp-test-dir"

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 16: DCSync / DRSUAPI (secretsdump remote — lab-only)
# ═══════════════════════════════════════════════════════════════════════════
Run-Example dcsync           $target "Administrator" "LAB"
Run-Example dcsync-all       $target "LAB"

# ═══════════════════════════════════════════════════════════════════════════
# GROUP 17: LDAP query + write ops
# ═══════════════════════════════════════════════════════════════════════════
Run-Example ldap-query       $ldapTarget "(objectClass=domainDNS)" "objectSid,ms-DS-MachineAccountQuota"
Run-Example get-laps         $ldapTarget
Run-Example find-delegation  $ldapTarget

# ── Stop capture & convert ───────────────────────────────────────────────
Write-Host "[*] Stopping capture..."
pktmon stop
pktmon etl2pcap "$outDir\dotnetpacket-all.etl" --out "$outDir\dotnetpacket-all.pcapng"

# ── Summary ──────────────────────────────────────────────────────────────
Write-Host ""
Write-Host "=== All examples complete ==="
Get-ChildItem $outDir | Format-Table Name, Length -AutoSize
Write-Host ""
Write-Host "Output log:    $log"
Write-Host "Capture file:  $outDir\dotnetpacket-all.pcapng"
Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. Copy C:\lab-captures\ to a shared location"
Write-Host "  2. Open examples-output.txt and look for errors"
Write-Host "  3. Open pcapng files in Wireshark to compare traffic"

<#
.SYNOPSIS
    VM1 Windows target - audit policy, PowerShell logging, Sysmon, Fluent Bit -> Loki. BF-01.

.DESCRIPTION
    Idempotent. Run as Administrator inside VM1 while the host has it in provisioning mode
    ("lab-vmware.ps1 provision": NAT + read-only shared folder 'infra'):

        Set-ExecutionPolicy -Scope Process Bypass
        & '\\vmware-host\Shared Folders\infra\scripts\vm1-setup.ps1'

    Then shut down and run "lab-vmware.ps1 isolate" on the host.
    The shared folder needs VMware Tools in the guest (VM > Install VMware Tools).
    Without internet, put Sysmon.zip and fluent-bit-<ver>-win64.zip in -BundleDir first.

    Order matters: Sysmon must exist before Fluent Bit starts, or Fluent Bit refuses to
    subscribe to Microsoft-Windows-Sysmon/Operational and exits.
#>
[CmdletBinding()]
param(
    [string]$BundleDir = 'C:\lab-bundle',
    [string]$LabAdapter,                  # default: auto-detect (the adapter without a default route)
    [switch]$RenameComputer               # rename to vm1-win (reboot needed); the Loki label is fixed anyway
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest is 10x slower with the progress bar

$InfraDir = Split-Path -Parent $PSScriptRoot
$LabIp = '10.10.10.11'
$Vm3 = '10.10.10.10'

$FluentBitVersion = '5.1.1'
$FluentBitZip = "fluent-bit-$FluentBitVersion-win64.zip"
$FluentBitSha256 = '19fa6315446512a9130103b6caee39ea463e0fa60ad41e9566ab6fcf4ac42d1f'
$FluentBitHome = Join-Path $env:ProgramFiles 'fluent-bit'
$FluentBitData = Join-Path $env:ProgramData 'fluent-bit'

function Step([string]$Message) { Write-Host "`n==> $Message" -ForegroundColor Cyan }

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell (Run as Administrator).'
}

function Get-Bundle([string]$Name, [string]$Url) {
    New-Item -ItemType Directory -Force $BundleDir | Out-Null
    $path = Join-Path $BundleDir $Name
    if (-not (Test-Path $path)) {
        Write-Host "  downloading $Url"
        Invoke-WebRequest -Uri $Url -OutFile $path -UseBasicParsing
    }
    return $path
}

# ---------------------------------------------------------------------------------------
if (-not $LabAdapter) {
    # labnet has no gateway; the provisioning NAT adapter (if present) holds the default route
    $routed = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ifIndex)
    $candidates = @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' -and $routed -notcontains $_.ifIndex })
    if ($candidates.Count -ne 1) {
        throw "Cannot tell which adapter is labnet ($($candidates.Name -join ', ')). Get-NetAdapter, then -LabAdapter <name>."
    }
    $LabAdapter = $candidates[0].Name
}
Step "Labnet address $LabIp on '$LabAdapter' (no gateway)"
$adapter = Get-NetAdapter -Name $LabAdapter -ErrorAction SilentlyContinue
if (-not $adapter) { throw "Adapter '$LabAdapter' not found. Get-NetAdapter, then -LabAdapter <name>." }
if (-not (Get-NetIPAddress -InterfaceAlias $LabAdapter -IPAddress $LabIp -ErrorAction SilentlyContinue)) {
    Set-NetIPInterface -InterfaceAlias $LabAdapter -Dhcp Disabled
    Get-NetIPAddress -InterfaceAlias $LabAdapter -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Remove-NetIPAddress -Confirm:$false
    New-NetIPAddress -InterfaceAlias $LabAdapter -IPAddress $LabIp -PrefixLength 24 | Out-Null
}
Set-NetConnectionProfile -InterfaceAlias $LabAdapter -NetworkCategory Private -ErrorAction SilentlyContinue
if ($RenameComputer -and $env:COMPUTERNAME -ne 'VM1-WIN') { Rename-Computer -NewName 'vm1-win' -Force }

Step "Time from VM3 ($Vm3) - Loki rejects entries from a drifting clock"
w32tm /config /manualpeerlist:$Vm3 /syncfromflags:manual /reliable:no /update | Out-Null
Restart-Service w32time
w32tm /resync /nowait | Out-Null

# ---------------------------------------------------------------------------------------
Step 'Windows audit policy (GUIDs: subcategory names are localised on FR/EN installs)'
# Subcategory settings override the legacy category policy
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord
$subcategories = [ordered]@{
    'Security System Extension (4697)'        = '{0CCE9211-69AE-11D9-BED3-505054503030}'
    'Logon (4624/4625)'                       = '{0CCE9215-69AE-11D9-BED3-505054503030}'
    'Special Logon (4672)'                    = '{0CCE921B-69AE-11D9-BED3-505054503030}'
    'Other Object Access (4698 sched. task)'  = '{0CCE9227-69AE-11D9-BED3-505054503030}'
    'Process Creation (4688)'                 = '{0CCE922B-69AE-11D9-BED3-505054503030}'
    'Audit Policy Change (4719)'              = '{0CCE922F-69AE-11D9-BED3-505054503030}'
    'User Account Management (4720/4726)'     = '{0CCE9235-69AE-11D9-BED3-505054503030}'
    'Security Group Management (4732)'        = '{0CCE9237-69AE-11D9-BED3-505054503030}'
    'Credential Validation (4776)'            = '{0CCE923F-69AE-11D9-BED3-505054503030}'
}
foreach ($entry in $subcategories.GetEnumerator()) {
    auditpol /set /subcategory:"$($entry.Value)" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for $($entry.Key)" }
    Write-Host "  $($entry.Key)"
}
# 4688 with the command line
$audit = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $audit -Force | Out-Null
Set-ItemProperty $audit -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord

Step 'PowerShell logging: script block (4104) + module (4103)'
$ps = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
New-Item -Path "$ps\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty "$ps\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1 -Type DWord
New-Item -Path "$ps\ModuleLogging\ModuleNames" -Force | Out-Null
Set-ItemProperty "$ps\ModuleLogging" -Name EnableModuleLogging -Value 1 -Type DWord
# New-ItemProperty, not Set-ItemProperty: the value name is literally '*' (all modules)
New-ItemProperty "$ps\ModuleLogging\ModuleNames" -Name '*' -Value '*' -PropertyType String -Force | Out-Null

# ---------------------------------------------------------------------------------------
Step 'Sysmon (Sysinternals) with infra/sysmon/sysmonconfig.xml (Olaf Hartong sysmon-modular)'
$sysmonConfig = Join-Path $InfraDir 'sysmon\sysmonconfig.xml'
$sysmonDir = Join-Path $env:ProgramFiles 'Sysmon'
$zip = Get-Bundle 'Sysmon.zip' 'https://download.sysinternals.com/files/Sysmon.zip'
Expand-Archive -Path $zip -DestinationPath $sysmonDir -Force
$sysmonExe = Join-Path $sysmonDir 'Sysmon64.exe'
$signature = Get-AuthenticodeSignature $sysmonExe
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    throw "Sysmon64.exe signature is not a valid Microsoft signature ($($signature.Status))."
}
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
    & $sysmonExe -c $sysmonConfig | Out-Null       # update config in place
} else {
    & $sysmonExe -accepteula -i $sysmonConfig | Out-Null
}
if ($LASTEXITCODE -ne 0) { throw "Sysmon install/config failed ($LASTEXITCODE)" }

Step 'Event log sizes (256 MB) so a Loki outage never rotates events away before shipping'
foreach ($log in 'Security', 'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-PowerShell/Operational') {
    wevtutil sl $log /ms:268435456
}

# ---------------------------------------------------------------------------------------
Step "Fluent Bit $FluentBitVersion"
$zip = Get-Bundle $FluentBitZip "https://packages.fluentbit.io/windows/$FluentBitZip"
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
if ($hash -ne $FluentBitSha256) { throw "$FluentBitZip SHA256 mismatch: $hash" }

$service = Get-Service fluent-bit -ErrorAction SilentlyContinue
if ($service) { Stop-Service fluent-bit -Force }

$tmp = Join-Path $env:TEMP 'fluent-bit-extract'
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
Expand-Archive -Path $zip -DestinationPath $tmp -Force
New-Item -ItemType Directory -Force $FluentBitHome | Out-Null
Copy-Item -Path (Join-Path $tmp "fluent-bit-$FluentBitVersion-win64\*") -Destination $FluentBitHome -Recurse -Force
Remove-Item $tmp -Recurse -Force

New-Item -ItemType Directory -Force (Join-Path $FluentBitData 'state'), (Join-Path $FluentBitData 'buffer') | Out-Null
Copy-Item (Join-Path $InfraDir 'fluent-bit\windows\fluent-bit.yaml') $FluentBitData -Force
Copy-Item (Join-Path $InfraDir 'fluent-bit\windows\winevt.lua') $FluentBitData -Force
# The buffer holds raw security logs: SYSTEM and Administrators only
icacls $FluentBitData /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

$exe = Join-Path $FluentBitHome 'bin\fluent-bit.exe'
$config = Join-Path $FluentBitData 'fluent-bit.yaml'
& $exe --dry-run -c $config | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'fluent-bit.yaml does not validate (fluent-bit --dry-run).' }

if (-not $service) {
    New-Service -Name fluent-bit -DisplayName 'Fluent Bit (threat hunting lab)' `
        -BinaryPathName "`"$exe`" -c `"$config`"" -StartupType Automatic | Out-Null
}
# BNF-08: restart forever, 5 s apart
sc.exe failure fluent-bit reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
Start-Service fluent-bit

# The shared folder disappears at isolation: keep the acceptance script on the VM
New-Item -ItemType Directory -Force 'C:\lab' | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'latency-probe.ps1') 'C:\lab\' -Force

# ---------------------------------------------------------------------------------------
Step 'Checks'
Start-Sleep -Seconds 3
Get-Service Sysmon64, fluent-bit | Format-Table Name, Status, StartType -AutoSize
try {
    Invoke-RestMethod http://127.0.0.1:2020/api/v1/health -TimeoutSec 5 | Out-Null
    Write-Host '  Fluent Bit health: ok'
} catch { Write-Warning "Fluent Bit health endpoint not answering: $_" }

try {
    $ready = Invoke-WebRequest "http://${Vm3}:3100/ready" -UseBasicParsing -TimeoutSec 3
    Write-Host "  Loki reachable at ${Vm3}:3100 ($($ready.Content.Trim()))"
} catch {
    Write-Warning "Loki not reachable at ${Vm3}:3100 yet (is VM3 up?). Fluent Bit buffers on disk until it is."
}

Write-Host "`nDone. Shut down VM1, then on the host:  .\infra\scripts\lab-vmware.ps1 isolate" -ForegroundColor Green

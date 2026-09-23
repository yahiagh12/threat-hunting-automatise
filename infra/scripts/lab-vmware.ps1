<#
.SYNOPSIS
    Build and police the 3-VM lab on the host (VMware Workstation Pro 17). BNF-11, R-12.

.DESCRIPTION
    create     Write vm1-win, vm2-linux, vm3-platform (.vmx + growable .vmdk) with the sizes and
               networks of the brief, ISO attached. The OS install is done in the VMware console.
    provision  Temporarily give VM1/VM2 a NAT adapter + read-only shared folder with infra/
               so the setup scripts can download packages. VMs must be powered off.
    isolate    Remove that NAT adapter and shared folder again. Run BEFORE any attack test.
    check      Fail loudly if VM1/VM2 have anything but the `labnet` LAN segment (R-12).

    `labnet` is a VMware LAN segment (connectionType "pvn"): a switch between VMs only - the host
    has no interface on it and nothing is routed. VM3 always keeps NAT on its second adapter
    (enrichment APIs, Tailscale). Never "bridged" anywhere.

    Edits the .vmx files directly: close the VM tabs in VMware Workstation first, or it will
    overwrite the change when it saves.

.EXAMPLE
    .\lab-vmware.ps1 create -WindowsIso D:\iso\Win11_Edu.iso -UbuntuIso D:\iso\ubuntu-24.04.3-live-server-amd64.iso
    .\lab-vmware.ps1 provision   # then run vm1-setup.ps1 / vm2-setup.sh inside the guests
    .\lab-vmware.ps1 isolate
    .\lab-vmware.ps1 check
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateSet('create', 'provision', 'isolate', 'check')]
    [string]$Action,

    [string]$WindowsIso,
    [string]$UbuntuIso,
    [ValidateSet(10, 11)]
    [int]$WindowsVersion = 11,
    # 3072 if Youssef develops on VM3 - see docs/lab-install.md "Mesure BNF-03"
    [int]$Vm3MemoryMb = 2048,
    [string]$BaseFolder = (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'Virtual Machines\threat-hunting-lab'),
    [string]$InfraDir
)

$ErrorActionPreference = 'Stop'
# Not a param default: PowerShell 5.1 leaves $PSScriptRoot empty there under -File
if (-not $InfraDir) { $InfraDir = Split-Path -Parent $PSScriptRoot }

$VmwareDir = @("${env:ProgramFiles(x86)}\VMware\VMware Workstation", "$env:ProgramFiles\VMware\VMware Workstation") |
    Where-Object { Test-Path (Join-Path $_ 'vmrun.exe') } | Select-Object -First 1
if (-not $VmwareDir) { throw 'VMware Workstation not found (vmrun.exe).' }
$VmRun = Join-Path $VmwareDir 'vmrun.exe'
$VDiskManager = Join-Path $VmwareDir 'vmware-vdiskmanager.exe'

# Fixed LAN segment id: every VM that carries it is on the same isolated switch.
$LabnetPvnId = '52 4c 41 42 4e 45 54 00-74 68 72 65 61 74 68 75'
$Targets = @('vm1-win', 'vm2-linux')          # never on NAT/bridged during tests (R-12)
$Vms = [ordered]@{
    'vm1-win'      = @{ Os = $(if ($WindowsVersion -eq 11) { 'windows11-64' } else { 'windows9-64' }); Cpus = 2; MemMb = 3072; DiskGb = 50; Iso = $WindowsIso }
    'vm2-linux'    = @{ Os = 'ubuntu-64'; Cpus = 1; MemMb = 1024; DiskGb = 15; Iso = $UbuntuIso }
    'vm3-platform' = @{ Os = 'ubuntu-64'; Cpus = 2; MemMb = $Vm3MemoryMb; DiskGb = 30; Iso = $UbuntuIso }
}

function Get-VmxPath([string]$Name) { Join-Path $BaseFolder "$Name\$Name.vmx" }

function Read-Vmx([string]$Path) {
    $vmx = [ordered]@{}
    foreach ($line in Get-Content -LiteralPath $Path -Encoding UTF8) {
        if ($line -match '^\s*([^=\s]+)\s*=\s*"(.*)"\s*$') { $vmx[$Matches[1]] = $Matches[2] }
    }
    return $vmx
}

function Write-Vmx([string]$Path, $Vmx) {
    $lines = foreach ($key in $Vmx.Keys) { "$key = `"$($Vmx[$key])`"" }
    [IO.File]::WriteAllLines($Path, [string[]]$lines, (New-Object Text.UTF8Encoding $false))
}

function Assert-PoweredOff([string]$Name) {
    $running = & $VmRun -T ws list
    if ($running -match [regex]::Escape((Get-VmxPath $Name))) {
        throw "$Name is running - shut it down first (adapters can only change while off)."
    }
}

function Set-Adapter($Vmx, [int]$Index, [string]$Type) {
    # Type: pvn (labnet), nat, or none
    foreach ($key in @($Vmx.Keys)) { if ($key -like "ethernet$Index.*") { $Vmx.Remove($key) } }
    if ($Type -eq 'none') { return }
    $Vmx["ethernet$Index.present"] = 'TRUE'
    $Vmx["ethernet$Index.virtualDev"] = 'e1000e'     # driver built into Windows and Ubuntu
    $Vmx["ethernet$Index.addressType"] = 'generated'
    $Vmx["ethernet$Index.connectionType"] = $Type
    if ($Type -eq 'pvn') { $Vmx["ethernet$Index.pvnID"] = $LabnetPvnId }
}

function Set-SharedFolder($Vmx, [bool]$Enabled) {
    foreach ($key in @($Vmx.Keys)) { if ($key -like 'sharedFolder*') { $Vmx.Remove($key) } }
    if ($Enabled) {
        $Vmx['isolation.tools.hgfs.disable'] = 'FALSE'
        $Vmx['sharedFolder0.present'] = 'TRUE'
        $Vmx['sharedFolder0.enabled'] = 'TRUE'
        $Vmx['sharedFolder0.readAccess'] = 'TRUE'
        $Vmx['sharedFolder0.writeAccess'] = 'FALSE'
        $Vmx['sharedFolder0.hostPath'] = $InfraDir
        $Vmx['sharedFolder0.guestName'] = 'infra'
        $Vmx['sharedFolder0.expiration'] = 'never'
        $Vmx['sharedFolder.maxNum'] = '1'
    } else {
        $Vmx['isolation.tools.hgfs.disable'] = 'TRUE'
    }
}

switch ($Action) {
    'create' {
        if (-not $WindowsIso -or -not $UbuntuIso) { throw '-WindowsIso and -UbuntuIso are required for create.' }
        foreach ($iso in @($WindowsIso, $UbuntuIso)) { if (-not (Test-Path $iso)) { throw "ISO not found: $iso" } }

        foreach ($name in $Vms.Keys) {
            $vmxPath = Get-VmxPath $name
            if (Test-Path $vmxPath) { Write-Host "[skip] $name already exists ($vmxPath)"; continue }
            $vm = $Vms[$name]
            Write-Host "[create] $name  ($($vm.Cpus) vCPU, $($vm.MemMb) MB, $($vm.DiskGb) GB growable)"

            $dir = Split-Path $vmxPath
            New-Item -ItemType Directory -Force $dir | Out-Null
            & $VDiskManager -c -s "$($vm.DiskGb)GB" -a lsilogic -t 0 (Join-Path $dir "$name.vmdk") | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "vmware-vdiskmanager failed for $name" }

            $vmx = [ordered]@{
                '.encoding'                   = 'UTF-8'
                'config.version'              = '8'
                'virtualHW.version'           = '21'
                'displayName'                 = $name
                'guestOS'                     = $vm.Os
                'firmware'                    = 'efi'
                'uefi.secureBoot.enabled'     = 'FALSE'
                'numvcpus'                    = "$($vm.Cpus)"
                'cpuid.coresPerSocket'        = "$($vm.Cpus)"
                'memsize'                     = "$($vm.MemMb)"
                'pciBridge0.present'          = 'TRUE'
                'pciBridge4.present'          = 'TRUE'
                'pciBridge4.virtualDev'       = 'pcieRootPort'
                'pciBridge4.functions'        = '8'
                'pciBridge5.present'          = 'TRUE'
                'pciBridge5.virtualDev'       = 'pcieRootPort'
                'pciBridge5.functions'        = '8'
                'nvme0.present'               = 'TRUE'
                'nvme0:0.present'             = 'TRUE'
                'nvme0:0.fileName'            = "$name.vmdk"
                'sata0.present'               = 'TRUE'
                'sata0:1.present'             = 'TRUE'
                'sata0:1.deviceType'          = 'cdrom-image'
                'sata0:1.fileName'            = $vm.Iso
                'sata0:1.startConnected'      = 'TRUE'
                'usb.present'                 = 'FALSE'
                'ehci.present'                = 'FALSE'
                'usb_xhci.present'            = 'FALSE'
                'sound.present'               = 'FALSE'
                'floppy0.present'             = 'FALSE'
                'serial0.present'             = 'FALSE'
                'isolation.tools.copy.disable'  = 'TRUE'
                'isolation.tools.paste.disable' = 'TRUE'
                'isolation.tools.dnd.disable'   = 'TRUE'
                'tools.syncTime'              = 'TRUE'
            }
            Set-Adapter $vmx 0 'pvn'
            Set-Adapter $vmx 1 $(if ($name -eq 'vm3-platform') { 'nat' } else { 'none' })
            Set-SharedFolder $vmx $false
            Write-Vmx $vmxPath $vmx
        }

        Write-Host ''
        Write-Host "VMs written to $BaseFolder."
        Write-Host 'Open them in VMware Workstation (File > Open > .vmx), then install the OSes (docs/lab-install.md, step 2).'
        Write-Host 'VM1/VM2 have NO internet on purpose - run "lab-vmware.ps1 provision" before their setup scripts.'
    }

    'provision' {
        foreach ($name in $Targets) {
            Assert-PoweredOff $name
            $path = Get-VmxPath $name
            $vmx = Read-Vmx $path
            Write-Host "[provision] $name : adapter 2 = NAT, shared folder 'infra' (read-only)"
            Set-Adapter $vmx 1 'nat'
            Set-SharedFolder $vmx $true
            Write-Vmx $path $vmx
        }
        Write-Warning 'VM1/VM2 now have internet. Do NOT run any attack until "lab-vmware.ps1 isolate" (R-12).'
    }

    'isolate' {
        foreach ($name in $Targets) {
            Assert-PoweredOff $name
            $path = Get-VmxPath $name
            $vmx = Read-Vmx $path
            Write-Host "[isolate] $name : adapters 2+ removed, shared folder removed"
            foreach ($i in 1..9) { Set-Adapter $vmx $i 'none' }
            Set-SharedFolder $vmx $false
            Write-Vmx $path $vmx
        }
        & $PSCommandPath check -BaseFolder $BaseFolder
    }

    'check' {
        $failed = $false
        foreach ($name in $Vms.Keys) {
            $path = Get-VmxPath $name
            if (-not (Test-Path $path)) { Write-Host "[missing] $name ($path)" -ForegroundColor Red; $failed = $true; continue }
            $vmx = Read-Vmx $path
            $nics = @(); $bad = @()
            foreach ($i in 0..9) {
                if ($vmx["ethernet$i.present"] -ne 'TRUE') { continue }
                $type = $vmx["ethernet$i.connectionType"]
                if (-not $type) { $type = 'bridged' }              # VMware's default when unset
                $nics += "eth$i=$type"
                if ($type -eq 'bridged') { $bad += "adapter $i is BRIDGED" }
                if ($type -eq 'pvn' -and $vmx["ethernet$i.pvnID"] -ne $LabnetPvnId) { $bad += "adapter $i is on another LAN segment" }
                if ($i -eq 0 -and $type -ne 'pvn') { $bad += 'adapter 1 must be the labnet LAN segment' }
                if ($i -gt 0 -and $Targets -contains $name) { $bad += "adapter $($i + 1) is $type (provisioning mode?)" }
            }
            if ($Targets -contains $name -and $vmx['sharedFolder0.enabled'] -eq 'TRUE') { $bad += 'shared folder attached' }

            if ($bad) {
                $failed = $true
                Write-Host "[FAIL] $name  $($nics -join ', ')" -ForegroundColor Red
                $bad | ForEach-Object { Write-Host "         - $_" -ForegroundColor Red }
            } else {
                Write-Host "[ ok ] $name  $($nics -join ', ')" -ForegroundColor Green
            }
        }
        if ($failed) { Write-Host 'R-12 check FAILED - no attack simulation until fixed.' -ForegroundColor Red; exit 1 }
        Write-Host 'R-12 check passed - the lab is isolated.' -ForegroundColor Green
    }
}

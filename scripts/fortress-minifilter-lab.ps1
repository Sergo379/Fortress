[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('PrepareInf', 'InspectVm', 'Stage', 'Remove')][string]$Action,
    [string]$Package,
    [ValidatePattern('^\d{5,6}(\.\d+)?$')][string]$AssignedAltitude,
    [ValidatePattern('^\d{5,6}(\.\d+)?$')][string]$LabAltitude,
    [ValidateSet('Legacy', '24H2')][string]$WindowsLayout = '24H2',
    [ValidatePattern('^oem\d+\.inf$')][string]$PublishedInf,
    [switch]$DedicatedVm,
    [guid]$ExpectedVmId
)

$ErrorActionPreference = 'Stop'
if ($Action -eq 'PrepareInf') {
    if (!$Package -or ([bool]$AssignedAltitude -eq [bool]$LabAltitude)) {
        throw 'Provide the package directory and exactly one of AssignedAltitude or LabAltitude.'
    }
    $directory = Resolve-Path -LiteralPath $Package
    $inputInf = Join-Path $PSScriptRoot '..\drivers\windows\FortressAudit.inf.in'
    $registry = if ($WindowsLayout -eq '24H2') { 'Fortress.ParametersInstances' } else { 'Fortress.Instances' }
    $altitude = if ($LabAltitude) { $LabAltitude } else { $AssignedAltitude }
    (Get-Content -Raw -LiteralPath $inputInf).Replace('@INSTANCE_REGISTRY@', $registry).Replace(
        '@ASSIGNED_ALTITUDE@', $altitude) |
        Set-Content -Encoding ascii -LiteralPath (Join-Path $directory 'FortressAudit.inf')
    if ($LabAltitude) { Write-Warning 'Lab altitude. Verify conflicts on FORTRESS-WIN before attaching.' }
    return
}

if ($Action -ne 'InspectVm') {
    if (!$DedicatedVm -or $ExpectedVmId -eq [Guid]::Empty) {
        throw 'Run InspectVm first. Mutations require DedicatedVm and the observed ExpectedVmId.'
    }
    if ($Action -eq 'Stage' -and !$Package) { throw 'Stage requires the local signed package directory.' }
    if ($Action -eq 'Remove' -and !$PublishedInf) { throw 'Remove requires the published Fortress INF name.' }
}

$machine = Get-VM -Name 'FORTRESS-WIN'
if ($machine.Name -cne 'FORTRESS-WIN' -or $machine.Generation -ne 2 -or
    $machine.State -ne 'Running' -or ($ExpectedVmId -ne [Guid]::Empty -and $machine.Id -ne $ExpectedVmId)) {
    throw 'The running Generation 2 FORTRESS-WIN VM could not be verified.'
}
$checkpoints = @(Get-VMSnapshot -VM $machine)
if ($Action -ne 'InspectVm' -and 'FORTRESS-9.3-Clean-Baseline' -notin $checkpoints.Name) {
    throw 'Create the authorized clean baseline checkpoint before driver operations.'
}
if ($Action -eq 'Stage' -and 'FORTRESS-9.3-Before-Driver' -notin $checkpoints.Name) {
    throw 'Create the authorized pre-driver checkpoint before staging the driver.'
}
$credential = Get-Credential -Message 'Enter the guest credentials for FORTRESS-WIN.'
if (!$credential) { throw 'Guest credential prompt was cancelled.' }

# Bind to the verified VM ID. There is deliberately no local or network fallback.
$session = New-PSSession -VMId $machine.Id -Credential $credential
try {
    $guest = Invoke-Command -Session $session -ArgumentList $env:COMPUTERNAME -ScriptBlock {
        param($HostComputerName)
        $ErrorActionPreference = 'Stop'
        $system = Get-CimInstance Win32_ComputerSystem
        $os = Get-CimInstance Win32_OperatingSystem
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if ($env:COMPUTERNAME -eq $HostComputerName -or $system.Manufacturer -ne 'Microsoft Corporation' -or
            $system.Model -ne 'Virtual Machine' -or
            !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
            $os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000 -or
            [Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITECTURE') -ne 'AMD64') {
            throw 'The guest identity, architecture or administrative token could not be verified.'
        }
        $hyperv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -ErrorAction SilentlyContinue
        if ($hyperv.VirtualMachineName -and $hyperv.VirtualMachineName -cne 'FORTRESS-WIN') {
            throw 'The guest integration service reports a different VM name.'
        }
        $guard = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
        $version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $filters = fltmc.exe filters
        if ($LASTEXITCODE -ne 0) { throw 'Could not inventory filters in the guest.' }
        [pscustomobject]@{
            Name = $env:COMPUTERNAME
            Edition = $os.Caption
            Build = $os.BuildNumber
            BuildRevision = $version.UBR
            DisplayVersion = $version.DisplayVersion
            Architecture = $os.OSArchitecture
            MemoryBytes = $system.TotalPhysicalMemory
            FreeMemoryKiB = $os.FreePhysicalMemory
            LogicalProcessors = $system.NumberOfLogicalProcessors
            FreeBytes = (Get-PSDrive C).Free
            VbsStatus = $guard.VirtualizationBasedSecurityStatus
            SecurityServicesRunning = $guard.SecurityServicesRunning
            FilterManager = (Get-Service FltMgr).Status.ToString()
            LoadedFilters = $filters
        }
    }
    if ($Action -eq 'InspectVm') {
        [pscustomobject]@{
            VmId = $machine.Id
            State = $machine.State
            SecureBoot = (Get-VMFirmware -VM $machine).SecureBoot
            Checkpoints = $checkpoints.Name
            Guest = $guest
        }
        return
    }
    if ($Action -eq 'Stage') {
        $directory = (Resolve-Path -LiteralPath $Package).Path
        $files = @('FortressAudit.inf', 'FortressAudit.cat', 'FortressAudit.sys')
        $hashes = @{}
        foreach ($file in $files) {
            $item = Get-Item -LiteralPath (Join-Path $directory $file) -Force
            if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "Expected a regular package file named $file."
            }
            $hashes[$file] = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
        }
        $guestDirectory = Invoke-Command -Session $session -ScriptBlock {
            $root = 'C:\FortressTest'
            if (!(Test-Path -LiteralPath $root)) { $null = New-Item -ItemType Directory -Path $root }
            $item = Get-Item -LiteralPath $root -Force
            if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Expected an ordinary guest workspace.'
            }
            (New-Item -ItemType Directory -Path (Join-Path $root ('driver-' + [Guid]::NewGuid().ToString('N')))).FullName
        }
        foreach ($file in $files) {
            Copy-Item -LiteralPath (Join-Path $directory $file) -Destination $guestDirectory -ToSession $session
        }
        Invoke-Command -Session $session -ArgumentList $guestDirectory,$hashes -ScriptBlock {
            param($GuestDirectory, $Hashes)
            foreach ($file in $Hashes.Keys) {
                if ((Get-FileHash -LiteralPath (Join-Path $GuestDirectory $file) -Algorithm SHA256).Hash -ne $Hashes[$file]) {
                    throw "Guest package hash mismatch for $file."
                }
            }
            $catalog = Join-Path $GuestDirectory 'FortressAudit.cat'
            if ((Get-AuthenticodeSignature -LiteralPath $catalog).Status -ne 'Valid') {
                throw 'The catalog signature must be valid in the guest.'
            }
            pnputil.exe /add-driver (Join-Path $GuestDirectory 'FortressAudit.inf') /install
            if ($LASTEXITCODE -ne 0) { throw "Guest pnputil returned $LASTEXITCODE." }
        }
    } else {
        Invoke-Command -Session $session -ArgumentList $PublishedInf -ScriptBlock {
            param($PublishedInf)
            $entry = Get-WindowsDriver -Online -Driver $PublishedInf
            if ($entry.ProviderName -ne 'Fortress' -or [IO.Path]::GetFileName($entry.OriginalFileName) -ne 'FortressAudit.inf') {
                throw 'The published name does not identify the Fortress audit driver.'
            }
            fltmc.exe unload FortressAudit
            if ($LASTEXITCODE -ne 0) {
                $filters = fltmc.exe filters
                if ($LASTEXITCODE -ne 0 -or $filters -match '^\s*FortressAudit\s') {
                    throw 'Could not confirm the filter is unloaded in the guest.'
                }
            }
            pnputil.exe /delete-driver $PublishedInf /uninstall
            if ($LASTEXITCODE -ne 0) { throw "Guest pnputil returned $LASTEXITCODE." }
        }
    }
} finally {
    Remove-PSSession $session
}

[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('PrepareInf', 'InspectVm', 'Stage', 'LoadCycle', 'Remove')][string]$Action,
    [string]$Package,
    [ValidatePattern('^\d{5,6}(\.\d+)?$')][string]$AssignedAltitude,
    [ValidatePattern('^\d{5,6}(\.\d+)?$')][string]$LabAltitude,
    [ValidateSet('Legacy', '24H2')][string]$WindowsLayout = '24H2',
    [ValidatePattern('^oem\d+\.inf$')][string]$PublishedInf,
    [switch]$DedicatedVm,
    [guid]$ExpectedVmId = [guid]::Empty,
    [ValidatePattern('^[D-Z]:$')][string]$TestVolume,
    [ValidateRange(1, 20)][int]$Cycles = 1
)

$ErrorActionPreference = 'Stop'
if ($Action -eq 'PrepareInf') {
    if (!$Package -or ([bool]$AssignedAltitude -eq [bool]$LabAltitude)) {
        throw 'Provide the package directory and exactly one of AssignedAltitude or LabAltitude.'
    }
    $directory = Resolve-Path -LiteralPath $Package
    $inputInf = Join-Path $PSScriptRoot '..\drivers\windows\FortressAudit.inf.in'
    $registry = if ($WindowsLayout -eq '24H2') { 'Parameters\Instances' } else { 'Instances' }
    $features = if ($WindowsLayout -eq '24H2') { 'HKR,"Parameters","SupportedFeatures",0x00010001,3' } else { '' }
    $altitude = if ($LabAltitude) { $LabAltitude } else { $AssignedAltitude }
    (Get-Content -Raw -LiteralPath $inputInf).Replace('@INSTANCE_ROOT@', $registry).Replace(
        '@SUPPORTED_FEATURES@', $features).Replace('@ASSIGNED_ALTITUDE@', $altitude) |
        Set-Content -Encoding ascii -LiteralPath (Join-Path $directory 'FortressAudit.inf')
    if ($LabAltitude) { Write-Warning 'Lab altitude. Verify conflicts on FORTRESS-WIN before attaching.' }
    return
}

if ($Action -ne 'InspectVm') {
    if (!$DedicatedVm -or $ExpectedVmId -eq [Guid]::Empty) {
        throw 'Run InspectVm first. Mutations require DedicatedVm and the observed ExpectedVmId.'
    }
    if ($Action -eq 'Stage' -and !$Package) { throw 'Stage requires the local signed package directory.' }
    if ($Action -eq 'LoadCycle' -and (!$TestVolume -or !$PublishedInf)) {
        throw 'LoadCycle requires the guest FORTRESS-LAB volume and the published Fortress INF name.'
    }
    if ($Action -eq 'Remove' -and !$PublishedInf) { throw 'Remove requires the published Fortress INF name.' }
}

$machines = @(Get-VM -Name 'FORTRESS-WIN')
if ($machines.Count -ne 1) {
    throw 'Expected exactly one FORTRESS-WIN VM on this Hyper-V host.'
}
$machine = $machines[0]
if ($machine.Name -cne 'FORTRESS-WIN' -or $machine.Generation -ne 2 -or
    $machine.State -ne 'Running') {
    throw 'The running Generation 2 FORTRESS-WIN VM could not be verified.'
}
$vmId = [guid]::Empty
if (![guid]::TryParse([string]$machine.Id, [ref]$vmId) -or $vmId -eq [guid]::Empty) {
    throw 'Hyper-V did not return a valid FORTRESS-WIN VM ID.'
}
if ($ExpectedVmId -ne [guid]::Empty -and $vmId -ne $ExpectedVmId) {
    throw 'The FORTRESS-WIN VM ID does not match ExpectedVmId.'
}
$checkpoints = @(Get-VMSnapshot -VM $machine)
if ($Action -ne 'InspectVm' -and 'FORTRESS-9.3-Clean-Baseline' -notin $checkpoints.Name) {
    throw 'Create the authorized clean baseline checkpoint before driver operations.'
}
if ($Action -in @('Stage', 'LoadCycle') -and 'FORTRESS-9.3-Before-Driver' -notin $checkpoints.Name) {
    throw 'Create the authorized pre-driver checkpoint before staging the driver.'
}
$credential = Get-Credential -UserName 'FORTRESS-WIN\FortressTest' -Message 'Enter the guest credentials for FORTRESS-WIN.'
if (!$credential) { throw 'Guest credential prompt was cancelled.' }

# Bind to the verified VM ID. There is deliberately no local or network fallback.
$session = New-PSSession -VMId $vmId -Credential $credential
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
        $bootOptions = bcdedit.exe /enum '{current}'
        if ($LASTEXITCODE -ne 0) { throw 'Could not read the guest boot options.' }
        $testSigning = @($bootOptions | Where-Object { $_ -match '^\s*testsigning\s+' })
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
            TestSigningEntry = $testSigning
            FortressService = (Get-Service -Name Fortress -ErrorAction SilentlyContinue).Status
            FilterManager = (Get-Service FltMgr).Status.ToString()
            LoadedFilters = $filters
        }
    }
    if ($Action -eq 'InspectVm') {
        [pscustomobject]@{
            VmId = $vmId
            Generation = $machine.Generation
            State = $machine.State.ToString()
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
    } elseif ($Action -eq 'LoadCycle') {
        Invoke-Command -Session $session -ArgumentList $PublishedInf,$TestVolume,$Cycles -ScriptBlock {
            param($PublishedInf, $TestVolume, $Cycles)
            $ErrorActionPreference = 'Stop'
            $entry = Get-WindowsDriver -Online -Driver $PublishedInf
            if ($entry.ProviderName -ne 'Fortress' -or [IO.Path]::GetFileName($entry.OriginalFileName) -ne 'FortressAudit.inf') {
                throw 'The published name does not identify the Fortress audit driver.'
            }
            $volume = Get-Volume -DriveLetter $TestVolume[0]
            if ($volume.DriveType -ne 'Fixed' -or $volume.FileSystem -ne 'NTFS' -or
                $volume.FileSystemLabel -cne 'FORTRESS-LAB' -or
                "$($volume.DriveLetter):" -eq $env:SystemDrive) {
                throw 'Use a dedicated guest NTFS data volume labeled FORTRESS-LAB.'
            }
            $filters = fltmc.exe filters
            if ($LASTEXITCODE -ne 0 -or $filters -match '^\s*FortressAudit\s') {
                throw 'Stop unless FortressAudit is known to be unloaded.'
            }
            for ($cycle = 1; $cycle -le $Cycles; ++$cycle) {
                $timer = [Diagnostics.Stopwatch]::StartNew()
                $load = fltmc.exe load FortressAudit
                if ($LASTEXITCODE -ne 0) { throw "Load failed in cycle ${cycle}. $load" }
                try {
                    $attach = fltmc.exe attach FortressAudit $TestVolume
                    if ($LASTEXITCODE -ne 0) { throw "Attach failed in cycle ${cycle}. $attach" }
                    $instances = fltmc.exe instances -f FortressAudit
                    if ($LASTEXITCODE -ne 0 -or !$instances) {
                        throw "Could not enumerate instances in cycle ${cycle}."
                    }
                } finally {
                    $unload = fltmc.exe unload FortressAudit
                    if ($LASTEXITCODE -ne 0) { throw "Unload failed in cycle ${cycle}. $unload" }
                }
                $filters = fltmc.exe filters
                if ($LASTEXITCODE -ne 0 -or $filters -match '^\s*FortressAudit\s') {
                    throw "The filter is still present or could not be queried after cycle ${cycle}."
                }
                [pscustomobject]@{
                    Cycle = $cycle
                    ElapsedMs = $timer.ElapsedMilliseconds
                    Guest = $env:COMPUTERNAME
                    TestVolume = $TestVolume
                    InstanceListing = $instances
                    Unloaded = $true
                }
            }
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

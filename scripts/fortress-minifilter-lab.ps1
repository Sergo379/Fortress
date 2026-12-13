[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('PrepareInf', 'InspectVm', 'InspectSigning', 'Checkpoint', 'PrepareSignLab', 'TrustLabCertificate', 'SignLab', 'Stage', 'LoadCycle', 'Remove')]
    [string]$Action,
    [string]$Package,
    [ValidatePattern('^\d{5,6}(\.\d+)?$')][string]$AssignedAltitude,
    [ValidatePattern('^\d{5,6}(\.\d+)?$')][string]$LabAltitude,
    [ValidatePattern('^C:\\FortressTest\\sign-[0-9a-f]{32}\z')][string]$SigningWorkspace,
    [ValidatePattern('^[a-f0-9]{64}\z')][string]$CertificateSha256,
    [switch]$RefreshLabBinary,
    [ValidateSet('Legacy', '24H2')][string]$WindowsLayout = '24H2',
    [ValidatePattern('^oem\d+\.inf$')][string]$PublishedInf,
    [switch]$DedicatedVm,
    [guid]$ExpectedVmId = [guid]::Empty,
    [pscredential]$Credential,
    [ValidateSet('Clean-Baseline', 'Before-Signing', 'Before-Driver', 'Before-Verifier', 'Before-Autostart')]
    [string]$Checkpoint,
    [ValidatePattern('^[D-Z]:$')][string]$TestVolume,
    [ValidateRange(1, 20)][int]$Cycles = 1
)

$ErrorActionPreference = 'Stop'
function New-GuestWorkspace($Session, [string]$Prefix) {
    Invoke-Command -Session $Session -ArgumentList $Prefix -ScriptBlock {
        param($Prefix)
        $ErrorActionPreference = 'Stop'
        $root = 'C:\FortressTest'
        if (!(Test-Path -LiteralPath $root)) { $null = New-Item -ItemType Directory -Path $root }
        $item = Get-Item -LiteralPath $root -Force
        if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Expected an ordinary guest workspace.'
        }
        (New-Item -ItemType Directory -Path (Join-Path $root ($Prefix + [Guid]::NewGuid().ToString('N')))).FullName
    }
}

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

$signingAction = $Action -in @('PrepareSignLab', 'TrustLabCertificate', 'SignLab')
if ($RefreshLabBinary -and $Action -ne 'SignLab') { throw 'RefreshLabBinary can only be used with SignLab.' }
if ($Action -ne 'InspectVm') {
    if (!$DedicatedVm -or $ExpectedVmId -eq [Guid]::Empty) {
        throw 'Run InspectVm first. Mutations require DedicatedVm and the observed ExpectedVmId.'
    }
    if ($Action -eq 'Checkpoint' -and !$Checkpoint) { throw 'Checkpoint requires a stage 9.3 checkpoint name.' }
    if ($signingAction -and (!$LabAltitude -or $AssignedAltitude -or $WindowsLayout -ne '24H2')) {
        throw 'Lab signing requires a lab altitude and the 24H2 package layout.'
    }
    if ($Action -in @('TrustLabCertificate', 'SignLab') -and (!$SigningWorkspace -or !$CertificateSha256)) {
        throw 'Run PrepareSignLab and supply its SigningWorkspace and CertificateSha256.'
    }
    if ($Action -eq 'PrepareSignLab' -and ($SigningWorkspace -or $CertificateSha256)) {
        throw 'PrepareSignLab always creates a fresh guest workspace and key.'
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
if ($Action -ne 'InspectVm' -and !($Action -eq 'Checkpoint' -and $Checkpoint -eq 'Clean-Baseline') -and
    'FORTRESS-9.3-Clean-Baseline' -notin $checkpoints.Name) {
    throw 'Create the authorized clean baseline checkpoint before driver operations.'
}
if ($Action -in @('Stage', 'LoadCycle') -and 'FORTRESS-9.3-Before-Driver' -notin $checkpoints.Name) {
    throw 'Create the authorized pre-driver checkpoint before staging the driver.'
}
$secureBoot = (Get-VMFirmware -VM $machine).SecureBoot.ToString()
if ($signingAction -and ($secureBoot -ne 'Off' -or
    'FORTRESS-9.3-Before-Signing' -notin $checkpoints.Name)) {
        throw 'Preparing and signing a lab package requires the pre-signing checkpoint and the approved lab firmware state.'
}
if (!$Credential) {
    $Credential = Get-Credential -UserName 'FORTRESS-WIN\FortressTest' -Message 'Enter the guest credentials for FORTRESS-WIN.'
}
if (!$Credential -or $Credential.UserName -ine 'FORTRESS-WIN\FortressTest') {
    throw 'The dedicated FORTRESS-WIN guest credential is required.'
}

# Bind to the verified VM ID. There is deliberately no local or network fallback.
$session = New-PSSession -VMId $vmId -Credential $Credential
try {
    if ($Action -eq 'InspectSigning') {
        $diagnostic = Join-Path $PSScriptRoot 'fortress-minifilter-sign-diagnostics.ps1'
        [pscustomobject]@{
            VmId = $vmId
            Guest = Invoke-Command -Session $session -FilePath $diagnostic -ArgumentList $env:COMPUTERNAME
        }
        return
    }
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
        $bitLocker = if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
            $protection = Get-BitLockerVolume -MountPoint $env:SystemDrive
            [pscustomobject]@{
                ProtectionStatus = [string]$protection.ProtectionStatus
                VolumeStatus = [string]$protection.VolumeStatus
            }
        }
        $volumes = @(Get-Volume | Where-Object DriveLetter | ForEach-Object {
            [pscustomobject]@{
                DriveLetter = [string]$_.DriveLetter
                FileSystemLabel = $_.FileSystemLabel
                FileSystem = $_.FileSystem
                DriveType = [string]$_.DriveType
                Size = $_.Size
                SizeRemaining = $_.SizeRemaining
            }
        })
        [pscustomobject]@{
            Name = $env:COMPUTERNAME
            Edition = $os.Caption
            Build = $os.BuildNumber
            BuildRevision = $version.UBR
            DisplayVersion = $version.DisplayVersion
            LastBootUtc = ([datetime]$os.LastBootUpTime).ToUniversalTime().ToString('o')
            Architecture = $os.OSArchitecture
            MemoryBytes = $system.TotalPhysicalMemory
            FreeMemoryKiB = $os.FreePhysicalMemory
            LogicalProcessors = $system.NumberOfLogicalProcessors
            FreeBytes = (Get-PSDrive C).Free
            VbsStatus = $guard.VirtualizationBasedSecurityStatus
            SecurityServicesRunning = $guard.SecurityServicesRunning
            TestSigningEntry = $testSigning
            SecureBoot = Confirm-SecureBootUEFI
            BitLocker = $bitLocker
            Volumes = $volumes
            FortressService = (Get-Service -Name Fortress -ErrorAction SilentlyContinue).Status
            FilterManager = (Get-Service FltMgr).Status.ToString()
            LoadedFilters = $filters
        }
    }
    if ($secureBoot -notin @('On', 'Off') -or $guest.SecureBoot -ne ($secureBoot -eq 'On')) {
        throw 'Hyper-V firmware and the guest reported different Secure Boot states.'
    }
    if ($Action -eq 'InspectVm') {
        [pscustomobject]@{
            VmId = $vmId
            Generation = $machine.Generation
            State = $machine.State.ToString()
            SecureBoot = $secureBoot
            Checkpoints = $checkpoints.Name
            Guest = $guest
        }
        return
    }
    if ($Action -eq 'Checkpoint') {
        $checkpointName = "FORTRESS-9.3-$Checkpoint"
        if ($checkpointName -notin $checkpoints.Name) {
            Checkpoint-VM -VM $machine -SnapshotName $checkpointName
        }
        $saved = @(Get-VMSnapshot -VM $machine | Where-Object Name -ceq $checkpointName)
        if ($saved.Count -ne 1) { throw "Expected exactly one verified checkpoint named $checkpointName." }
        [pscustomobject]@{
            VmId = $vmId
            Name = $saved[0].Name
            CheckpointId = $saved[0].Id
            CreationTime = $saved[0].CreationTime
            SecureBoot = $secureBoot
            Guest = $guest
        }
        return
    }
    if ($signingAction) {
        if ($guest.LoadedFilters -match "\s+$([regex]::Escape($LabAltitude))\s+\d+\s*$") {
            throw 'The chosen lab altitude is in use by a loaded filter in the guest.'
        }
        $repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
        $wdk = Join-Path $repo 'target\wdk-nuget\Microsoft.Windows.WDK.x64.10.0.28000.3231\c'
        $sdk = Join-Path ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) 'Windows Kits\10\bin\10.0.28000.0\x64'
        $catalogTools = Join-Path $wdk 'bin\10.0.28000.0\x86'
        $catalogHashes = @{
            'Inf2Cat.exe' = '82C302FC9069783674B51665CE80E769F8500DB7FC737A4B8A3773C521950B86'
            'Microsoft.UniversalStore.HardwareWorkflow.Cabinets.dll' = 'E967F7CBE45367A854A69FE7178CE374FAC570D2D1CFFFEA5525697890B8EB93'
            'Microsoft.UniversalStore.HardwareWorkflow.Catalogs.dll' = 'EB5C35941565E42FFCCB943969443E69A5A520D79D86E32E910B323BCDB41920'
            'Microsoft.UniversalStore.HardwareWorkflow.InfReader.dll' = '9C14A7866F4E3EDFDA382E57A8E585462E69DE1F50DFFF6351D32934A6C1FF95'
            'Microsoft.UniversalStore.HardwareWorkflow.SubmissionBuilder.dll' = 'E8D61F87E041C5EF6E10408CABE344457A4607D75997965077810B5862C0B4B7'
            'WindowsProtectedFiles.xml' = 'B6DCF5D577C4EB96A63DBA8E8F952CC9A1B6E7C21C6C5784AEC82B261ABEC640'
        }
        $signingHashes = @{
            'signtool.exe' = 'C8AC2561B1E75031EE864CCA3FB2B4CD06630E3EEA42D86AB80A573BCF8B9472'
            'signtool.exe.manifest' = 'C1A768E47B3D054EEE0D8AB9027EBA122A52BF6A058AE1C02E4DDCB96CF4B09F'
            'mssign32.dll' = '96246FFD7DA4D637B336360FE8DC03E2F5073ADAD4EDF91704732FBC3805F61C'
            'Microsoft.Windows.Build.Signing.mssign32.dll.manifest' = 'E0C65F5B5F5AE116ABBB566DC7DDF95B666FC9A7F327AFA67502100954D8D713'
            'Microsoft.Windows.Build.Signing.wintrust.dll.manifest' = '9A6E1A316F4148EAACE69326F5F99A6A7AC4E9B58B5C22082F6603DD964BFAD9'
            'Microsoft.Windows.Build.Appx.AppxSip.dll.manifest' = 'BF9DADC2A05E46F479F8BDC4EBDA515682449CFE04794AFB9B8A9CF12EDF7F4E'
            'Microsoft.Windows.Build.Appx.AppxPackaging.dll.manifest' = 'B50D228857D9CD6509854FEACDC153A78804BE4312BF699298DBF6A5BD846DDD'
            'Microsoft.Windows.Build.Appx.OpcServices.dll.manifest' = '7BABCE6A576B434C71B93797AC6968963A9C23FEEA56D8D45FAEEAA8175907EC'
            'wintrust.dll' = '6A05DC524DB28559E392AF4E6D0AE65E9D873037305767EF4FA2D723001C378B'
            'AppxSip.dll' = '1FDC5A6CC507781A66C003CA212241CA8AC570786FA7A4F05CB29E34812F5BBE'
            'AppxPackaging.dll' = '97DDADDA0EC2850C0BC3763321DA12D2E574613DAD5C1AC0F62EA27CE6C13AD6'
            'OpcServices.dll' = 'FE27311E0182217CED6F8C7E1873E77E0AEFA2EE6BBDD9038704FE901E9A1EFD'
        }
        $files = @{'FortressAudit.sys' = (Join-Path $repo 'target\wdk\Release\FortressAudit.sys')}
        foreach ($source in @(@{Root=$catalogTools; Hashes=$catalogHashes}, @{Root=$sdk; Hashes=$signingHashes})) {
            foreach ($name in $source.Hashes.Keys) {
                $file = Join-Path $source.Root $name
                if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $source.Hashes[$name]) {
                    throw "Unexpected version of Microsoft signing tool file $name."
                }
                $files[$name] = $file
            }
        }
        $local = (New-Item -ItemType Directory -Path (Join-Path $repo ('target\wdk\lab-' + [Guid]::NewGuid().ToString('N')))).FullName
        $null = & $PSCommandPath -Action PrepareInf -Package $local -LabAltitude $LabAltitude
        $files['FortressAudit.inf'] = Join-Path $local 'FortressAudit.inf'
        $infVerif = Join-Path $wdk 'tools\10.0.28000.0\x64\InfVerif.exe'
        $verification = & $infVerif /w $files['FortressAudit.inf']
        if ($LASTEXITCODE -ne 0) { throw "InfVerif rejected the guest candidate. $($verification -join ' ')" }

        $guestDirectory = $SigningWorkspace
        $prepareCertificate = $Action -eq 'PrepareSignLab'
        if ($prepareCertificate) {
            $guestDirectory = New-GuestWorkspace $session 'sign-'
        }
        $expected = @{}
        foreach ($name in $files.Keys) {
            $expected[$name] = (Get-FileHash -LiteralPath $files[$name] -Algorithm SHA256).Hash
            if ($prepareCertificate) {
                Copy-Item -LiteralPath $files[$name] -Destination $guestDirectory -ToSession $session
            }
        }
        $replacement = $null
        if ($RefreshLabBinary) {
            $replacement = Join-Path (New-GuestWorkspace $session 'refresh-') 'FortressAudit.sys'
            Copy-Item -LiteralPath $files['FortressAudit.sys'] -Destination $replacement -ToSession $session
        }
        $signer = Join-Path $PSScriptRoot 'fortress-minifilter-sign-guest.ps1'
        $result = Invoke-Command -Session $session -FilePath $signer -ArgumentList (
            $guestDirectory, $expected, $env:COMPUTERNAME, $Action, $CertificateSha256, $replacement)
        if ($prepareCertificate) {
            $result | Select-Object @{Name='VmId'; Expression={$vmId.ToString()}}, GuestWorkspace, PublicCertificatePath,
                CertificateThumbprint, CertificateSha256, Expires
            return
        }
        if ($Action -eq 'TrustLabCertificate') {
            $result | Select-Object @{Name='VmId'; Expression={$vmId}}, Store, Thumbprint, AlreadyTrusted, CreatedStore
            return
        }
        $signed = $result
        $packagePattern = '^' + [regex]::Escape($guestDirectory) + '\\package-[0-9a-f]{32}\z'
        if ($signed.GuestPackage -notmatch $packagePattern) { throw 'Unexpected signed package path in the guest.' }
        $output = (New-Item -Path (Join-Path $local 'signed') -ItemType Directory).FullName
        foreach ($name in @('FortressAudit.inf', 'FortressAudit.sys', 'FortressAudit.cat')) {
            $remote = Join-Path $signed.GuestPackage $name
            Copy-Item -LiteralPath $remote -Destination $output -FromSession $session
            if ((Get-FileHash -LiteralPath (Join-Path $output $name) -Algorithm SHA256).Hash -ne $signed.Hashes[$name]) {
                throw "The returned signed file did not match $name."
            }
        }
        [pscustomobject]@{
            VmId = $vmId
            Package = $output
            CertificateThumbprint = $signed.CertificateThumbprint
            Expires = $signed.Expires
            Hashes = $signed.Hashes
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
        $guestDirectory = New-GuestWorkspace $session 'driver-'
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
            $entries = @(Get-WindowsDriver -Online | Where-Object Driver -ieq $PublishedInf)
            if ($entries.Count -ne 1 -or $entries[0].ProviderName -ne 'Fortress' -or
                [IO.Path]::GetFileName($entries[0].OriginalFileName) -ne 'FortressAudit.inf') {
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
            $entries = @(Get-WindowsDriver -Online | Where-Object Driver -ieq $PublishedInf)
            if ($entries.Count -ne 1 -or $entries[0].ProviderName -ne 'Fortress' -or
                [IO.Path]::GetFileName($entries[0].OriginalFileName) -ne 'FortressAudit.inf') {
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

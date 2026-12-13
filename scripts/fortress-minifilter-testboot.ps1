[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Preflight', 'FirmwareOff', 'EnableTestSigning', 'Verify')][string]$Action,
    [Parameter(Mandatory)][guid]$ExpectedVmId,
    [Parameter(Mandatory)][guid]$ExpectedBaselineId,
    [switch]$RecoveryKeyConfirmed,
    [pscredential]$Credential
)

$ErrorActionPreference = 'Stop'
if ($ExpectedVmId -eq [guid]::Empty -or $ExpectedBaselineId -eq [guid]::Empty) {
    throw 'Supply the inventoried VM ID and the ID of its clean baseline checkpoint.'
}

function Get-LabVm([string]$State) {
    $machine = Get-VM -Id $ExpectedVmId
    if ($machine.Id -ne $ExpectedVmId -or $machine.Name -cne 'FORTRESS-WIN' -or
        $machine.Generation -ne 2 -or $machine.State -ne $State) {
        throw "Expected the pinned Generation 2 FORTRESS-WIN VM in state $State."
    }
    $machine
}

function Get-RecoveryCheckpoint($Machine, [string]$Name, [guid]$Id = [guid]::Empty) {
    $snapshots = @(Get-VMSnapshot -VM $Machine -Name $Name | Where-Object Name -ceq $Name)
    if ($snapshots.Count -ne 1 -or ($Id -ne [guid]::Empty -and $snapshots[0].Id -ne $Id)) {
        throw "Could not verify the expected recovery checkpoint $Name."
    }
    $snapshot = $snapshots[0]
    if ((Get-VMFirmware -VMSnapshot $snapshot).SecureBoot.ToString() -ne 'On') {
        throw "The recovery checkpoint $Name does not preserve enabled Secure Boot."
    }
    $drives = @(Get-VMHardDiskDrive -VMSnapshot $snapshot)
    if ($drives.Count -eq 0) { throw "The recovery checkpoint $Name has no virtual disk." }
    foreach ($drive in $drives) {
        $path = $drive.Path
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        do {
            if (!$path -or !$seen.Add($path) -or !(Test-Path -LiteralPath $path -PathType Leaf)) {
                throw "A virtual disk in the recovery checkpoint $Name is missing or invalid."
            }
            $path = (Get-VHD -Path $path).ParentPath
        } while ($path)
    }
    $snapshot
}

function Start-LabVm {
    Start-VM -VM (Get-LabVm 'Off')
    $null = Get-LabVm 'Running'
}

$vm = Get-LabVm 'Running'
$baseline = Get-RecoveryCheckpoint $vm 'FORTRESS-9.3-Clean-Baseline' $ExpectedBaselineId
$firmware = (Get-VMFirmware -VM $vm).SecureBoot.ToString()
$consoleAvailable = Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\vmconnect.exe') -PathType Leaf
if (!$consoleAvailable) { throw 'VMConnect is required to handle a guest recovery prompt.' }

if (!$Credential) {
    $Credential = Get-Credential -UserName 'FORTRESS-WIN\FortressTest' -Message 'Enter credentials for the FORTRESS-WIN guest.'
}
if (!$Credential -or $Credential.UserName -ine 'FORTRESS-WIN\FortressTest') {
    throw 'The dedicated FORTRESS-WIN guest credential is required.'
}
$session = New-PSSession -VMId $ExpectedVmId -Credential $Credential
try {
    $requestedChange = if ($Action -eq 'EnableTestSigning') { 'EnableTestSigning' } else { 'Inspect' }
    if ($requestedChange -eq 'EnableTestSigning') {
        $null = Get-RecoveryCheckpoint $vm 'FORTRESS-9.3-Before-Signing'
        if ($firmware -ne 'Off') { throw 'Secure Boot is still enabled on the pinned guest.' }
    }
    $guest = Invoke-Command -Session $session -ArgumentList $env:COMPUTERNAME,$requestedChange,$RecoveryKeyConfirmed.IsPresent -ScriptBlock {
        param($HostName, $Change, $RecoveryReady)
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -cne 'FORTRESS-WIN' -or $env:COMPUTERNAME -eq $HostName) {
            throw 'The session did not open inside FORTRESS-WIN.'
        }
        $computer = Get-CimInstance Win32_ComputerSystem
        $os = Get-CimInstance Win32_OperatingSystem
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if ($computer.Manufacturer -ne 'Microsoft Corporation' -or $computer.Model -ne 'Virtual Machine' -or
            $os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000 -or
            $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or
            !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'The guest identity or administrative token could not be verified.'
        }
        $secureBoot = Confirm-SecureBootUEFI
        $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive
        $types = @($volume.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType })
        $encrypted = [string]$volume.VolumeStatus -eq 'FullyEncrypted'
        $ready = [string]$volume.ProtectionStatus -eq 'Off' -and
            ([string]$volume.VolumeStatus -eq 'FullyDecrypted' -or
             ($encrypted -and $RecoveryReady -and ($types -contains 'RecoveryPassword' -or $types -contains 'ExternalKey')))

        $winRe = reagentc.exe /info
        if ($LASTEXITCODE -ne 0) { throw 'Could not read Windows Recovery Environment status.' }
        $bcd = bcdedit.exe /enum '{current}'
        if ($LASTEXITCODE -ne 0) { throw 'Could not read the active guest boot entry.' }
        $testEntry = @($bcd | Where-Object { $_ -match '^\s*testsigning\s+' })
        $affirmative = 'Yes|' + [char]0x0414 + [char]0x0430
        $configured = [bool]($testEntry -match "^\s*testsigning\s+($affirmative)\s*$")

        if (!('Fortress.Lab.CodeIntegrity' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace Fortress.Lab {
    public static class CodeIntegrity {
        [StructLayout(LayoutKind.Sequential)]
        struct Information { public uint Length, Options; }

        [DllImport("ntdll.dll")]
        static extern int NtQuerySystemInformation(int kind, ref Information information, uint length, IntPtr returned);

        public static uint ReadOptions() {
            var information = new Information { Length = (uint)Marshal.SizeOf(typeof(Information)) };
            int status = NtQuerySystemInformation(103, ref information, information.Length, IntPtr.Zero);
            if (status < 0) throw new InvalidOperationException("Code Integrity query failed: " + status.ToString("X8"));
            return information.Options;
        }
    }
}
'@
        }
        $codeIntegrity = [Fortress.Lab.CodeIntegrity]::ReadOptions()
        $testSigning = ($codeIntegrity -band 2) -ne 0
        $changed = $false
        if ($Change -eq 'EnableTestSigning') {
            if ($secureBoot -or !$ready) { throw 'Guest firmware or BitLocker recovery prerequisites failed.' }
            if (!$configured) {
                $result = bcdedit.exe /set '{current}' testsigning on
                if ($LASTEXITCODE -ne 0) { throw "BCDEdit failed. $($result -join ' ')" }
                $configured = $true
                $changed = $true
            }
        }
        [pscustomobject]@{
            ComputerName = $env:COMPUTERNAME
            SecureBoot = $secureBoot
            RecoveryEnvironment = $winRe
            ProtectionStatus = [string]$volume.ProtectionStatus
            VolumeStatus = [string]$volume.VolumeStatus
            ProtectorTypes = $types
            RecoveryPrerequisites = $ready
            BootTimeUtc = ([datetime]$os.LastBootUpTime).ToUniversalTime().ToString('o')
            CodeIntegrityEnabled = ($codeIntegrity -band 1) -ne 0
            TestSigningConfigured = $configured
            TestSigningActive = $testSigning
            BootEntryChanged = $changed
        }
    }
} finally {
    Remove-PSSession $session
}
if ($firmware -notin @('On', 'Off') -or $guest.SecureBoot -ne ($firmware -eq 'On')) {
    throw 'Hyper-V firmware and the guest reported different Secure Boot states.'
}

if ($Action -eq 'FirmwareOff') {
    if (!$guest.RecoveryPrerequisites) {
        throw 'Stop: BitLocker is not ready or access to its independent recovery key was not confirmed.'
    }
    if ($firmware -eq 'On') {
        $name = 'FORTRESS-9.3-Before-Signing'
        if (!(Get-VMSnapshot -VM $vm | Where-Object Name -ceq $name)) {
            Checkpoint-VM -VM $vm -SnapshotName $name
        }
        $null = Get-RecoveryCheckpoint $vm $name
        Stop-VM -VM (Get-LabVm 'Running') -Confirm:$false
        $stopped = Get-LabVm 'Off'
        Set-VMFirmware -VM $stopped -EnableSecureBoot Off
        if ((Get-VMFirmware -VM $stopped).SecureBoot.ToString() -ne 'Off') {
            throw 'The pinned VM did not report Secure Boot Off. Leave it powered off for recovery.'
        }
        Start-LabVm
        $firmware = 'Off'
    }
}
if ($Action -eq 'EnableTestSigning' -and ($guest.BootEntryChanged -or !$guest.TestSigningActive)) {
    Stop-VM -VM (Get-LabVm 'Running') -Confirm:$false
    Start-LabVm
}
if ($Action -eq 'Verify') {
    $null = Get-RecoveryCheckpoint $vm 'FORTRESS-9.3-Before-Signing'
    if ($firmware -ne 'Off' -or !$guest.CodeIntegrityEnabled -or !$guest.TestSigningConfigured -or !$guest.TestSigningActive) {
        throw 'The current guest kernel did not confirm the approved test-signing configuration.'
    }
}
[pscustomobject]@{
    Action = $Action
    VmId = $ExpectedVmId
    BaselineId = $baseline.Id
    BaselineDiskChainReadable = $true
    VMConnectAvailable = $consoleAvailable
    HostFirmwareSecureBoot = $firmware
    GuestBeforeRequestedPowerOperation = $guest
}

[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$ExpectedVmId,
    [Parameter(Mandatory)][guid]$ExpectedBaselineId
)

$ErrorActionPreference = 'Stop'
$size = 16GB
if ($ExpectedVmId -eq [guid]::Empty -or $ExpectedBaselineId -eq [guid]::Empty) {
    throw 'Supply the inventoried VM and clean baseline checkpoint IDs.'
}
$vm = Get-VM -Id $ExpectedVmId
if ($vm.Id -ne $ExpectedVmId -or $vm.Name -cne 'FORTRESS-WIN' -or
    $vm.Generation -ne 2 -or $vm.State -ne 'Running') {
    throw 'Expected the pinned running Generation 2 FORTRESS-WIN VM.'
}
$baseline = @(Get-VMSnapshot -VM $vm -Name 'FORTRESS-9.3-Clean-Baseline' |
    Where-Object { $_.Name -ceq 'FORTRESS-9.3-Clean-Baseline' -and $_.Id -eq $ExpectedBaselineId })
if ($baseline.Count -ne 1) { throw 'The known clean checkpoint is required before adding a test disk.' }

$scratch = Get-Item -LiteralPath (Join-Path $PSScriptRoot '..\.fortress-test') -Force
if (!$scratch.PSIsContainer -or ($scratch.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $scratch.PSDrive.Free -lt $size) {
    throw 'Expected an ordinary fixture directory with enough space for the test disk.'
}
$credential = Get-Credential -UserName 'FORTRESS-WIN\FortressTest' -Message 'Enter credentials for the FORTRESS-WIN guest.'
if (!$credential) { throw 'Guest credential prompt was cancelled.' }
$session = New-PSSession -VMId $ExpectedVmId -Credential $credential
try {
    $before = @(Invoke-Command -Session $session -ArgumentList $env:COMPUTERNAME -ScriptBlock {
        param($HostName)
        $ErrorActionPreference = 'Stop'
        $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        $system = Get-CimInstance Win32_ComputerSystem
        if ($env:COMPUTERNAME -cne 'FORTRESS-WIN' -or $env:COMPUTERNAME -eq $HostName -or
            $system.Manufacturer -ne 'Microsoft Corporation' -or $system.Model -ne 'Virtual Machine' -or
            !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Expected an administrative session in the dedicated guest.'
        }
        if (Get-Volume | Where-Object FileSystemLabel -ceq 'FORTRESS-LAB') {
            throw 'FORTRESS-LAB already exists. Inspect the volume instead of creating another one.'
        }
        Get-Disk | Select-Object -ExpandProperty Number
    })
    $directory = (New-Item -ItemType Directory -Path (Join-Path $scratch.FullName ('win-volume-' + [guid]::NewGuid().ToString('N')))).FullName
    $vhdPath = Join-Path $directory 'FORTRESS-LAB.vhdx'
    $vhd = New-VHD -Path $vhdPath -Dynamic -SizeBytes $size
    $attachment = Add-VMHardDiskDrive -VM $vm -ControllerType SCSI -Path $vhd.Path -Passthru
    if ($attachment.Path -ne $vhdPath) { throw 'Could not confirm the new virtual disk attachment.' }

    $volume = Invoke-Command -Session $session -ArgumentList $before,$size,$env:COMPUTERNAME -ScriptBlock {
        param([uint32[]]$Before, [uint64]$ExpectedSize, [string]$HostName)
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -cne 'FORTRESS-WIN' -or $env:COMPUTERNAME -eq $HostName) {
            throw 'The guest identity changed before initialization.'
        }
        $deadline = [datetime]::UtcNow.AddSeconds(20)
        do {
            Update-HostStorageCache
            $newDisks = @(Get-Disk | Where-Object { $_.Number -notin $Before })
            if ($newDisks.Count -gt 0) { break }
            Start-Sleep -Milliseconds 500
        } while ([datetime]::UtcNow -lt $deadline)

        if ($newDisks.Count -ne 1) { throw 'Expected exactly one new guest disk. Nothing was initialized.' }
        $disk = $newDisks[0]
        if ($disk.Size -ne $ExpectedSize -or $disk.BusType -ne 'SCSI' -or
            $disk.PartitionStyle -ne 'RAW' -or $disk.NumberOfPartitions -ne 0 -or
            $disk.IsBoot -or $disk.IsSystem -or $disk.IsReadOnly -or $disk.IsOffline) {
            throw 'The new disk did not match the empty disposable SCSI fixture. Nothing was initialized.'
        }
        $initialized = Initialize-Disk -InputObject $disk -PartitionStyle GPT -PassThru
        $part = New-Partition -InputObject $initialized -UseMaximumSize -AssignDriveLetter
        if (!$part.DriveLetter -or "$($part.DriveLetter):" -eq $env:SystemDrive) {
            throw 'The new partition did not receive a separate drive letter.'
        }
        $formatted = Format-Volume -Partition $part -FileSystem NTFS -NewFileSystemLabel 'FORTRESS-LAB' -Confirm:$false
        if ($formatted.FileSystemLabel -cne 'FORTRESS-LAB' -or $formatted.FileSystem -ne 'NTFS') {
            throw 'Could not verify the test volume after formatting.'
        }
        [pscustomobject]@{
            Drive = "$($part.DriveLetter):"
            DiskNumber = $disk.Number
            FileSystem = $formatted.FileSystem
            Label = $formatted.FileSystemLabel
            Size = $formatted.Size
        }
    }
    [pscustomobject]@{ VmId = $ExpectedVmId; VhdPath = $vhdPath; GuestVolume = $volume }
} finally {
    Remove-PSSession $session
}

param(
    [Parameter(Mandatory)][string]$HostComputer,
    [Parameter(Mandatory)][string]$TestVolume,
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][string]$ProbeSha256
)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$machine = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -cne 'FORTRESS-WIN' -or $env:COMPUTERNAME -eq $HostComputer -or
    $machine.Manufacturer -ne 'Microsoft Corporation' -or $machine.Model -ne 'Virtual Machine' -or
    $identity.Name -ine 'FORTRESS-WIN\FortressTest' -or
    !([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Expected the administrative session of the dedicated guest.'
}
if ($TestVolume -notmatch '^[D-Z]:\z' -or $Directory -notmatch '^C:\\FortressTest\\exercise-[0-9a-f]{32}\z') {
    throw 'Unexpected fixture.'
}
$volume = Get-Volume -DriveLetter $TestVolume[0]
$fixture = Get-Item -LiteralPath $Directory -Force
$probe = Get-Item -LiteralPath (Join-Path $Directory 'FortressAuditProbe.exe') -Force
if ($volume.FileSystemLabel -cne 'FORTRESS-LAB' -or $volume.FileSystem -ne 'NTFS' -or $volume.DriveType -ne 'Fixed' -or
    !$fixture.PSIsContainer -or ($fixture.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $probe.PSIsContainer -or ($probe.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    (Get-FileHash -LiteralPath $probe.FullName -Algorithm SHA256).Hash -ne $ProbeSha256) {
    throw 'Unexpected NTFS fixture or SDK probe.'
}
function Invoke-Native([string]$File, [string[]]$Arguments) {
    $output = & $File @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$File exited $LASTEXITCODE. $($output -join ' ')" }
    $output
}
function Write-Fixture([string]$Folder, [string]$Name) {
    [IO.File]::WriteAllText((Join-Path $Folder $Name), 'synthetic root-set fixture')
}
function File-Token([string]$Folder, [string]$Name) {
    $token = [string](Invoke-Native $probe.FullName @('--file-id',(Join-Path $Folder $Name)))
    if ($token -notmatch '^volume=[0-9a-f]{16} file_id=[0-9a-f]{32}\z') { throw 'Missing independent Win32 File ID.' }
    $token
}
function Move-Fixture([string]$Source, [string]$Destination, [string]$Name) {
    [IO.File]::Move((Join-Path $Source $Name),(Join-Path $Destination $Name))
}

$devicePattern = '(?:^|\s)' + [regex]::Escape($TestVolume) + '\s+(\\Device\\\S+)'
$device = @(Invoke-Native 'fltmc.exe' @('volumes') | ForEach-Object { if ($_ -match $devicePattern) { $Matches[1] } })
if ($device.Count -ne 1) { throw 'Could not resolve the test NT volume.' }
if ((Invoke-Native 'fltmc.exe' @('filters')) -match '^\s*FortressAudit\s') { throw 'FortressAudit is already loaded.' }
$prefix = 'F93-ROOTS-' + [guid]::NewGuid().ToString('N')
$a = Join-Path "$TestVolume\" "$prefix-a"
$b = Join-Path "$TestVolume\" "$prefix-b"
$outside = "$a-outside"
$nested = Join-Path $a 'nested'
$bChild = Join-Path $b 'child'
$excluded = Join-Path $nested 'outside-recursion'
$null = New-Item -ItemType Directory -Path $a,$b,$outside,$nested,$bChild,$excluded
Write-Fixture $outside 'move-in.txt'
Write-Fixture $a 'move-between.txt'
Write-Fixture $b 'move-out.txt'
Write-Fixture $nested 'rename-original.txt'

$process = [Diagnostics.Process]::GetCurrentProcess()
$birth = $process.StartTime.ToFileTimeUtc()
$task = 'Fortress93RootSet-' + [guid]::NewGuid().ToString('N')
$report = Join-Path $Directory 'root-set.out'
$scopeA = '{0}\{1}' -f $device[0],([IO.Path]::GetFileName($a))
$scopeB = '{0}\{1}' -f $device[0],([IO.Path]::GetFileName($b))
$scopeNested = $scopeA + '\nested'
$arguments = '--verify-root-set "{0}" "{1}" "{2}" "{3}"' -f $scopeA,$scopeB,$scopeNested,$report
$action = New-ScheduledTaskAction -Execute $probe.FullName -WorkingDirectory $Directory -Argument $arguments
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 40)
$registered = $false
$null = Invoke-Native 'fltmc.exe' @('load','FortressAudit')
try {
    $null = Invoke-Native 'fltmc.exe' @('attach','FortressAudit',$TestVolume)
    $null = Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings
    $registered = $true
    Start-ScheduledTask -TaskName $task
    $readyBy = [DateTime]::UtcNow.AddSeconds(28)
    do {
        $log = Get-Item -LiteralPath $report -ErrorAction SilentlyContinue
        if ($log -and $log.Length -gt 75) { break }
        Start-Sleep -Milliseconds 75
    } while ([DateTime]::UtcNow -lt $readyBy)
    if (!$log -or $log.Length -le 75 -or (Get-ScheduledTask -TaskName $task).State -ne 'Running') {
        throw "The root-set probe did not open an active scope. Task result $((Get-ScheduledTaskInfo -TaskName $task).LastTaskResult)."
    }
    Write-Fixture $a 'parent.txt'
    Write-Fixture $bChild 'recursive.txt'
    Write-Fixture $nested 'nested-direct.txt'
    Write-Fixture $outside 'sibling.txt'
    Write-Fixture $excluded 'excluded.txt'
    Move-Fixture $outside $b 'move-in.txt'
    Move-Fixture $a $b 'move-between.txt'
    Move-Fixture $b $outside 'move-out.txt'
    [IO.File]::Move((Join-Path $nested 'rename-original.txt'),(Join-Path $nested 'renamed.txt'))
    $completeBy = [DateTime]::UtcNow.AddSeconds(15)
    while ((Get-ScheduledTask -TaskName $task).State -eq 'Running' -and [DateTime]::UtcNow -lt $completeBy) {
        Start-Sleep -Milliseconds 200
    }
    if ((Get-ScheduledTask -TaskName $task).State -eq 'Running' -or (Get-ScheduledTaskInfo -TaskName $task).LastTaskResult -ne 0) {
        throw 'The root-set probe did not complete.'
    }
    $lines = [IO.File]::ReadAllLines($report)
    if ('local_system=1' -notin $lines -or 'root_set=0x00000000' -notin $lines -or 'root_set_replay=0x00000000' -in $lines -or
        !($lines -match ' observed=\d+ dropped=0 evicted=0 reader_missed=0$')) {
        throw 'Root-set admission or delivery accounting failed.'
    }
    $expectations = @(
        @{Folder=$a;Name='parent.txt';Operation=1;Flags=256},
        @{Folder=$bChild;Name='recursive.txt';Operation=1;Flags=512},
        @{Folder=$nested;Name='nested-direct.txt';Operation=1;Flags=768},
        @{Folder=$b;Name='move-in.txt';Operation=3;Flags=131080},
        @{Folder=$b;Name='move-between.txt';Operation=3;Flags=131344},
        @{Folder=$outside;Name='move-out.txt';Operation=5;Flags=512},
        @{Folder=$nested;Name='renamed.txt';Operation=3;Flags=197376}
    )
    foreach ($expected in $expectations) {
        $token = [regex]::Escape((File-Token $expected.Folder $expected.Name))
        $pattern = " operation=$($expected.Operation) flags=$($expected.Flags) requestor=$($process.Id) created_100ns=$birth $token$"
        if (@($lines -match $pattern).Count -ne 1) { throw "Missing or duplicated scope outcome for $($expected.Name)." }
    }
    foreach ($ignored in @((File-Token $outside 'sibling.txt'),(File-Token $excluded 'excluded.txt'))) {
        if ($lines -match (' ' + [regex]::Escape($ignored) + '$')) { throw 'Out-of-scope file identity was present in telemetry.' }
    }
    @{
        Guest=$env:COMPUTERNAME; Matched=$expectations.Count; OutsideIdentities=0; NestedRecursive=$false
        Requestor=$process.Id; Created100ns=$birth; ScopeReplay=($lines -match '^root_set_replay=')
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Directory 'root-set.json') -Encoding UTF8
} finally {
    if ($registered) {
        if ((Get-ScheduledTask -TaskName $task).State -eq 'Running') { Stop-ScheduledTask -TaskName $task }
        Unregister-ScheduledTask -TaskName $task -Confirm:$false
    }
    $null = Invoke-Native 'fltmc.exe' @('unload','FortressAudit')
    if ((Invoke-Native 'fltmc.exe' @('filters')) -match '^\s*FortressAudit\s') { throw 'FortressAudit remains loaded.' }
    [IO.File]::WriteAllText((Join-Path $Directory 'progress.out'),'Unloaded and absence verified')
}
[pscustomobject]@{ Guest=$env:COMPUTERNAME; Status='Completed'; FilterUnloaded=$true }

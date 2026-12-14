param(
    [Parameter(Mandatory)][string]$HostComputer,
    [Parameter(Mandatory)][string]$TestVolume,
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][string]$ProbeSha256,
    [bool]$TrackDriverPool = $false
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

function Invoke-Filter([string[]]$Arguments) {
    $output = & fltmc.exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "fltmc $Arguments exited $LASTEXITCODE. $($output -join ' ')" }
    $output
}
function Add-Evidence($Entry) {
    $Entry.Utc = [DateTime]::UtcNow.ToString('o')
    $Entry | ConvertTo-Json -Compress | Add-Content -LiteralPath (Join-Path $Directory 'pool.out') -Encoding UTF8
}
function Sample-Pool([string]$Phase, [int]$Index) {
    $memory = Get-CimInstance Win32_PerfRawData_PerfOS_Memory
    $process = Get-Process -Id $PID
    Add-Evidence @{
        Kind='pool'; Phase=$Phase; Index=$Index; Paged=[long]$memory.PoolPagedBytes
        ResidentPaged=[long]$memory.PoolPagedResidentBytes; Nonpaged=[long]$memory.PoolNonpagedBytes
        Handles=$process.HandleCount; Private=$process.PrivateMemorySize64; WorkingSet=$process.WorkingSet64
    }
    if ($TrackDriverPool -and $Phase -eq 'active') {
        $query = Get-VerifierState '/query' ('verifier-{0:d2}.out' -f $Index)
        if ($query -notmatch '(?i)FortressAudit\.sys' -or $query -notmatch '(?i)Paged Pool') {
            throw 'The per-driver pool counters are unavailable.'
        }
    }
}
function Get-VerifierState([string]$Argument, [string]$Report) {
    $value = @(& verifier.exe $Argument)
    $value | Set-Content -LiteralPath (Join-Path $Directory $Report) -Encoding UTF8
    $value -join [Environment]::NewLine
}
function Run-Io([string]$Phase, [int]$Index, [int]$Count) {
    $process = Get-Process -Id $PID
    $startCpu = $process.TotalProcessorTime.TotalMilliseconds
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $ticks = [long[]]::new($Count)
    for ($file = 0; $file -lt $Count; $file++) {
        $path = Join-Path $testRoot ('sample-{0:d4}.bin' -f $file)
        $start = $clock.ElapsedTicks
        [IO.File]::WriteAllBytes($path, $buffer)
        $ticks[$file] = $clock.ElapsedTicks - $start
    }
    $clock.Stop()
    $process.Refresh()
    [array]::Sort($ticks)
    $scale = 1000000.0 / [Diagnostics.Stopwatch]::Frequency
    Add-Evidence @{
        Kind='io'; Phase=$Phase; Index=$Index; Count=$Count; BytesPerFile=$buffer.Length
        WallMs=$clock.Elapsed.TotalMilliseconds; CpuMs=$process.TotalProcessorTime.TotalMilliseconds-$startCpu
        P50Us=$ticks[[int][Math]::Ceiling($Count*0.5)-1]*$scale
        P95Us=$ticks[[int][Math]::Ceiling($Count*0.95)-1]*$scale
    }
}

$devicePattern = '(?:^|\s)' + [regex]::Escape($TestVolume) + '\s+(\\Device\\\S+)'
$device = @(Invoke-Filter @('volumes') | ForEach-Object { if ($_ -match $devicePattern) { $Matches[1] } })
if ($device.Count -ne 1 -or (Invoke-Filter @('filters')) -match '^\s*FortressAudit\s') { throw 'Unexpected filter or test device.' }
$prefix = 'F93-POOL-' + [guid]::NewGuid().ToString('N')
$testRoot = (New-Item -ItemType Directory -Path (Join-Path "$TestVolume\" $prefix)).FullName
$scope = $device[0] + '\' + $prefix
$buffer = [byte[]]::new(4096)
[Random]::new(93).NextBytes($buffer)
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 65)
$loaded = $false
$tracking = $false
$task = $null
$windows = if ($TrackDriverPool) { 12 } else { 20 }
try {
    Add-Evidence @{Kind='setup'; Guest=$env:COMPUTERNAME; LogicalProcessors=[Environment]::ProcessorCount; WindowsBuild=[Environment]::OSVersion.Version.ToString(); TrackDriverPool=$TrackDriverPool}
    Run-Io 'warmup' 0 400
    if ($TrackDriverPool) {
        $configured = Get-VerifierState '/querysettings' 'verifier-before-settings.out'
        $running = Get-VerifierState '/query' 'verifier-before.out'
        if (($configured + $running) -match '(?i)\b[\w.-]+\.sys\b') { throw 'A driver is already configured or under Verifier.' }
        $output = @(& verifier.exe /dif 4 /now /driver FortressAudit.sys)
        $code = $LASTEXITCODE
        $tracking = $code -eq 0
        $output | Set-Content -LiteralPath (Join-Path $Directory 'verifier-enable.out') -Encoding UTF8
        if (!$tracking) { throw "Could not enable immediate pool tracking. Exit $code." }
    }
    for ($pair = 0; !$TrackDriverPool -and $pair -lt 6; $pair++) {
        $modes = if ($pair % 2 -eq 0) { @('unloaded','attached') } else { @('attached','unloaded') }
        foreach ($mode in $modes) {
            if ($mode -eq 'attached' -and !$loaded) {
                $null = Invoke-Filter @('load','FortressAudit'); $loaded = $true
                $null = Invoke-Filter @('attach','FortressAudit',$TestVolume)
            } elseif ($mode -eq 'unloaded' -and $loaded) {
                $null = Invoke-Filter @('unload','FortressAudit'); $loaded = $false
            }
            Run-Io $mode $pair 400
            Sample-Pool $mode $pair
        }
    }
    if (!$loaded) {
        $null = Invoke-Filter @('load','FortressAudit'); $loaded = $true
        $null = Invoke-Filter @('attach','FortressAudit',$TestVolume)
    }
    for ($index = 0; $index -lt $windows; $index++) {
        $report = Join-Path $Directory ('pool-window-{0:d2}.out' -f $index)
        $taskName = 'Fortress93Pool-' + [guid]::NewGuid().ToString('N')
        $arguments = '"{0}" "{1}" 30' -f $scope,$report
        $action = New-ScheduledTaskAction -Execute $probe.FullName -WorkingDirectory $Directory -Argument $arguments
        $task = Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings
        Start-ScheduledTask -TaskName $taskName
        $readyBy = [DateTime]::UtcNow.AddSeconds(25)
        do {
            $log = Get-Item -LiteralPath $report -ErrorAction SilentlyContinue
            if ($log -and $log.Length -ge 56) { break }
            Start-Sleep -Milliseconds 250
        } while ([DateTime]::UtcNow -lt $readyBy)
        if (!$log -or $log.Length -lt 56 -or (Get-ScheduledTask -TaskName $taskName).State -ne 'Running') {
            throw "Audit window $index did not start. Task result $((Get-ScheduledTaskInfo -TaskName $taskName).LastTaskResult)."
        }
        Run-Io 'active-low' $index 40
        Run-Io 'active' $index 400
        Sample-Pool 'active' $index
        $endBy = [DateTime]::UtcNow.AddSeconds(40)
        do {
            if ((Get-ScheduledTask -TaskName $taskName).State -ne 'Running') { break }
            Start-Sleep -Seconds 2
        } while ([DateTime]::UtcNow -lt $endBy)
        $info = Get-ScheduledTaskInfo -TaskName $taskName
        if ($info.LastTaskResult -ne 0) { throw "Audit window $index failed. Task result $($info.LastTaskResult)." }
        $lines = [IO.File]::ReadAllLines($report)
        $line = @($lines -match 'observed=(\d+) dropped=(\d+) evicted=(\d+) reader_missed=(\d+)$')
        if ('local_system=1' -notin $lines -or 'Collecting audit counts for 30 seconds' -notin $lines -or
            $line.Count -ne 1 -or $line[0] -notmatch 'observed=(\d+) dropped=(\d+) evicted=(\d+) reader_missed=(\d+)$' -or [int]$Matches[1] -lt 1) {
            throw "Missing audit delivery counters for window $index."
        }
        Add-Evidence @{Kind='delivery'; Index=$index; Observed=[int]$Matches[1]; Dropped=[int]$Matches[2]; Evicted=[int]$Matches[3]; ReaderMissed=[int]$Matches[4]}
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        $task = $null
    }
} finally {
    try {
        if ($task) {
            if ((Get-ScheduledTask -TaskName $task.TaskName).State -eq 'Running') { Stop-ScheduledTask -TaskName $task.TaskName }
            Unregister-ScheduledTask -TaskName $task.TaskName -Confirm:$false
        }
    } finally {
        try {
            if ($loaded) { $null = Invoke-Filter @('unload','FortressAudit') }
            if ((Invoke-Filter @('filters')) -match '^\s*FortressAudit\s') { throw 'FortressAudit remains loaded.' }
            [IO.File]::WriteAllText((Join-Path $Directory 'progress.out'),'Unloaded and absence verified')
        } finally {
            if ($tracking) {
                $output = @(& verifier.exe /stop)
                $code = $LASTEXITCODE
                $output | Set-Content -LiteralPath (Join-Path $Directory 'verifier-stop.out') -Encoding UTF8
                $after = Get-VerifierState '/query' 'verifier-after.out'
                $afterSettings = Get-VerifierState '/querysettings' 'verifier-after-settings.out'
                if ($code -ne 0 -or ($after + $afterSettings) -match '(?i)\bFortressAudit\.sys\b') { throw 'Immediate pool tracking did not reset.' }
            }
        }
    }
}
Start-Sleep -Seconds 15
Sample-Pool 'post-unload' 0
[pscustomobject]@{ Guest=$env:COMPUTERNAME; Status='Completed'; FilterUnloaded=$true; MeasuredWindows=$windows; WindowSeconds=30; TrackDriverPool=$TrackDriverPool }

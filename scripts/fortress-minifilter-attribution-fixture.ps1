param(
    [Parameter(Mandatory)][string]$HostComputer,
    [Parameter(Mandatory)][string]$TestVolume,
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][string]$ProbeSha256
)

$ErrorActionPreference = 'Stop'
$machine = Get-CimInstance Win32_ComputerSystem
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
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
function Trace([string]$Message) {
    [IO.File]::AppendAllText((Join-Path $Directory 'progress.out'), ([DateTime]::UtcNow.ToString('o') + ' ' + $Message + [Environment]::NewLine))
}
function Save([string]$Name, $Value) {
    $Value | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $Directory $Name) -Encoding UTF8
}
function File-Token([string]$Path) {
    $token = [string](Invoke-Native $probe.FullName @('--file-id',$Path))
    if ($token -notmatch '^volume=[0-9a-f]{16} file_id=[0-9a-f]{32}\z') { throw 'Missing independent Win32 File ID.' }
    $token
}
function Invoke-Actor([int]$Width, [string]$Kind, [string]$Source, [string]$Outside) {
    $architecture = if ($Width -eq 64) { 'System32' } else { 'SysWOW64' }
    $executable = Join-Path $env:WINDIR "$architecture\WindowsPowerShell\v1.0\powershell.exe"
    if ($Kind -notin $types -or $Source -notmatch '^[D-Z]:\\F93-ATTR-[a-f0-9]{32}\\batch-[0-9]{2}\z' -or
        $Outside -notmatch '^[D-Z]:\\F93-ATTR-[a-f0-9]{32}-outside\\batch-[0-9]{2}\z') {
        throw 'Unexpected actor arguments.'
    }
    $command = "& {$([Environment]::NewLine)$actorSource$([Environment]::NewLine)} '$Kind' '$Source' '$Outside'"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $settings = [Diagnostics.ProcessStartInfo]::new($executable, "-NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded")
    $settings.UseShellExecute = $false
    $settings.CreateNoWindow = $true
    $settings.RedirectStandardOutput = $true
    $settings.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($settings)
    try {
        $actualPid = $process.Id
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(5000) -or !$output.Wait(1000) -or !$errors.Wait(1000)) { throw 'The labelled actor did not finish in time.' }
        if ($process.ExitCode -ne 0) { throw "Actor exited $($process.ExitCode): $($errors.Result)" }
        $report = $output.Result | ConvertFrom-Json
        if ($report.Pid -ne $actualPid -or $report.Created -le 0 -or $report.Operations -ne 40 -or $report.Bits -ne $Width) {
            throw 'The actor did not prove its process instance and completed operations.'
        }
        $report
    } finally {
        if (!$process.HasExited) { $process.Kill() }
        $process.Dispose()
    }
}

$volumeLines = Invoke-Native 'fltmc.exe' @('volumes')
$volumePattern = '(?:^|\s)' + [regex]::Escape($TestVolume) + '\s+(\\Device\\\S+)'
$volumeNames = @($volumeLines | ForEach-Object { if ($_ -match $volumePattern) { $Matches[1] } })
if ($volumeNames.Count -ne 1) { throw 'Could not resolve the dedicated NT volume name.' }
if ((Invoke-Native 'fltmc.exe' @('filters')) -match '^\s*FortressAudit\s') { throw 'FortressAudit is already loaded.' }
$rootName = 'F93-ATTR-' + [guid]::NewGuid().ToString('N')
$root = Join-Path "$TestVolume\" $rootName
$outsideRoot = "$root-outside"
$null = New-Item -ItemType Directory -Path $root,$outsideRoot
$actorSource = @'
param([string]$Mode,[string]$Source,[string]$Outside)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'FORTRESS-WIN' -or $Source -notmatch '^[D-Z]:\\F93-ATTR-[a-f0-9]{32}\\batch-[0-9]{2}\z' -or
    $Outside -notmatch '^[D-Z]:\\F93-ATTR-[a-f0-9]{32}-outside\\batch-[0-9]{2}\z') { throw 'Unexpected actor fixture.' }
$process = [Diagnostics.Process]::GetCurrentProcess()
$created = $process.StartTime.ToFileTimeUtc()
for ($item = 0; $item -lt 40; $item++) {
    $name = 'file-{0:D2}.bin' -f $item
    $path = Join-Path $Source $name
    switch ($Mode) {
        'create' { [IO.File]::WriteAllBytes($path,[byte[]]@(4,3,2,1)) }
        'truncate' {
            $file = [IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Write)
            try { $file.SetLength(2) } finally { $file.Dispose() }
        }
        'rename' { [IO.File]::Move($path,(Join-Path $Source "new-$name")) }
        'move-out' { [IO.File]::Move($path,(Join-Path $Outside $name)) }
        'delete' { [IO.File]::Delete($path) }
        'mapped' {
            $map = [IO.MemoryMappedFiles.MemoryMappedFile]::CreateFromFile($path,[IO.FileMode]::Open)
            try {
                $view = $map.CreateViewAccessor()
                try { $view.Write(0,[byte]127); $view.Flush() } finally { $view.Dispose() }
            } finally { $map.Dispose() }
        }
        default { throw 'Unknown labelled operation.' }
    }
}
@{ Pid=$process.Id; Created=$created; Operations=40; Bits=8*[IntPtr]::Size } | ConvertTo-Json -Compress
'@
$tokens = $null
$errors = $null
$null = [System.Management.Automation.Language.Parser]::ParseInput($actorSource,[ref]$tokens,[ref]$errors)
if ($errors) { throw 'The native actor did not pass guest syntax validation.' }
$types = 'create','truncate','rename','move-out','delete','mapped'
$expectedOperation = @{ 'create'=0; 'truncate'=2; 'rename'=3; 'move-out'=5; 'delete'=4; 'mapped'=1 }
$total = [ordered]@{
    LogicalOperations=0; Confirmed=0; Wrong=0; Unknown=0; Ambiguous=0; Unobserved=0; Records=0
    CorrectActorRecords=0; WrongActorRecords=0; UnknownActorRecords=0; UnmatchedFileRecords=0
    Evicted=0; Dropped=0; ReaderMissed=0
}
$rows = [System.Collections.Generic.List[object]]::new()
$null = Invoke-Native 'fltmc.exe' @('load','FortressAudit')
try {
    $null = Invoke-Native 'fltmc.exe' @('attach','FortressAudit',$TestVolume)
    for ($batch = 0; $batch -lt 25; $batch++) {
        $mode = $types[$batch % $types.Count]
        $width = if ([Math]::Floor($batch / $types.Count) % 2 -eq 0) { 64 } else { 32 }
        $batchName = 'batch-{0:D2}' -f $batch
        $content = (New-Item -ItemType Directory -Path (Join-Path $root $batchName)).FullName
        $outside = (New-Item -ItemType Directory -Path (Join-Path $outsideRoot $batchName)).FullName
        $labels = [System.Collections.Generic.List[object]]::new()
        for ($item = 0; $item -lt 40; $item++) {
            $name = 'file-{0:D2}.bin' -f $item
            $path = Join-Path $content $name
            $token = $null
            if ($mode -ne 'create') {
                [IO.File]::WriteAllBytes($path,[byte[]]::new(4096))
                $token = File-Token $path
            }
            $labels.Add([pscustomobject]@{ Name=$name; Token=$token })
        }
        $ntScope = '{0}\{1}\{2}' -f $volumeNames[0],$rootName,$batchName
        $report = Join-Path $Directory "$batchName.out"
        $task = 'Fortress93Attribution-' + [guid]::NewGuid().ToString('N')
        $action = New-ScheduledTaskAction -Execute $probe.FullName -WorkingDirectory $Directory -Argument ('"{0}" "{1}" 6' -f $ntScope,$report)
        $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 30)
        $null = Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings
        try {
            Start-ScheduledTask -TaskName $task
            $readyBy = [DateTime]::UtcNow.AddSeconds(24)
            do {
                $log = Get-Item -LiteralPath $report -ErrorAction SilentlyContinue
                if ($log -and $log.Length -gt 40) { break }
                Start-Sleep -Milliseconds 50
            } while ([DateTime]::UtcNow -lt $readyBy)
            if (!$log -or $log.Length -le 40 -or (Get-ScheduledTask -TaskName $task).State -ne 'Running') {
                $info = Get-ScheduledTaskInfo -TaskName $task
                $currentTask = Get-ScheduledTask -TaskName $task
                $text = if ($log) { [IO.File]::ReadAllText($report) }
                Save 'startup-error.json' @{
                    Batch=$batchName; State=$currentTask.State.ToString(); LastTaskResult=$info.LastTaskResult
                    Execute=$currentTask.Actions[0].Execute; Arguments=$currentTask.Actions[0].Arguments
                    ProbeLog=$text
                }
                throw "No active scope in $batchName. Task result $($info.LastTaskResult)."
            }
            $actor = Invoke-Actor $width $mode $content $outside
            $completeBy = [DateTime]::UtcNow.AddSeconds(12)
            while ((Get-ScheduledTask -TaskName $task).State -eq 'Running' -and [DateTime]::UtcNow -lt $completeBy) {
                Start-Sleep -Milliseconds 150
            }
            if ((Get-ScheduledTask -TaskName $task).State -eq 'Running' -or (Get-ScheduledTaskInfo -TaskName $task).LastTaskResult -ne 0) {
                throw "The SDK probe did not finish $batchName."
            }
        } finally {
            if ((Get-ScheduledTask -TaskName $task).State -eq 'Running') { Stop-ScheduledTask -TaskName $task }
            Unregister-ScheduledTask -TaskName $task -Confirm:$false
        }

        $lines = [IO.File]::ReadAllLines($report)
        if ('local_system=1' -notin $lines -or 'Collecting audit counts for 6 seconds' -notin $lines) { throw 'Unexpected SDK scope.' }
        $summary = @($lines -match '^generation=')
        $totals = [regex]::Match(($summary -join ''),'^generation=(\d+) last=(\d+) observed=(\d+) dropped=(\d+) evicted=(\d+) reader_missed=(\d+)$')
        if (!$totals.Success) { throw "Missing sequence and losses for $batchName." }
        $records = @(foreach ($line in $lines) {
            if (!$line.StartsWith('sequence=')) { continue }
            $fields = [regex]::Match($line,'^sequence=(\d+) time_100ns=\d+ operation=(\d+) flags=\d+ requestor=(\d+) created_100ns=(\d+) (volume=[0-9a-f]{16} file_id=[0-9a-f]{32})$')
            if (!$fields.Success) { throw "Unexpected record in $batchName." }
            [pscustomobject]@{ Sequence=[uint64]$fields.Groups[1].Value; Operation=[int]$fields.Groups[2].Value
                Pid=[uint32]$fields.Groups[3].Value; Created=[uint64]$fields.Groups[4].Value; Token=$fields.Groups[5].Value }
        })
        if ($records.Count -ne [int]$totals.Groups[3].Value) { throw 'The report record count disagrees with the native counters.' }
        foreach ($label in $labels) {
            $source = Join-Path $content $label.Name
            $destination = switch ($mode) {
                'rename' { Join-Path $content ('new-' + $label.Name) }
                'move-out' { Join-Path $outside $label.Name }
                default { $source }
            }
            if ($mode -eq 'delete') {
                if ([IO.File]::Exists($source)) { throw 'The labelled delete did not remove the file.' }
            } else {
                $actual = File-Token $destination
                if ($label.Token -and $actual -ne $label.Token) { throw 'The labelled object changed File ID.' }
                $label.Token = $actual
                if ($mode -in 'rename','move-out' -and [IO.File]::Exists($source)) { throw 'The move left the source path behind.' }
                if ($mode -eq 'truncate' -and (Get-Item -LiteralPath $destination).Length -ne 2) { throw 'The file was not truncated.' }
                if ($mode -eq 'mapped' -and [IO.File]::ReadAllBytes($destination)[0] -ne 127) { throw 'The mapped write did not persist.' }
            }
        }
        $labelTokens = @($labels | ForEach-Object Token)
        if (@($labelTokens | Sort-Object -Unique).Count -ne $labels.Count) { throw 'Labelled File IDs are not distinct.' }
        $result = [ordered]@{
            Batch=$batch; Mode=$mode; Actor=$actor; LogicalOperations=$labels.Count
            Confirmed=0; Wrong=0; Unknown=0; Ambiguous=0; Unobserved=0; Records=$records.Count
            CorrectActorRecords=@($records | Where-Object { $_.Pid -eq $actor.Pid -and $_.Created -eq $actor.Created }).Count
            WrongActorRecords=@($records | Where-Object { $_.Pid -ne 0 -and ($_.Pid -ne $actor.Pid -or $_.Created -ne $actor.Created) }).Count
            UnknownActorRecords=@($records | Where-Object Pid -eq 0).Count
            UnmatchedFileRecords=@($records | Where-Object Token -notin $labelTokens).Count
            Evicted=[uint64]$totals.Groups[5].Value; Dropped=[uint64]$totals.Groups[4].Value; ReaderMissed=[uint64]$totals.Groups[6].Value
        }
        $decisions = @(foreach ($label in $labels) {
            $events = @($records | Where-Object { $_.Token -eq $label.Token -and $_.Operation -eq $expectedOperation[$mode] })
            $category = if ($events.Count -eq 0) { 'Unobserved' }
                elseif ($events.Count -gt 1) { 'Ambiguous' }
                elseif ($events[0].Pid -eq 0) { 'Unknown' }
                elseif ($events[0].Pid -eq $actor.Pid -and $events[0].Created -eq $actor.Created) { 'Confirmed' }
                else { 'Wrong' }
            $result[$category]++
            [pscustomobject]@{ Name=$label.Name; Token=$label.Token; ExpectedOperation=$expectedOperation[$mode]
                Category=$category; Sequences=@($events | ForEach-Object Sequence) }
        })
        foreach ($key in @($total.Keys)) { $total[$key] += $result[$key] }
        $rows.Add([pscustomobject]$result)
        Save "$batchName.json" @{ Summary=$result; Labels=$decisions }
        Trace "$batchName $mode $($result.Confirmed)/$($labels.Count) confirmed"
    }
    if ($total.LogicalOperations -ne 1000 -or $total.LogicalOperations -ne
        ($total.Confirmed + $total.Wrong + $total.Unknown + $total.Ambiguous + $total.Unobserved)) {
        throw 'The run did not classify all 1,000 labelled operations.'
    }
    $reused = @($rows | ForEach-Object Actor | Group-Object Pid | Where-Object Count -gt 1)
    Save 'attribution.json' @{ Totals=$total; Batches=$rows; ReusedPids=$reused.Count }
} finally {
    $null = Invoke-Native 'fltmc.exe' @('unload','FortressAudit')
    if ((Invoke-Native 'fltmc.exe' @('filters')) -match '^\s*FortressAudit\s') { throw 'FortressAudit remains loaded.' }
    Trace 'Unloaded and absence verified'
}
[pscustomobject]@{ Guest=$env:COMPUTERNAME; Status='Completed'; FilterUnloaded=$true }

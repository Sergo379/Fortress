#Requires -Version 7
param(
    [string] $BinaryDirectory = (Join-Path $PSScriptRoot '../target/release'),
    [ValidateRange(1,300)] [int] $IdleSeconds = 60
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'New-FortressRunDirectory.ps1')
$binary = (Resolve-Path -LiteralPath $BinaryDirectory).Path
$root = Get-Item -LiteralPath (New-FortressRunDirectory -Parent (Join-Path $PSScriptRoot '../.fortress-test') -Purpose 'benchmark-stage4')
$id = $root.Name
$source = New-Item -ItemType Directory -Path (Join-Path $root.FullName 'source')
$target = New-Item -ItemType Directory -Path (Join-Path $root.FullName 'target')
$small = New-Item -ItemType Directory -Path (Join-Path $source.FullName 'small')
$endpoint = "recovery-$id"
$cli = Join-Path $binary 'fortress-cli.exe'
$logical = [Environment]::ProcessorCount
$volume = [IO.Path]::GetPathRoot($root.FullName).TrimEnd('\')
$service = $null
$script:lastRestore = $null

function Rpc([string[]] $Arguments) {
    $result = & $cli --endpoint $endpoint --json @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Fortress request failed: $Arguments" }
    ($result | ConvertFrom-Json).data
}

function Wait-Job([string] $Id, [bool] $Recovery) {
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    do {
        $job = if ($Recovery) { (Rpc @('restore','status',$Id,'--limit','1')).job } else { Rpc @('backup','job',$Id) }
        if ($job.state -notin @('pending','running','preparing','in_progress','verifying')) {
            if ($job.state -notin @('completed','unchanged')) { throw "Unexpected job result: $($job | ConvertTo-Json -Compress)" }
            return $job
        }
        Start-Sleep -Milliseconds 20
    } while ($deadline.Elapsed.TotalSeconds -lt 60)
    throw "Timeout for job $Id"
}

function Restore([string] $Snapshot, [string] $Into, [string[]] $Selection, [long] $Rate = 0) {
    $arguments = @('restore','plan','--snapshot',$Snapshot,'--to-directory',$targetId,'--into',$Into,
        '--conflict','skip','--bytes-per-second',"$Rate")
    foreach ($item in $Selection) { $arguments += @('--path',$item) }
    $plan = Rpc $arguments
    (Rpc @('restore','start',$plan.job.id)).job
}

function Measure-Phase([string] $Name, [scriptblock] $Work) {
    $service.Refresh()
    $cpu = $service.TotalProcessorTime.TotalSeconds
    $before = Get-CimInstance Win32_Process -Filter "ProcessId=$($service.Id)"
    $disk = Get-CimInstance Win32_PerfRawData_PerfDisk_LogicalDisk -Filter "Name='$volume'"
    $script:lastRestore = $null
    $timer = [Diagnostics.Stopwatch]::StartNew()
    & $Work
    $timer.Stop()
    $service.Refresh()
    $cpu = $service.TotalProcessorTime.TotalSeconds - $cpu
    $after = Get-CimInstance Win32_Process -Filter "ProcessId=$($service.Id)"
    $diskAfter = Get-CimInstance Win32_PerfRawData_PerfDisk_LogicalDisk -Filter "Name='$volume'"
    $elapsed = $timer.Elapsed.TotalSeconds
    [ordered]@{
        phase=$Name; seconds=[math]::Round($elapsed,3); cpu=[math]::Round(100*$cpu/($elapsed*$logical),4)
        ws_mib=[math]::Round($service.WorkingSet64/1MB,2); peak_ws_mib=[math]::Round($service.PeakWorkingSet64/1MB,2)
        private_mib=[math]::Round($service.PrivateMemorySize64/1MB,2)
        process_read=$after.ReadTransferCount-$before.ReadTransferCount
        process_write=$after.WriteTransferCount-$before.WriteTransferCount
        volume_read=$diskAfter.DiskReadBytesPersec-$disk.DiskReadBytesPersec
        volume_write=$diskAfter.DiskWriteBytesPersec-$disk.DiskWriteBytesPersec
        errors=if ($script:lastRestore) { $script:lastRestore.errors } else { 0 }
        recovered_files=if ($script:lastRestore) { $script:lastRestore.restored_files } else { 0 }
        recovered_bytes=if ($script:lastRestore) { $script:lastRestore.published_bytes } else { 0 }
        throughput_mib=if ($script:lastRestore) { [math]::Round($script:lastRestore.published_bytes/1MB/$elapsed,2) } else { $null }
    }
}

try {
    $block = [byte[]]::new(1MB)
    for ($offset = 0; $offset -lt $block.Length; $offset++) { $block[$offset] = 91 }
    $file = [IO.File]::Create((Join-Path $source.FullName 'large.bin'))
    try { for ($i=0; $i -lt 64; $i++) { $file.Write($block) } } finally { $file.Dispose() }
    foreach ($index in 1..400) {
        [IO.File]::WriteAllText((Join-Path $small.FullName "fixture-$index.txt"),"stage-four fixture $index")
    }
    $historyPath = Join-Path $source.FullName 'history.txt'
    [IO.File]::WriteAllText($historyPath,'start')
    $config = [Diagnostics.ProcessStartInfo]::new((Join-Path $binary 'fortress-service.exe'))
    $config.UseShellExecute = $false
    $config.CreateNoWindow = $true
    $config.RedirectStandardInput = $true
    $config.RedirectStandardOutput = $true
    $config.RedirectStandardError = $true
    foreach ($argument in @('run','--state-dir',(Join-Path $root.FullName 'state'),'--endpoint',$endpoint,
        '--owner-control','--stop-on-eof')) { $config.ArgumentList.Add($argument) }
    $service = [Diagnostics.Process]::Start($config)
    $readiness = $service.StandardOutput.ReadLineAsync()
    if (!$readiness.Wait([TimeSpan]::FromSeconds(10)) -or $readiness.Result -ne 'service_state=running') {
        throw 'The service did not start.'
    }
    $profile = Join-Path $root.FullName 'policy.json'
    @{ mode='manual'; verify_interval_seconds=0 } | ConvertTo-Json | Set-Content -LiteralPath $profile -Encoding utf8
    $null = Rpc @('backup','set-policy','global','--file',$profile)
    $sourceId = (Rpc @('directories','add',$source.FullName,'--recursive','--debounce-ms','0')).id
    $targetId = (Rpc @('directories','add',$target.FullName,'--recursive','--debounce-ms','0')).id
    foreach ($directory in @($sourceId,$targetId)) {
        $initial = $null
        $deadline = [Diagnostics.Stopwatch]::StartNew()
        while (!$initial -and $deadline.Elapsed.TotalSeconds -lt 30) {
            $initial = (Rpc @('backup','jobs')).items | Where-Object { $_.directory -eq $directory } | Select-Object -First 1
            if (!$initial) { Start-Sleep -Milliseconds 30 }
        }
        if (!$initial) { throw 'No initial backup job.' }
        $null = Wait-Job $initial.id $false
    }
    foreach ($index in 1..32) {
        [IO.File]::WriteAllText($historyPath,"history point $index")
        $null = Wait-Job (Rpc @('backup','create',$sourceId)).job $false
    }
    $snapshot = (Rpc @('snapshots','list','--directory',$sourceId,'--limit','1')).items[0].id
    $historyId = (Rpc @('files','search','--name','history.txt','--limit','1')).items[0].file_id
    $phases = @()
    $phases += Measure-Phase 'idle' { Start-Sleep -Seconds $IdleSeconds }
    $phases += Measure-Phase 'snapshot_list_33' {
        foreach ($offset in 0,10,20,30) { $null = Rpc @('snapshots','list','--directory',$sourceId,'--limit','10','--offset',"$offset") }
    }
    $phases += Measure-Phase 'browse_400' {
        foreach ($offset in 0,100,200,300) { $null = Rpc @('snapshots','browse',$snapshot,'--parent','small','--limit','100','--offset',"$offset") }
    }
    $phases += Measure-Phase 'historical_search' {
        $null = Rpc @('files','search','--contains','fixture-','--directory',$sourceId,'--limit','100')
    }
    $phases += Measure-Phase 'file_versions' {
        $null = Rpc @('files','versions',$historyId,'--limit','50')
    }
    $phases += Measure-Phase 'small_file' {
        $script:lastRestore = Wait-Job (Restore $snapshot 'one' @('history.txt')) $true
    }
    $phases += Measure-Phase 'large_64_mib' {
        $script:lastRestore = Wait-Job (Restore $snapshot 'large' @('large.bin')) $true
    }
    $phases += Measure-Phase 'small_400_files' {
        $script:lastRestore = Wait-Job (Restore $snapshot 'many' @('small')) $true
    }
    $phases += Measure-Phase 'whole_directory' {
        $script:lastRestore = Wait-Job (Restore $snapshot 'whole' @()) $true
    }
    $sourceCreatedBefore = (Rpc @('directories','show',$sourceId)).counters.created
    $events = @()
    $phases += Measure-Phase 'backup_during_throttled_recovery' {
        $job = Restore $snapshot 'concurrent' @('large.bin') (32MB)
        $delay = [Diagnostics.Stopwatch]::StartNew()
        [IO.File]::WriteAllText((Join-Path $source.FullName 'event.txt'),'concurrent user activity')
        do {
            if ($delay.Elapsed.TotalSeconds -gt 5) { throw 'Filesystem event was not observed.' }
            $events = (Rpc @('directories','show',$sourceId)).counters
        } while ($events.created -le $sourceCreatedBefore)
        $script:event_delay_ms = [math]::Round($delay.Elapsed.TotalMilliseconds,2)
        $null = Wait-Job (Rpc @('backup','create',$sourceId)).job $false
        $script:restore_during_backup = (Rpc @('restore','status',$job,'--limit','1')).job.state
        $script:lastRestore = Wait-Job $job $true
    }
    $expected = (Get-FileHash -LiteralPath (Join-Path $source.FullName 'large.bin')).Hash
    $actual = (Get-FileHash -LiteralPath (Join-Path $target.FullName 'whole/large.bin')).Hash
    if ($actual -ne $expected) { throw 'Independent SHA-256 comparison failed.' }
    $service.StandardInput.Close()
    if (!$service.WaitForExit(10000) -or $service.ExitCode -ne 0) { throw 'The service did not stop cleanly.' }
    [ordered]@{ logical_processors=$logical; idle_seconds=$IdleSeconds; event_delay_upper_ms=$script:event_delay_ms;
        recovery_state_when_backup_finished=$script:restore_during_backup; sha256_equal=$true; samples=$phases } | ConvertTo-Json -Depth 6
} finally {
    if ($null -ne $service) {
        if (!$service.HasExited) {
            $service.StandardInput.Close()
            if (!$service.WaitForExit(3000)) { Stop-Process -InputObject $service; $service.WaitForExit() }
        }
        $service.Dispose()
    }
}

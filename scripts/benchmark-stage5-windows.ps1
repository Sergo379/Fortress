#Requires -Version 7
param(
    [string] $BinaryDirectory = (Join-Path $PSScriptRoot '../target/release'),
    [ValidateRange(1,300)][int] $IdleSeconds = 60
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'New-FortressRunDirectory.ps1')
$binary = (Resolve-Path -LiteralPath $BinaryDirectory).Path
$root = Get-Item -LiteralPath (New-FortressRunDirectory -Parent (Join-Path $PSScriptRoot '../.fortress-test') -Purpose 'benchmark-stage5')
$id = $root.Name
$endpoint = "risk-$id"
$cli = Join-Path $binary 'fortress-cli.exe'
$logical = [Environment]::ProcessorCount
$volume = [IO.Path]::GetPathRoot($root.FullName).TrimEnd('\')
$service = $null
$script:tracking = $false
$script:phaseClock = $null
$script:observed = $null
$script:lastRisk = $null

function Read-Cpu {
    if (!$script:tracking) { return }
    $elapsed = $script:phaseClock.Elapsed.TotalSeconds
    if (($elapsed - $script:lastSampleTime) -lt 0.05) { return }
    $service.Refresh()
    $cpu = $service.TotalProcessorTime.TotalSeconds
    $percent = 100 * ($cpu - $script:lastSampleCpu) / (($elapsed - $script:lastSampleTime) * $logical)
    $script:peak = [math]::Max($script:peak,$percent)
    $script:lastSampleCpu = $cpu
    $script:lastSampleTime = $elapsed
}

function Rpc([string[]] $Arguments) {
    $result = & $cli --endpoint $endpoint --json @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Fortress request failed: $Arguments" }
    Read-Cpu
    ($result | ConvertFrom-Json).data
}

function Measure-Phase([string] $Name, [scriptblock] $Work) {
    $beforeRisk = Rpc @('risk','diagnostics')
    $disk0 = Get-CimInstance Win32_PerfRawData_PerfDisk_LogicalDisk -Filter "Name='$volume'"
    $proc0 = Get-CimInstance Win32_Process -Filter "ProcessId=$($service.Id)"
    $service.Refresh()
    $cpu0 = $service.TotalProcessorTime.TotalSeconds
    $script:lastSampleCpu = $cpu0
    $script:lastSampleTime = 0
    $script:peak = 0
    $script:observed = $null
    $script:lastRisk = $null
    $script:phaseClock = [Diagnostics.Stopwatch]::StartNew()
    $script:tracking = $true
    & $Work
    Read-Cpu
    $script:phaseClock.Stop()
    $script:tracking = $false
    $service.Refresh()
    $elapsed = $script:phaseClock.Elapsed.TotalSeconds
    $mean = 100 * ($service.TotalProcessorTime.TotalSeconds - $cpu0) / ($elapsed * $logical)
    $proc1 = Get-CimInstance Win32_Process -Filter "ProcessId=$($service.Id)"
    $disk1 = Get-CimInstance Win32_PerfRawData_PerfDisk_LogicalDisk -Filter "Name='$volume'"
    $afterRisk = Rpc @('risk','diagnostics')
    $accepted = $afterRisk.accepted - $beforeRisk.accepted
    [ordered]@{
        phase=$Name; seconds=[math]::Round($elapsed,3); mean_cpu=[math]::Round($mean,4)
        peak_sampled_cpu=[math]::Round([math]::Max($script:peak,$mean),4)
        ws_mib=[math]::Round($service.WorkingSet64/1MB,2); peak_ws_mib=[math]::Round($service.PeakWorkingSet64/1MB,2)
        private_mib=[math]::Round($service.PrivateMemorySize64/1MB,2)
        process_read=$proc1.ReadTransferCount-$proc0.ReadTransferCount
        process_write=$proc1.WriteTransferCount-$proc0.WriteTransferCount
        volume_read=$disk1.DiskReadBytesPersec-$disk0.DiskReadBytesPersec
        volume_write=$disk1.DiskWriteBytesPersec-$disk0.DiskWriteBytesPersec
        raw=$afterRisk.raw-$beforeRisk.raw; accepted=$accepted; events_per_second=[math]::Round($accepted/$elapsed,2)
        coalesced=$afterRisk.coalesced-$beforeRisk.coalesced
        lost=$afterRisk.risk_queue_lost-$beforeRisk.risk_queue_lost
        gap_signals=$afterRisk.gap_signals-$beforeRisk.gap_signals
        content_bytes=$afterRisk.content_bytes-$beforeRisk.content_bytes
        evaluations=$afterRisk.evaluations-$beforeRisk.evaluations
        ring_bytes=$afterRisk.ring_bytes; max_queue_ms=$afterRisk.maximum_queue_ms
        max_evaluation_us=$afterRisk.maximum_evaluation_us; max_registration_us=$afterRisk.maximum_registration_us
        assessment_observed_ms=$script:observed
        final_score=if ($script:lastRisk) { $script:lastRisk.assessment.score } else { $null }
        final_incident=if ($script:lastRisk) { $script:lastRisk.incident } else { $null }
        persistence_errors=$afterRisk.persistence_errors-$beforeRisk.persistence_errors
    }
}

function Wait-Backup([string] $Job) {
    $watch=[Diagnostics.Stopwatch]::StartNew()
    do {
        $status=Rpc @('backup','job',$Job)
        if ($status.state -in @('completed','unchanged','partial')) { return $status }
        if ($status.state -in @('failed','interrupted')) { throw "Backup ended in $($status.state): $($status.message)" }
        Start-Sleep -Milliseconds 25
    } while ($watch.Elapsed.TotalSeconds -lt 30)
    throw 'Backup deadline exceeded.'
}

function Add-Watched([string] $Path) {
    $directory=(Rpc @('directories','add',$Path,'--recursive')).id
    $watch=[Diagnostics.Stopwatch]::StartNew()
    do {
        $job=(Rpc @('backup','jobs','--limit','20')).items | Where-Object { $_.directory -eq $directory } | Select-Object -First 1
        if ($job) { $null=Wait-Backup $job.id; return $directory }
        Start-Sleep -Milliseconds 25
    } while ($watch.Elapsed.TotalSeconds -lt 20)
    throw 'Initial backup deadline exceeded.'
}

function Wait-Risk([string] $Directory, [bool] $Content) {
    do {
        Start-Sleep -Milliseconds 25
        $state=Rpc @('risk','directory',$Directory)
        if ($state.assessment.score -ge 22 -and !$script:observed) {
            $script:observed=[math]::Round($script:phaseClock.Elapsed.TotalMilliseconds,2)
        }
        if ($state.incident -and (!$Content -or $state.content.Count -gt 0)) {
            $script:lastRisk=$state
            return
        }
    } while ($script:phaseClock.Elapsed.TotalSeconds -lt 12)
    throw "Risk test did not complete: $($state | ConvertTo-Json -Depth 8 -Compress)"
}

try {
    $config=[Diagnostics.ProcessStartInfo]::new((Join-Path $binary 'fortress-service.exe'))
    $config.UseShellExecute=$false
    $config.CreateNoWindow=$true
    $config.RedirectStandardInput=$true
    $config.RedirectStandardOutput=$true
    $config.RedirectStandardError=$true
    foreach ($argument in @('run','--state-dir',(Join-Path $root.FullName 'state'),'--endpoint',$endpoint,'--owner-control','--stop-on-eof')) {
        $config.ArgumentList.Add($argument)
    }
    $service=[Diagnostics.Process]::Start($config)
    $ready=$service.StandardOutput.ReadLineAsync()
    if (!$ready.Wait([TimeSpan]::FromSeconds(10)) -or $ready.Result -ne 'service_state=running') { throw 'Service did not start.' }
    $phases=@()
    $phases+=Measure-Phase 'idle_empty' { Start-Sleep -Seconds $IdleSeconds }
    $policyPath=Join-Path $root.FullName 'policy.json'
    @{mode='manual';verify_interval_seconds=0} | ConvertTo-Json | Set-Content -LiteralPath $policyPath -Encoding utf8
    $null=Rpc @('backup','set-policy','global','--file',$policyPath)
    $docs=New-Item -ItemType Directory -Path (Join-Path $root.FullName 'docs-fixture')
    $project=New-Item -ItemType Directory -Path (Join-Path $root.FullName 'workspace-fixture')
    $document=Join-Path $docs.FullName 'notes-test.txt'
    [IO.File]::WriteAllText($document,'synthetic normal document')
    $docsId=Add-Watched $docs.FullName
    $null=Add-Watched $project.FullName
    $phases+=Measure-Phase 'idle_two_roots' { Start-Sleep -Seconds $IdleSeconds }
    $phases+=Measure-Phase 'ordinary_edit' {
        for ($index=0; $index -lt 90; $index++) {
            [IO.File]::WriteAllText($document,"edited synthetic note $index")
            Read-Cpu
            Start-Sleep -Milliseconds 12
        }
        $script:lastRisk=Rpc @('risk','directory',$docsId)
    }
    $archiveInput=New-Item -ItemType Directory -Path (Join-Path $root.FullName 'archive-fixture')
    for ($index=0; $index -lt 180; $index++) {
        [IO.File]::WriteAllText((Join-Path $archiveInput.FullName "legit-$index.txt"),"generated benign archive fixture")
    }
    $archive=Join-Path $root.FullName 'fixtures.zip'
    [IO.Compression.ZipFile]::CreateFromDirectory($archiveInput.FullName,$archive)
    $phases+=Measure-Phase 'legitimate_archive_extract' {
        [IO.Compression.ZipFile]::ExtractToDirectory($archive,(Join-Path $project.FullName 'extracted'))
        Read-Cpu
        Start-Sleep -Milliseconds 550
    }
    $prefix=[byte[]]@(137,80,78,71,13,10,26,10,0,0,0,13,73,72,68,82,0,0,0,1,0,0,0,1)
    $changed=[byte[]]::new(320)
    for ($offset = 0; $offset -lt $changed.Length; $offset++) { $changed[$offset] = 91 }
    foreach ($analysis in @('fast','context','full')) {
        $safe=New-Item -ItemType Directory -Path (Join-Path $root.FullName "files-$analysis")
        for ($index=1; $index -le 38; $index++) {
            [IO.File]::WriteAllBytes((Join-Path $safe.FullName "risk-fixture-$index.png"),$prefix)
        }
        $directory=Add-Watched $safe.FullName
        @{
            analysis=$analysis;mode='active';thresholds=@(22,42,80);content_score=22
        } | ConvertTo-Json | Set-Content -LiteralPath $policyPath -Encoding utf8
        $version=(Rpc @('policies','update',$directory,'--file',$policyPath)).version
        $activation=[Diagnostics.Stopwatch]::StartNew()
        do {
            if ($activation.Elapsed.TotalSeconds -gt 6) { throw 'Risk policy was not loaded for the fixture.' }
            Start-Sleep -Milliseconds 30
            $state=Rpc @('risk','directory',$directory)
        } while ($state.assessment.policy_version -ne $version)
        $phases+=Measure-Phase "fixture_$analysis" {
            for ($index=1; $index -le 32; $index++) {
                [IO.File]::WriteAllBytes((Join-Path $safe.FullName "risk-fixture-$index.png"),$changed)
                Read-Cpu
                Start-Sleep -Milliseconds 6
            }
            $backupJob=if ($analysis -eq 'full') { (Rpc @('backup','create',$directory)).job } else { $null }
            Wait-Risk $directory ($analysis -eq 'full')
            if ($backupJob) { $null=Wait-Backup $backupJob }
        }
    }
    $phases+=Measure-Phase 'incident_lists_and_evidence' {
        for ($index=0; $index -lt 25; $index++) {
            $items=(Rpc @('incidents','list','--limit','50')).items
            if ($items.Count -gt 0) {
                $null=Rpc @('incidents','info',$items[0].id)
                $null=Rpc @('incidents','history',$items[0].id,'--limit','10')
            }
        }
    }
    $diagnostics=Rpc @('risk','diagnostics')
    $service.StandardInput.Close()
    if (!$service.WaitForExit(10000) -or $service.ExitCode -ne 0) { throw 'Service did not stop cleanly.' }
    [ordered]@{logical_processors=$logical;idle_seconds=$IdleSeconds;phases=$phases;diagnostics=$diagnostics} | ConvertTo-Json -Depth 7
} finally {
    if ($null -ne $service) {
        if (!$service.HasExited) {
            $service.StandardInput.Close()
            if (!$service.WaitForExit(3000)) { Stop-Process -InputObject $service; $service.WaitForExit() }
        }
        $service.Dispose()
    }
}

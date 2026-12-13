#Requires -Version 7
param(
    [string] $BinaryDirectory = (Join-Path $PSScriptRoot '../target/release'),
    [ValidateRange(1, 300)] [int] $IdleSeconds = 60
)

$ErrorActionPreference = 'Stop'
$binary = (Resolve-Path -LiteralPath $BinaryDirectory).Path
$root = Join-Path $PSScriptRoot '../.fortress-test'
$null = New-Item -ItemType Directory -Path $root -Force
$id = [guid]::NewGuid().ToString('N')
$run = New-Item -ItemType Directory -Path (Join-Path $root "benchmark-stage3-$id")
$watch = New-Item -ItemType Directory -Path (Join-Path $run.FullName 'watch')
$endpoint = "storage-$id"
$cli = Join-Path $binary 'fortress-cli.exe'
$state = Join-Path $run.FullName 'state'
$policyPath = Join-Path $run.FullName 'policy.json'
$logical = [Environment]::ProcessorCount
$volume = [IO.Path]::GetPathRoot($run.FullName).TrimEnd('\')
$service = $null
$script:job = $null

function Invoke-Fortress([string[]] $Arguments) {
    $result = & $cli --endpoint $endpoint --json @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Fortress command failed: $Arguments" }
    ($result | ConvertFrom-Json).data
}

function Measure-Phase([string] $Name, [scriptblock] $Work, [long] $ChangedBytes = 0) {
    $service.Refresh()
    $initialCpu = $service.TotalProcessorTime.TotalSeconds
    $before = Get-CimInstance Win32_Process -Filter "ProcessId=$($service.Id)"
    $diskBefore = Get-CimInstance Win32_PerfRawData_PerfDisk_LogicalDisk -Filter "Name='$volume'"
    $script:job = $null
    $timer = [Diagnostics.Stopwatch]::StartNew()
    & $Work
    $timer.Stop()
    $service.Refresh()
    $after = Get-CimInstance Win32_Process -Filter "ProcessId=$($service.Id)"
    $diskAfter = Get-CimInstance Win32_PerfRawData_PerfDisk_LogicalDisk -Filter "Name='$volume'"
    $cpu = $service.TotalProcessorTime.TotalSeconds - $initialCpu
    $diagnostics = Invoke-Fortress @('storage','status')
    $elapsed = $timer.Elapsed.TotalSeconds
    [ordered] @{
        phase = $Name
        seconds = [math]::Round($elapsed, 3)
        total_cpu_percent = [math]::Round(100 * $cpu / ($elapsed * $logical), 4)
        working_set_mib = [math]::Round($service.WorkingSet64 / 1MB, 2)
        peak_working_set_mib = [math]::Round($service.PeakWorkingSet64 / 1MB, 2)
        private_mib = [math]::Round($service.PrivateMemorySize64 / 1MB, 2)
        process_read_bytes = $after.ReadTransferCount - $before.ReadTransferCount
        process_write_bytes = $after.WriteTransferCount - $before.WriteTransferCount
        process_other_bytes = $after.OtherTransferCount - $before.OtherTransferCount
        volume_read_bytes = $diskAfter.DiskReadBytesPersec - $diskBefore.DiskReadBytesPersec
        volume_write_bytes = $diskAfter.DiskWriteBytesPersec - $diskBefore.DiskWriteBytesPersec
        input_changed_bytes = $ChangedBytes
        input_mib_per_second = if ($ChangedBytes -gt 0) { [math]::Round($ChangedBytes / 1MB / $elapsed, 2) } else { $null }
        job_state = if ($script:job) { $script:job.state } else { $null }
        storage = $diagnostics
    }
}

function Wait-Job([string] $JobId) {
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    do {
        $jobInfo = Invoke-Fortress @('backup','job',$JobId)
        if ($jobInfo.state -notin @('pending','running')) {
            if ($jobInfo.state -notin @('completed','unchanged')) {
                throw "Backup job finished as $($jobInfo.state): $($jobInfo.message)"
            }
            $script:job = $jobInfo
            return
        }
        Start-Sleep -Milliseconds 30
    } while ($deadline.Elapsed.TotalSeconds -lt 40)
    throw 'The backup job exceeded its test deadline.'
}

function Wait-Initial([string] $DirectoryId) {
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    do {
        $jobs = Invoke-Fortress @('backup','jobs','--limit','10')
        $initial = $jobs.items | Where-Object { $_.directory -eq $DirectoryId -and $_.kind -eq 'initial' } | Select-Object -First 1
        if ($initial) {
            Wait-Job $initial.id
            return
        }
        Start-Sleep -Milliseconds 30
    } while ($deadline.Elapsed.TotalSeconds -lt 15)
    throw 'The initial job did not start.'
}

function Write-Pattern([string] $Path, [int] $MiB, [byte] $Value) {
    $block = [byte[]]::new(64KB)
    for ($offset = 0; $offset -lt $block.Length; $offset++) { $block[$offset] = $Value }
    $stream = [IO.File]::Create($Path)
    try {
        for ($index = 0; $index -lt ($MiB * 16); $index++) {
            $stream.Write($block,0,$block.Length)
        }
    } finally { $stream.Dispose() }
}

function Set-Policy([int] $Compression, [int] $Keep) {
    $settings = @{ mode='manual'; compression_level=$Compression; keep_minimum=1;
        keep_maximum=$Keep; verify_interval_seconds=0 }
    $settings | ConvertTo-Json | Set-Content -LiteralPath $policyPath -Encoding utf8
    $null = Invoke-Fortress @('backup','set-policy','global','--file',$policyPath)
}

try {
    $config = [Diagnostics.ProcessStartInfo]::new((Join-Path $binary 'fortress-service.exe'))
    $config.UseShellExecute = $false
    $config.CreateNoWindow = $true
    $config.RedirectStandardInput = $true
    $config.RedirectStandardOutput = $true
    $config.RedirectStandardError = $true
    foreach ($argument in @('run','--state-dir',$state,'--endpoint',$endpoint,'--owner-control','--stop-on-eof')) {
        $config.ArgumentList.Add($argument)
    }
    $service = [Diagnostics.Process]::Start($config)
    $startup = $service.StandardOutput.ReadLineAsync()
    if (!$startup.Wait([TimeSpan]::FromSeconds(10)) -or $startup.Result -ne 'service_state=running') {
        throw 'Console service did not reach running state.'
    }
    Set-Policy 1 90
    $phases = @()
    $phases += Measure-Phase 'idle_empty' { Start-Sleep -Seconds $IdleSeconds }

    Write-Pattern (Join-Path $watch.FullName 'initial.bin') 8 42
    $script:directory = $null
    $phases += Measure-Phase 'initial_8_mib' {
        $script:directory = (Invoke-Fortress @('directories','add',$watch.FullName,'--recursive')).id
        Wait-Initial $script:directory
    } 8MB
    $phases += Measure-Phase 'idle_after_initial' { Start-Sleep -Seconds $IdleSeconds }

    [IO.File]::WriteAllText((Join-Path $watch.FullName 'increment.txt'),'Fortress')
    $phases += Measure-Phase 'incremental' { Wait-Job (Invoke-Fortress @('backup','create',$directory)).job } 8

    Write-Pattern (Join-Path $watch.FullName 'large.bin') 64 55
    $phases += Measure-Phase 'large_compressed_64_mib' {
        Wait-Job (Invoke-Fortress @('backup','create',$directory)).job
    } 64MB

    $small = New-Item -ItemType Directory -Path (Join-Path $watch.FullName 'small')
    for ($index=1; $index -le 400; $index++) {
        $smallFile = Join-Path $small.FullName "$index.txt"
        [IO.File]::WriteAllText($smallFile, ('{0:00000000}' -f $index))
    }
    $phases += Measure-Phase 'small_400_files' {
        Wait-Job (Invoke-Fortress @('backup','create',$directory)).job
    } 3200

    Copy-Item -LiteralPath (Join-Path $watch.FullName 'initial.bin') -Destination (Join-Path $watch.FullName 'identical.bin')
    $phases += Measure-Phase 'dedup_identical_8_mib' {
        Wait-Job (Invoke-Fortress @('backup','create',$directory)).job
    } 8MB

    Set-Policy 0 90
    Write-Pattern (Join-Path $watch.FullName 'encryption-only.bin') 16 77
    $phases += Measure-Phase 'encryption_without_compression_16_mib' {
        Wait-Job (Invoke-Fortress @('backup','create',$directory)).job
    } 16MB

    $phases += Measure-Phase 'full_integrity_check' {
        Wait-Job (Invoke-Fortress @('storage','verify')).job
    }

    [IO.File]::WriteAllText((Join-Path $watch.FullName 'increment.txt'),'Changed to leave an old unreferenced object')
    Wait-Job (Invoke-Fortress @('backup','create',$directory)).job
    Set-Policy 0 1
    $preview = Invoke-Fortress @('storage','prune','--dry-run')
    $phases += Measure-Phase 'cleanup' {
        Wait-Job (Invoke-Fortress @('storage','prune','--apply')).job
    }
    $vaultDisk = (Get-ChildItem -LiteralPath (Join-Path $state 'storage') -Recurse -File | Measure-Object -Property Length -Sum).Sum
    $service.StandardInput.Close()
    if (!$service.WaitForExit(10000) -or $service.ExitCode -ne 0) {
        throw 'The service did not stop cleanly.'
    }
    [ordered] @{
        logical_processors = $logical; filesystem = [IO.DriveInfo]::new($volume).DriveFormat
        idle_seconds_requested = $IdleSeconds; samples = $phases; prune_preview = $preview
        vault_file_bytes_before_shutdown = $vaultDisk
    } | ConvertTo-Json -Depth 8
} finally {
    if ($null -ne $service) {
        if (!$service.HasExited) {
            $service.StandardInput.Close()
            if (!$service.WaitForExit(3000)) { Stop-Process -InputObject $service; $service.WaitForExit() }
        }
        $service.Dispose()
    }
}

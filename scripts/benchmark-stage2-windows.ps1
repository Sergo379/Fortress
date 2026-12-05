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
$run = New-Item -ItemType Directory -Path (Join-Path $root "benchmark-stage2-$id")
$endpoint = "bench-$id"
$cli = Join-Path $binary 'fortress-cli.exe'
$service = $null
$gui = $null
$oldEndpoint = $env:FORTRESS_ENDPOINT
$logical = [Environment]::ProcessorCount
$volume = [IO.Path]::GetPathRoot($run.FullName).TrimEnd('\')

function Invoke-Fortress([string[]] $Arguments) {
    $output = & $cli --endpoint $endpoint --json @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Fortress command failed: $Arguments" }
    ($output | ConvertFrom-Json).data
}

function Wait-Until([scriptblock] $Condition) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (& $Condition) { return }
        Start-Sleep -Milliseconds 50
    } while ($timer.Elapsed.TotalSeconds -lt 15)
    throw 'Fortress did not reach the expected state within 15 seconds.'
}

function Read-Counters {
    $service.Refresh()
    if ($service.HasExited) { throw "Service exited with code $($service.ExitCode)." }
    $processIo = Get-CimInstance Win32_Process -Filter "ProcessId=$($service.Id)"
    $disk = Get-CimInstance Win32_PerfRawData_PerfDisk_LogicalDisk -Filter "Name='$volume'"
    [ordered] @{
        cpu = $service.TotalProcessorTime.TotalSeconds
        ws = $service.WorkingSet64
        private = $service.PrivateMemorySize64
        read = $processIo.ReadTransferCount
        write = $processIo.WriteTransferCount
        other = $processIo.OtherTransferCount
        diskRead = $disk.DiskReadBytesPersec
        diskWrite = $disk.DiskWriteBytesPersec
    }
}

function Measure-Phase([string] $Name, [scriptblock] $Work) {
    $before = Read-Counters
    $timer = [Diagnostics.Stopwatch]::StartNew()
    & $Work
    $after = Read-Counters
    $elapsed = $timer.Elapsed.TotalSeconds
    $cpu = $after.cpu - $before.cpu
    [ordered] @{
        phase = $Name
        seconds = [math]::Round($elapsed, 3)
        cpu_seconds = [math]::Round($cpu, 4)
        total_cpu_percent = [math]::Round(100 * $cpu / ($elapsed * $logical), 4)
        working_set_mib = [math]::Round($after.ws / 1MB, 2)
        private_mib = [math]::Round($after.private / 1MB, 2)
        process_read_bytes = $after.read - $before.read
        process_write_bytes = $after.write - $before.write
        process_other_bytes = $after.other - $before.other
        volume_read_bytes = $after.diskRead - $before.diskRead
        volume_write_bytes = $after.diskWrite - $before.diskWrite
    }
}

try {
    $config = [Diagnostics.ProcessStartInfo]::new((Join-Path $binary 'fortress-service.exe'))
    $config.UseShellExecute = $false
    $config.CreateNoWindow = $true
    $config.RedirectStandardInput = $true
    $config.RedirectStandardOutput = $true
    $config.RedirectStandardError = $true
    foreach ($argument in @('run', '--state-dir', (Join-Path $run.FullName 'state'), '--endpoint',
            $endpoint, '--owner-control', '--stop-on-eof')) {
        $config.ArgumentList.Add($argument)
    }
    $service = [Diagnostics.Process]::Start($config)
    $initial = $service.StandardOutput.ReadLineAsync()
    if (!$initial.Wait([TimeSpan]::FromSeconds(10)) -or $initial.Result -ne 'service_state=running') {
        throw 'Console service did not reach its running state.'
    }
    $phases = @()
    $phases += Measure-Phase 'idle_empty' { Start-Sleep -Seconds $IdleSeconds }

    $directories = @()
    foreach ($number in 1..3) {
        $directory = New-Item -ItemType Directory -Path (Join-Path $run.FullName "watch-$number")
        $entry = Invoke-Fortress @('directories', 'add', $directory.FullName, '--recursive')
        $directories += [pscustomobject] @{ path = $directory.FullName; id = $entry.id }
    }
    Wait-Until { (Invoke-Fortress @('status')).active_count -eq 3 }
    $phases += Measure-Phase 'idle_three_directories' { Start-Sleep -Seconds $IdleSeconds }

    $phases += Measure-Phase 'normal_50_files_200_operations' {
        foreach ($index in 1..50) {
            $directory = $directories[$index % 3].path
            $name = Join-Path $directory "normal-$index.txt"
            $renamed = Join-Path $directory "normal-$index-renamed.txt"
            [IO.File]::WriteAllText($name, 'Fortress')
            [IO.File]::AppendAllText($name, ' stage 2')
            [IO.File]::Move($name, $renamed)
            [IO.File]::Delete($renamed)
            Start-Sleep -Milliseconds 100
        }
        Start-Sleep -Milliseconds 600
    }
    $phases += Measure-Phase 'burst_1500_files_3000_operations' {
        foreach ($index in 1..1500) {
            $directory = $directories[$index % 3].path
            $name = Join-Path $directory "burst-$index.txt"
            [IO.File]::WriteAllText($name, 'Fortress stage 2')
            [IO.File]::Delete($name)
        }
        Start-Sleep -Seconds 2
    }
    Wait-Until { (Invoke-Fortress @('status')).active_count -eq 3 }
    $phases += Measure-Phase 'ipc_40_short_connections' {
        foreach ($index in 1..40) { $null = Invoke-Fortress @('status') }
    }
    $env:FORTRESS_ENDPOINT = $endpoint
    $phases += Measure-Phase 'gui_open_5_seconds_close' {
        $script:gui = Start-Process -FilePath (Join-Path $binary 'fortress-gui.exe') -PassThru
        Wait-Until { $gui.Refresh(); $gui.MainWindowHandle -ne 0 -and $gui.MainWindowTitle -eq 'Fortress' }
        Start-Sleep -Seconds 5
        if (!$gui.CloseMainWindow() -or !$gui.WaitForExit(5000) -or $gui.ExitCode -ne 0) {
            throw 'The Fortress window did not close normally.'
        }
        $null = Invoke-Fortress @('status')
    }
    $diagnostics = Invoke-Fortress @('diagnostics')
    $service.StandardInput.Close()
    if (!$service.WaitForExit(10000) -or $service.ExitCode -ne 0) {
        throw 'The service did not stop cleanly.'
    }
    $states = $service.StandardOutput.ReadToEnd().Trim() -split '\r?\n'
    if ($states -notcontains 'service_state=stopping' -or $states -notcontains 'service_state=stopped') {
        throw 'The service did not report stopping and stopped.'
    }
    [ordered] @{
        logical_processors = $logical
        filesystem = [IO.DriveInfo]::new($volume).DriveFormat
        idle_seconds_requested = $IdleSeconds
        samples = $phases
        diagnostics = $diagnostics
        stop_states = $states
    } | ConvertTo-Json -Depth 7
} finally {
    $env:FORTRESS_ENDPOINT = $oldEndpoint
    foreach ($process in @($gui, $service)) {
        if ($null -eq $process) { continue }
        if (!$process.HasExited) {
            if ($process -eq $service) { $service.StandardInput.Close() }
            if (!$process.WaitForExit(1000)) {
                Stop-Process -InputObject $process
                $process.WaitForExit()
            }
        }
        $process.Dispose()
    }
}

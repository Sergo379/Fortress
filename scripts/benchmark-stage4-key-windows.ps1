#Requires -Version 7
param([Parameter(Mandatory)][string] $TestBinary)

$ErrorActionPreference = 'Stop'
$name = 'backup::recovery::tests::profile_key_exports_and_imports'
$binary = (Resolve-Path -LiteralPath $TestBinary).Path
$config = [Diagnostics.ProcessStartInfo]::new($binary)
$config.UseShellExecute = $false
$config.CreateNoWindow = $true
$config.RedirectStandardOutput = $true
$config.RedirectStandardError = $true
foreach ($argument in @('--exact',$name,'--ignored','--nocapture')) {
    $config.ArgumentList.Add($argument)
}
$clock = [Diagnostics.Stopwatch]::StartNew()
$process = [Diagnostics.Process]::Start($config)
$output = $process.StandardOutput.ReadToEndAsync()
$errors = $process.StandardError.ReadToEndAsync()
$baseline = 0L
$peak = 0L
$peakPrivate = 0L
$cpu = 0.0
$read = 0L
$write = 0L
try {
    while (!$process.HasExited) {
        try {
            $process.Refresh()
            $working = $process.WorkingSet64
            if ($clock.Elapsed.TotalMilliseconds -lt 400) { $baseline = [math]::Max($baseline,$working) }
            $peak = [math]::Max($peak,$process.PeakWorkingSet64)
            $peakPrivate = [math]::Max($peakPrivate,$process.PrivateMemorySize64)
            $cpu = $process.TotalProcessorTime.TotalSeconds
            $counts = Get-CimInstance Win32_Process -Filter "ProcessId=$($process.Id)"
            if ($counts) {
                $read = $counts.ReadTransferCount
                $write = $counts.WriteTransferCount
            }
        } catch [System.InvalidOperationException] {
            if (!$process.HasExited) { throw }
        }
        Start-Sleep -Milliseconds 12
    }
    $clock.Stop()
    $text = $output.GetAwaiter().GetResult()
    if ($process.ExitCode -ne 0 -or $text -notmatch 'KEY_PROFILE_EXPORT_MS=([0-9.]+)') {
        throw "Key profile did not finish: $text $($errors.GetAwaiter().GetResult())"
    }
    $export = [double]::Parse($Matches[1],[Globalization.CultureInfo]::InvariantCulture)
    if ($text -notmatch 'KEY_PROFILE_IMPORT_MS=([0-9.]+)') { throw 'Missing import measurement.' }
    $import = [double]::Parse($Matches[1],[Globalization.CultureInfo]::InvariantCulture)
    [ordered]@{
        export_ms=$export; import_ms=$import; baseline_ws_mib=[math]::Round($baseline/1MB,2)
        peak_ws_mib=[math]::Round($peak/1MB,2); private_peak_mib=[math]::Round($peakPrivate/1MB,2)
        delta_ws_mib=[math]::Round(($peak-$baseline)/1MB,2); process_cpu_seconds=[math]::Round($cpu,3)
        process_read_bytes=$read; process_write_bytes=$write
    } | ConvertTo-Json
} finally {
    if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }
    $process.Dispose()
}

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServiceBinary,
    [Parameter(Mandatory)][string]$GuiBinary,
    [ValidateRange(3, 60)][int]$Samples = 11
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'New-FortressRunDirectory.ps1')
$servicePath = (Resolve-Path -LiteralPath $ServiceBinary).Path
$guiPath = (Resolve-Path -LiteralPath $GuiBinary).Path
$scratch = [IO.Path]::GetTempPath()
$root = Get-Item -LiteralPath (New-FortressRunDirectory -Parent $scratch -Purpose 'fortress-benchmark')
$endpoint = $root.Name
$oldEndpoint = $env:FORTRESS_ENDPOINT
$oldSettings = $env:FORTRESS_GUI_SETTINGS
$oldScale = $env:SLINT_SCALE_FACTOR
$service = $null
$gui = $null

function Measure-Processes([string]$Scenario, [int[]]$ProcessIds) {
    $time = [Diagnostics.Stopwatch]::StartNew()
    $samplesById = @{}
    foreach ($processId in $ProcessIds) { $samplesById[$processId] = [Collections.Generic.List[object]]::new() }
    for ($index = 0; $index -lt $Samples; $index++) {
        foreach ($processId in $ProcessIds) {
            $p = Get-Process -Id $processId
            $samplesById[$processId].Add([pscustomobject]@{
                Name = $p.ProcessName
                Time = $time.Elapsed.TotalSeconds
                Cpu = $p.CPU
                WorkingSet = $p.WorkingSet64
                Private = $p.PrivateMemorySize64
                Peak = $p.PeakWorkingSet64
                Threads = $p.Threads.Count
                Handles = $p.HandleCount
            })
        }
        if ($index -lt $Samples - 1) { Start-Sleep -Milliseconds 750 }
    }
    foreach ($processId in $ProcessIds) {
        $series = $samplesById[$processId]
        $first = $series[0]
        $last = $series[$series.Count - 1]
        $elapsed = $last.Time - $first.Time
        [pscustomobject]@{
            Scenario = $Scenario
            Process = $last.Name
            Seconds = [math]::Round($elapsed, 2)
            CpuPercentOfOneLogicalProcessor = [math]::Round(100 * ($last.Cpu - $first.Cpu) / $elapsed, 2)
            WorkingSetMiB = [math]::Round(($series | Measure-Object WorkingSet -Average).Average / 1MB, 2)
            PrivateMiB = [math]::Round(($series | Measure-Object Private -Average).Average / 1MB, 2)
            PeakWorkingSetMiB = [math]::Round($last.Peak / 1MB, 2)
            Threads = $last.Threads
            Handles = $last.Handles
        }
    }
}

try {
    $env:FORTRESS_ENDPOINT = $endpoint
    $env:FORTRESS_GUI_SETTINGS = Join-Path $root.FullName 'gui-settings.json'
    $env:SLINT_SCALE_FACTOR = '1'
    $state = Join-Path $root.FullName 'state'
    $service = Start-Process -FilePath $servicePath -ArgumentList @('run', '--state-dir', ('"' + $state + '"'), '--endpoint', $endpoint, '--owner-control') -WindowStyle Hidden -PassThru
    Start-Sleep -Seconds 1
    $idle = @(Measure-Processes 'service_idle' @($service.Id))
    $startup = [Diagnostics.Stopwatch]::StartNew()
    $gui = Start-Process -FilePath $guiPath -PassThru
    do {
        Start-Sleep -Milliseconds 25
        $gui.Refresh()
    } until ($gui.HasExited -or $gui.MainWindowHandle -ne 0 -or $startup.Elapsed.TotalSeconds -ge 15)
    if ($gui.MainWindowHandle -eq 0) { throw 'Fortress GUI did not open a window within 15 seconds.' }
    $startupMs = $startup.ElapsedMilliseconds
    $running = @(Measure-Processes 'ordinary_gui' @($service.Id, $gui.Id))
    [pscustomobject]@{ GuiStartupMs = $startupMs; Results = $idle + $running } | ConvertTo-Json -Depth 4
} finally {
    foreach ($p in @($gui, $service)) {
        if ($null -ne $p -and !$p.HasExited) { Stop-Process -InputObject $p; $p.WaitForExit() }
    }
    $env:FORTRESS_ENDPOINT = $oldEndpoint
    $env:FORTRESS_GUI_SETTINGS = $oldSettings
    $env:SLINT_SCALE_FACTOR = $oldScale
    $resolvedRoot = (Resolve-Path -LiteralPath $root.FullName).Path
    $resolvedScratch = (Resolve-Path -LiteralPath $scratch).Path.TrimEnd('\')
    if ([IO.Path]::GetDirectoryName($resolvedRoot) -eq $resolvedScratch -and
        [IO.Path]::GetFileName($resolvedRoot) -match '^fortress-benchmark-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $resolvedRoot -Recurse -Force
    }
}

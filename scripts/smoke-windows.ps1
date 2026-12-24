param(
    [string] $BinaryDirectory = (Join-Path $PSScriptRoot '../target/release'),
    [ValidateRange(1, 30)] [int] $SampleSeconds = 5
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'New-FortressRunDirectory.ps1')
$BinaryDirectory = (Resolve-Path -LiteralPath $BinaryDirectory).Path
$testRoot = Join-Path $PSScriptRoot '../.fortress-test'
$run = Get-Item -LiteralPath (New-FortressRunDirectory -Parent $testRoot -Purpose 'windows-smoke')
$watched = New-Item -ItemType Directory -Path (Join-Path $run.FullName 'watch')
$standalone = New-Item -ItemType Directory -Path (Join-Path $run.FullName 'bin')
$log = Join-Path $run.FullName 'service.log'
$stderr = Join-Path $run.FullName 'service-stderr.log'
$service = $null
$gui = $null
$originalPath = $env:Path

function Wait-For([string] $Description, [scriptblock] $Condition) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (& $Condition) { return }
        Start-Sleep -Milliseconds 50
    } while ($timer.Elapsed.TotalSeconds -lt 10)
    throw "Timed out waiting for $Description."
}

function Wait-Code([string] $Code) {
    Wait-For $Code {
        $service.Refresh()
        if ($service.HasExited) {
            throw "Service exited with code $($service.ExitCode). See $stderr."
        }
        Select-String -LiteralPath $log -SimpleMatch "code=$Code" -Quiet
    }
}

function Measure-Idle([Diagnostics.Process] $Process) {
    $Process.Refresh()
    $initialCpu = $Process.TotalProcessorTime.TotalSeconds
    $timer = [Diagnostics.Stopwatch]::StartNew()
    Start-Sleep -Seconds $SampleSeconds
    $Process.Refresh()
    if ($Process.HasExited) { throw "Process $($Process.Id) exited during sampling." }
    $elapsed = $timer.Elapsed.TotalSeconds
    $cpu = $Process.TotalProcessorTime.TotalSeconds - $initialCpu
    [ordered] @{
        seconds = [math]::Round($elapsed, 3)
        process_cpu_seconds = [math]::Round($cpu, 4)
        total_cpu_percent = [math]::Round(100 * $cpu / ($elapsed * [Environment]::ProcessorCount), 4)
        working_set_mib = [math]::Round($Process.WorkingSet64 / 1MB, 2)
        private_mib = [math]::Round($Process.PrivateMemorySize64 / 1MB, 2)
    }
}

try {
    foreach ($name in @('fortress-cli.exe', 'fortress-service.exe', 'fortress-gui.exe')) {
        Copy-Item -LiteralPath (Join-Path $BinaryDirectory $name) -Destination $standalone.FullName
    }
    $env:Path = "$env:WINDIR\System32;$env:WINDIR"
    $cliVersion = & (Join-Path $standalone.FullName 'fortress-cli.exe') --version
    if ($LASTEXITCODE -ne 0) { throw 'CLI version command failed.' }
    $serviceStatus = & (Join-Path $standalone.FullName 'fortress-service.exe') --status
    if ($LASTEXITCODE -ne 0 -or $serviceStatus -notmatch 'code=SERVICE_READY') {
        throw 'Service status command failed.'
    }
    $watchArgument = '--watch "{0}"' -f $watched.FullName
    $service = Start-Process -FilePath (Join-Path $standalone.FullName 'fortress-service.exe') `
        -ArgumentList $watchArgument -WorkingDirectory $standalone.FullName -WindowStyle Hidden `
        -RedirectStandardOutput $log -RedirectStandardError $stderr -PassThru
    Wait-Code 'MONITOR_WATCHING'
    $serviceIdle = Measure-Idle $service

    $oldFile = Join-Path $watched.FullName 'original.txt'
    $newFile = Join-Path $watched.FullName 'renamed.txt'
    [IO.File]::Open($oldFile, [IO.FileMode]::CreateNew).Dispose()
    Wait-Code 'FILE_CREATED'
    Add-Content -LiteralPath $oldFile -Value 'fortress stage 1'
    Wait-Code 'FILE_MODIFIED'
    Move-Item -LiteralPath $oldFile -Destination $newFile
    Wait-Code 'FILE_RENAMED'
    Remove-Item -LiteralPath $newFile
    Wait-Code 'FILE_REMOVED'
    if (Select-String -LiteralPath $log -SimpleMatch 'code=MONITOR_RESCAN_REQUIRED' -Quiet) {
        throw 'Unexpected request to rescan the test directory.'
    }

    $gui = Start-Process -FilePath (Join-Path $standalone.FullName 'fortress-gui.exe') `
        -WorkingDirectory $standalone.FullName -PassThru
    Wait-For 'Fortress window' {
        $gui.Refresh()
        if ($gui.HasExited) { throw "GUI exited with code $($gui.ExitCode)." }
        $gui.MainWindowHandle -ne 0 -and $gui.MainWindowTitle -eq 'Fortress'
    }
    $guiIdle = Measure-Idle $gui
    if (!$gui.CloseMainWindow()) {
        throw 'Windows did not accept the request to close the Fortress window.'
    }
    if (!$gui.WaitForExit(5000)) {
        throw 'The GUI did not exit within five seconds after closing its window.'
    }
    if ($gui.ExitCode -ne 0) {
        throw "The GUI returned exit code $($gui.ExitCode) after closing its window."
    }
    $service.Refresh()
    if ($service.HasExited) { throw 'Service stopped when GUI closed.' }

    [ordered] @{
        cli = $cliVersion
        service_status = $serviceStatus
        notifications = @('FILE_CREATED', 'FILE_MODIFIED', 'FILE_RENAMED', 'FILE_REMOVED')
        gui_title = 'Fortress'
        gui_exit = $gui.ExitCode
        service_survived_gui = !$service.HasExited
        logical_processors = [Environment]::ProcessorCount
        service_idle = $serviceIdle
        gui_idle = $guiIdle
    } | ConvertTo-Json -Depth 3
}
finally {
    $env:Path = $originalPath
    foreach ($process in @($gui, $service)) {
        if ($null -ne $process) {
            if (!$process.HasExited) {
                Stop-Process -InputObject $process
                $process.WaitForExit()
            }
            $process.Dispose()
        }
    }
}

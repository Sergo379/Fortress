#Requires -Version 5.1
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string] $Installer,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string] $Sha256
)

$ErrorActionPreference = 'Stop'
$setup = (Get-Item -LiteralPath $Installer).FullName
if ((Get-FileHash -LiteralPath $setup).Hash -ine $Sha256) { throw 'Installer hash mismatch.' }
$program = Join-Path $env:ProgramFiles 'Fortress'
$data = Join-Path $env:ProgramData 'Fortress'
$startup = Join-Path ([Environment]::GetFolderPath('CommonStartup')) 'Fortress.lnk'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Fortress.lnk'
foreach ($path in @($program, $data, $startup, $shortcut)) {
    if (Test-Path -LiteralPath $path) { throw "Use a clean test installation. Existing path: $path" }
}
if (Get-Service -Name Fortress -ErrorAction SilentlyContinue) { throw 'Fortress is already registered.' }

$run = Join-Path (Split-Path -Parent $PSScriptRoot) ".fortress-test\stage96\scm-$([guid]::NewGuid().ToString('N'))"
$null = New-Item -ItemType Directory -Path $run
$run
@{
    Installer = $setup
    Sha256 = $Sha256
    Expected = 'LocalService, service SID and Auto; launch link; restart after crash; preserve private state on reinstall and removal'
    Started = Get-Date -Format o
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $run 'manifest.json')

function Run-Setup([string] $Path, [string] $Name, [string] $Options) {
    $log = Join-Path $run "$Name.log"
    $argsSetup = '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG="{0}" {1}' -f $log,$Options
    $p = Start-Process -FilePath $Path -ArgumentList $argsSetup -WindowStyle Hidden -PassThru
    if (!$p.WaitForExit(180000)) { throw "$Name is still running (PID $($p.Id)). Inspect $log before retrying." }
    if ($p.ExitCode -ne 0) { throw "$Name failed with code $($p.ExitCode). See $log." }
}

function Read-Fortress([string] $Name) {
    $svc = Get-CimInstance Win32_Service -Filter "Name='Fortress'"
    if (!$svc -or $svc.StartName -ine 'NT AUTHORITY\LocalService' -or
        $svc.StartMode -ne 'Auto' -or $svc.State -ne 'Running' -or !$svc.ProcessId) {
        throw 'Expected one running automatic Fortress service under LocalService.'
    }
    $key = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Fortress'
    if ($key.ServiceSidType -ne 1 -or $key.FailureActionsOnNonCrashFailures -ne 1) {
        throw 'Service SID or recovery configuration is missing.'
    }
    $escaped = [regex]::Escape($program)
    if ($svc.PathName -notmatch ('^"(' + $escaped + '\\versions\\[0-9a-f]{64}\\fortress-service\.exe)" --service --state-dir ')) {
        throw 'SCM image path is outside the installed package.'
    }
    $installed = $Matches[1]
    $process = Get-Process -Id $svc.ProcessId
    if ($process.Path -ine $installed) { throw 'Unexpected running process image.' }
    @{
        Service = $svc | Select-Object Name,State,StartName,StartMode,ProcessId,PathName
        Image = Get-FileHash -LiteralPath $installed | Select-Object Path,Hash
        Access = Get-Acl -LiteralPath (Join-Path $data 'state') | Select-Object Owner,Sddl
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $run "$Name.json")
    $cli = Join-Path (Split-Path $installed) 'fortress-cli.exe'
    & $cli --endpoint system --json status | Set-Content -LiteralPath (Join-Path $run "$Name-ipc.json")
    if ($LASTEXITCODE -ne 0) { throw 'Installed CLI cannot connect to the system instance.' }
    return $svc
}

function State-Hashes {
    $state = Join-Path $data 'state'
    @(Get-ChildItem -LiteralPath $state -Recurse -File -Force | Sort-Object FullName |
        Get-FileHash -Algorithm SHA256 | ForEach-Object { "$($_.Hash) $($_.Path)" })
}

Run-Setup $setup 'install' '/TASKS=logon'
$original = Read-Fortress 'installed'
if (!(Test-Path -LiteralPath $startup) -or !(Test-Path -LiteralPath $shortcut)) { throw 'Shortcut is missing.' }
& sc.exe qfailure Fortress | Set-Content -LiteralPath (Join-Path $run 'scm-recovery.txt')
if ($LASTEXITCODE) { throw 'Could not inspect recovery settings.' }

# Kill only the exact freshly installed SCM image checked above.
Stop-Process -Id $original.ProcessId -Force
$clock = [Diagnostics.Stopwatch]::StartNew()
do {
    Start-Sleep -Milliseconds 500
    $next = Get-CimInstance Win32_Service -Filter "Name='Fortress'"
} until (($next.State -eq 'Running' -and $next.ProcessId -ne $original.ProcessId) -or $clock.Elapsed.TotalSeconds -ge 30)
if ($next.State -ne 'Running' -or $next.ProcessId -eq $original.ProcessId) { throw 'SCM recovery timed out.' }
$clock.ElapsedMilliseconds | Set-Content -LiteralPath (Join-Path $run 'crash-restart-ms')
$null = Read-Fortress 'restarted'

$marker = Join-Path $data 'state\stage96-synthetic.txt'
'Synthetic reinstall test' | Set-Content -LiteralPath $marker -Encoding ASCII
$markerHash = (Get-FileHash -LiteralPath $marker).Hash
Stop-Service Fortress
(Get-Service Fortress).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(45))
Run-Setup $setup 'reinstall' '/TASKS=logon'
$null = Read-Fortress 'reinstalled'
if ((Get-FileHash -LiteralPath $marker).Hash -cne $markerHash) { throw 'State was changed during reinstall.' }

Stop-Service Fortress
(Get-Service Fortress).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(45))
$before = @(State-Hashes)
if ($before.Count -lt 2) { throw 'Expected the sentinel and initialized Fortress state.' }
$before | Set-Content -LiteralPath (Join-Path $run 'state-before-uninstall.sha256')
$uninstaller = @(Get-ChildItem -LiteralPath $program -Filter 'unins*.exe' -File)
if ($uninstaller.Count -ne 1) { throw 'Cannot identify the Fortress uninstaller.' }
Run-Setup $uninstaller[0].FullName 'uninstall' ''
if ((Get-Service -Name Fortress -ErrorAction SilentlyContinue) -or
    (Test-Path -LiteralPath $startup) -or (Test-Path -LiteralPath $shortcut)) {
    throw 'Service or launch shortcut survived uninstallation.'
}
$after = @(State-Hashes)
$after | Set-Content -LiteralPath (Join-Path $run 'state-after-uninstall.sha256')
if (Compare-Object $before $after) { throw 'Uninstallation changed the Fortress state files.' }
if (Test-Path -LiteralPath $program) {
    $left = @(Get-ChildItem -LiteralPath $program -Recurse -File -Filter 'fortress-*.exe')
    if ($left) { throw 'Fortress executables were left after uninstallation.' }
}
"PASS. Preserved $($after.Count) state files; scheduled boot/logon still require observation." |
    Set-Content -LiteralPath (Join-Path $run 'result.txt')

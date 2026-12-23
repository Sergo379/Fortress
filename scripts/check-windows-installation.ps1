#Requires -Version 5.1
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string] $Installer,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string] $Sha256,
    [Parameter(Mandatory)][string] $Harness,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string] $HarnessSha256,
    [string] $UpgradeInstaller,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string] $UpgradeSha256,
    [switch] $ResumeEmptyPreparation,
    [switch] $RecoveryAccess
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'New-FortressRunDirectory.ps1')
$setup = (Get-Item -LiteralPath $Installer).FullName
if ((Get-FileHash -LiteralPath $setup).Hash -ine $Sha256) { throw 'Installer hash mismatch.' }
$Harness = (Get-Item -LiteralPath $Harness).FullName
if ((Get-FileHash -LiteralPath $Harness).Hash -ine $HarnessSha256) { throw 'Harness hash mismatch.' }
$package = Get-Content -LiteralPath (Join-Path (Split-Path $setup) 'manifest.json') -Raw | ConvertFrom-Json
$upgradePackage = $null
if ($RecoveryAccess -and !$UpgradeInstaller) { throw 'Recovery access acceptance needs a distinct upgrade package.' }
if ($UpgradeInstaller) {
    $UpgradeInstaller = (Get-Item -LiteralPath $UpgradeInstaller).FullName
    if (!$UpgradeSha256 -or (Get-FileHash -LiteralPath $UpgradeInstaller).Hash -ine $UpgradeSha256) {
        throw 'Upgrade installer hash mismatch.'
    }
    $upgradePackage = Get-Content -LiteralPath (Join-Path (Split-Path $UpgradeInstaller) 'manifest.json') -Raw | ConvertFrom-Json
    if ($upgradePackage.package -eq $package.package) { throw 'The upgrade must select a different package directory.' }
}
$program = Join-Path $env:ProgramFiles 'Fortress'
$data = Join-Path $env:ProgramData 'Fortress'
$startup = Join-Path ([Environment]::GetFolderPath('CommonStartup')) 'Fortress.lnk'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Fortress.lnk'
if (Get-Service -Name Fortress -ErrorAction SilentlyContinue) { throw 'Fortress is already registered.' }
foreach ($path in @($startup, $shortcut)) {
    if (Test-Path -LiteralPath $path) { throw "Use a clean test installation. Existing shortcut: $path" }
}
foreach ($path in @($program, $data, (Join-Path $data 'state'))) {
    $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    if (!$item) { continue }
    if (!$ResumeEmptyPreparation -or !$item.PSIsContainer -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Use a clean test installation. Existing path: $path"
    }
    $children = @(Get-ChildItem -LiteralPath $path -Force)
    if ($path -eq $data) { $children = @($children | Where-Object { $_.Name -ine 'state' }) }
    if ($children) { throw "Cannot resume a nonempty preparation directory: $path" }
}

$run = New-FortressRunDirectory -Parent (Join-Path (Split-Path -Parent $PSScriptRoot) '.fortress-test\stage96') -Purpose 'scm'
$run
@{
    Installer = $setup
    Sha256 = $Sha256
    PackageCommit = $package.commit
    UpgradeInstaller = $UpgradeInstaller
    UpgradeSha256 = $UpgradeSha256
    UpgradeCommit = $upgradePackage.commit
    Harness = $Harness
    HarnessSha256 = $HarnessSha256
    AcceptanceScriptSha256 = (Get-FileHash -LiteralPath $PSCommandPath).Hash
    RecoveryAccess = [bool]$RecoveryAccess
    Expected = 'SCM recovery and installed hashes, intact snapshot and manual-plan denial after upgrade and reinstall, one-shot restore after reinstall'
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
    foreach ($file in $package.payload) {
        $local = Join-Path (Split-Path $installed) (Split-Path $file.Path -Leaf)
        if ((Get-FileHash -LiteralPath $local).Hash -ine $file.Hash) { throw "Unexpected installed file: $local" }
    }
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

function Run-Vault([string] $Phase) {
    $env:FORTRESS_STAGE96_SCM_PHASE = $Phase
    $psi = [Diagnostics.ProcessStartInfo]::new($Harness, '--ignored --exact profile::stage96_installed_vault --nocapture')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables['RUST_BACKTRACE'] = '1'
    $child = [Diagnostics.Process]::Start($psi)
    try {
        $stdout = $child.StandardOutput.ReadToEndAsync()
        $stderr = $child.StandardError.ReadToEndAsync()
        $child.StandardInput.WriteLine($passphrase)
        $child.StandardInput.Close()
        $timeout = if ($RecoveryAccess) { 330000 } else { 135000 }
        if (!$child.WaitForExit($timeout)) { $child.Kill(); throw "Vault phase timed out: $Phase" }
        $stdout.Result | Set-Content -LiteralPath (Join-Path $run "vault-$Phase.log")
        $stderr.Result | Set-Content -LiteralPath (Join-Path $run "vault-$Phase.stderr.log")
        if ($child.ExitCode -ne 0 -or $stdout.Result -notmatch '1 passed; 0 failed') {
            throw "Vault phase failed: $Phase. See $run."
        }
    } finally {
        $child.Dispose()
    }
}

function State-Hashes {
    $state = Join-Path $data 'state'
    @(Get-ChildItem -LiteralPath $state -Recurse -File -Force | Sort-Object FullName |
        Get-FileHash -Algorithm SHA256 | ForEach-Object { "$($_.Hash) $($_.Path)" })
}

function Remove-TestInstallation([string] $Name) {
    Stop-Service Fortress
    (Get-Service Fortress).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(45))
    $before = @(State-Hashes)
    if ($before.Count -lt 2) { throw 'Expected initialized Fortress state.' }
    $guiHash = (Get-FileHash -LiteralPath $env:FORTRESS_GUI_SETTINGS).Hash
    $before | Set-Content -LiteralPath (Join-Path $run "$Name-before.sha256")
    $uninstaller = @(Get-ChildItem -LiteralPath $program -Filter 'unins*.exe' -File)
    if ($uninstaller.Count -ne 1) { throw 'Cannot identify the Fortress uninstaller.' }
    Run-Setup $uninstaller[0].FullName $Name ''
    # Inno performs the final removal of its own files after the launcher exits.
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        try {
            $left = @(Get-ChildItem -LiteralPath $program -Force)
        } catch [System.Management.Automation.ItemNotFoundException] {
            $left = @()
        }
        if (!$left) { break }
        Start-Sleep -Milliseconds 200
    } while ($clock.Elapsed.TotalSeconds -lt 15)
    if ($left) { throw 'Fortress program files were left after uninstallation.' }
    if ((Get-Service -Name Fortress -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath $startup) -or (Test-Path -LiteralPath $shortcut) -or
        (Get-Process fortress-service,fortress-gui -ErrorAction SilentlyContinue |
            Where-Object { $_.Path -like "$program\*" })) {
        throw 'A test Fortress service, process or shortcut survived uninstallation.'
    }
    $after = @(State-Hashes)
    $after | Set-Content -LiteralPath (Join-Path $run "$Name-after.sha256")
    if (Compare-Object $before $after) { throw 'Uninstallation changed the Fortress state files.' }
    if ((Get-FileHash -LiteralPath $env:FORTRESS_GUI_SETTINGS).Hash -cne $guiHash) {
        throw 'Uninstallation changed the synthetic GUI settings.'
    }
    $guiHash | Set-Content -LiteralPath (Join-Path $run "$Name-gui-settings.sha256")
}

Run-Setup $setup 'install' '/TASKS=logon'
$original = Read-Fortress 'installed'
if (!(Test-Path -LiteralPath $startup) -or !(Test-Path -LiteralPath $shortcut)) { throw 'Shortcut is missing.' }
& sc.exe qfailure Fortress | Set-Content -LiteralPath (Join-Path $run 'scm-recovery.txt')
if ($LASTEXITCODE) { throw 'Could not inspect recovery settings.' }

$fixture = Join-Path $run ('acceptance-' + [guid]::NewGuid().ToString('N'))
$sid = '*S-1-5-80-3318791657-1262190564-4234053146-1978626958-1704359907'
$null = New-Item -ItemType Directory -Path $fixture
& icacls.exe $fixture /grant:r ($sid + ':(RX)')
if ($LASTEXITCODE) { throw 'Cannot configure the synthetic parent ACL.' }
$source = Join-Path $fixture 'source'
$null = New-Item -ItemType Directory -Path $source
& icacls.exe $source /grant:r ($sid + ':(OI)(CI)M')
if ($LASTEXITCODE) { throw 'Cannot configure the synthetic source ACL.' }
[IO.File]::WriteAllBytes((Join-Path $fixture 'fixture'), [Text.Encoding]::ASCII.GetBytes('FORTRESS-STAGE96'))
$env:FORTRESS_STAGE96_SCM_FIXTURE = $fixture
$passphrase = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
if ($RecoveryAccess) {
    $env:FORTRESS_STAGE96_SCM_ACCESS = '1'
    $userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $serviceSid = $sid.Substring(1)
    $restriction = Join-Path $source 'restricted.txt'
    [IO.File]::WriteAllText($restriction, 'Restricted synthetic source')
    $denied = Join-Path $fixture 'denied'
    $null = New-Item -ItemType Directory -Path $denied
    $sourceAcl = Get-Acl -LiteralPath $source
    $sourceAcl.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;BA)(A;OICI;0x1301bf;;;${serviceSid})(A;OICI;0x1301bf;;;${userSid})",'Access')
    Set-Acl -LiteralPath $source -AclObject $sourceAcl
    $fileAcl = Get-Acl -LiteralPath $restriction
    $fileAcl.SetSecurityDescriptorSddlForm("D:P(A;;FA;;;SY)(A;;0x1301bf;;;BA)(A;;0x1200a9;;;${serviceSid})",'Access')
    Set-Acl -LiteralPath $restriction -AclObject $fileAcl
    $deniedAcl = Get-Acl -LiteralPath $denied
    $deniedAcl.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BA)(A;OICI;0x1301bf;;;${serviceSid})",'Access')
    Set-Acl -LiteralPath $denied -AclObject $deniedAcl
    # The credential is specific to this throwaway fixture and inferable from
    # its random name for interactive GUI and CLI checks on the same host.
    $passphrase = 'Fortress stage 9.6 synthetic ' + (Split-Path $fixture -Leaf)
}
Run-Vault 'seed'
$keyPath = Join-Path $data 'state\storage\master.key'
$keyHash = (Get-FileHash -LiteralPath $keyPath).Hash
$keyHash | Set-Content -LiteralPath (Join-Path $run 'master-key.sha256')

if ($RecoveryAccess) {
    Run-Setup $UpgradeInstaller 'upgrade' '/TASKS=logon'
    $package = $upgradePackage
    $upgraded = Read-Fortress 'upgraded'
    if ($upgraded.PathName -eq $original.PathName) { throw 'SCM did not switch to the upgrade package.' }
    if ((Get-FileHash -LiteralPath $keyPath).Hash -cne $keyHash) { throw 'Vault key changed during upgrade.' }
    Run-Vault 'upgrade'
    $receipt = Get-Content -LiteralPath (Join-Path $run 'upgraded.json') -Raw | ConvertFrom-Json
    $gui = Join-Path (Split-Path $receipt.Image.Path) 'fortress-gui.exe'
    $wsh = New-Object -ComObject WScript.Shell
    foreach ($link in @($shortcut,$startup)) {
        if ($wsh.CreateShortcut($link).TargetPath -ine $gui) { throw "Invalid shortcut target: $link" }
    }
    $env:FORTRESS_ENDPOINT = 'system'
    $env:FORTRESS_GUI_SETTINGS = Join-Path $run 'gui-settings.json'
    '{"setup_complete":true,"local_time":true,"notifications":true}' | Set-Content -LiteralPath $env:FORTRESS_GUI_SETTINGS -Encoding ascii
    $window = Start-Process -FilePath $gui -PassThru
    @{
        Fixture = $fixture
        Image = $gui
        Pid = $window.Id
        Cli = Join-Path (Split-Path $gui) 'fortress-cli.exe'
        Result = Join-Path $fixture 'access-result.json'
        StartupLink = $startup
    } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $run 'interactive.json')
    return
}

$env:FORTRESS_ENDPOINT = 'system'
$env:FORTRESS_GUI_SETTINGS = Join-Path $run 'gui-settings.json'
'{"setup_complete":true,"local_time":true,"notifications":true}' | Set-Content -LiteralPath $env:FORTRESS_GUI_SETTINGS
$image = (Get-Content -LiteralPath (Join-Path $run 'installed.json') -Raw | ConvertFrom-Json).Image.Path
$guiExe = Join-Path (Split-Path $image) 'fortress-gui.exe'
$wsh = New-Object -ComObject WScript.Shell
foreach ($link in @($shortcut,$startup)) {
    if ($wsh.CreateShortcut($link).TargetPath -ine $guiExe) { throw "Invalid shortcut target: $link" }
}
$clock = [Diagnostics.Stopwatch]::StartNew()
Start-Process -FilePath $shortcut
do {
    Start-Sleep -Milliseconds 200
    $gui = @(Get-Process fortress-gui -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $guiExe })
} until (($gui.Count -eq 1 -and $gui[0].MainWindowHandle) -or $clock.Elapsed.TotalSeconds -ge 15)
if ($gui.Count -ne 1 -or !$gui[0].MainWindowHandle) { throw 'Installed shortcut did not open the expected window.' }
@{ Image = $guiExe; Pid = $gui[0].Id; StartupMs = $clock.ElapsedMilliseconds } | ConvertTo-Json |
    Set-Content -LiteralPath (Join-Path $run 'installed-gui.json')
Start-Sleep -Seconds 25
$null = $gui[0].CloseMainWindow()
if (!$gui[0].WaitForExit(20000)) { throw 'Installed GUI did not close gracefully.' }
$null = Read-Fortress 'after-gui-close'

Restart-Service Fortress
$normalRestart = Read-Fortress 'normal-restart'
if ($normalRestart.ProcessId -eq $original.ProcessId) { throw 'SCM restart did not change the process.' }
# Kill only the exact freshly installed SCM image checked above.
Stop-Process -Id $normalRestart.ProcessId -Force
$clock = [Diagnostics.Stopwatch]::StartNew()
do {
    Start-Sleep -Milliseconds 500
    $next = Get-CimInstance Win32_Service -Filter "Name='Fortress'"
} until (($next.State -eq 'Running' -and $next.ProcessId -ne $normalRestart.ProcessId) -or $clock.Elapsed.TotalSeconds -ge 30)
if ($next.State -ne 'Running' -or $next.ProcessId -eq $normalRestart.ProcessId) { throw 'SCM recovery timed out.' }
$clock.ElapsedMilliseconds | Set-Content -LiteralPath (Join-Path $run 'crash-restart-ms')
$null = Read-Fortress 'restarted'

if ($upgradePackage) {
    Run-Setup $UpgradeInstaller 'upgrade' '/TASKS=logon'
    $package = $upgradePackage
    $setup = $UpgradeInstaller
    $upgraded = Read-Fortress 'upgraded'
    if ($upgraded.PathName -eq $original.PathName) { throw 'SCM did not switch to the upgrade package.' }
} else {
    Run-Setup $setup 'reinstall' '/TASKS=logon'
    $null = Read-Fortress 'reinstalled'
}
if ((Get-FileHash -LiteralPath $keyPath).Hash -cne $keyHash) { throw 'Vault key changed during reinstall.' }
Run-Vault 'upgrade'
Remove-TestInstallation 'uninstall'
Run-Setup $setup 'install-after-uninstall' '/TASKS=logon'
$null = Read-Fortress 'reopened'
if ((Get-FileHash -LiteralPath $keyPath).Hash -cne $keyHash) { throw 'Vault key changed after uninstall and reinstall.' }
Run-Vault 'reinstall'
Remove-TestInstallation 'final-uninstall'
"PASS. Preserved $(@(State-Hashes).Count) state files and restored the seeded snapshot by its one-shot policy after reinstall. Manual planning refused for an interactive administrator. Boot/logon require observation." |
    Set-Content -LiteralPath (Join-Path $run 'result.txt')

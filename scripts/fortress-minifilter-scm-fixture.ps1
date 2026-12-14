param(
    [string]$HostComputer,
    [string]$Workspace,
    [string]$TestVolume,
    [hashtable]$ExpectedHashes,
    [string]$DriverSha256,
    [bool]$PeerProbe,
    [bool]$StressDelivery,
    [bool]$RequireReconciliation,
    [bool]$MultiScope,
    [bool]$Vault
)

$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$machine = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -cne 'FORTRESS-WIN' -or $env:COMPUTERNAME -eq $HostComputer -or
    $principal.Identity.Name -ine 'FORTRESS-WIN\FortressTest' -or
    !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
    $machine.Manufacturer -ne 'Microsoft Corporation' -or $machine.Model -ne 'Virtual Machine') {
    throw 'Expected the administrative session of the dedicated guest.'
}
if ($Workspace -notmatch '^C:\\FortressTest\\scm-audit-[0-9a-f]{32}\z' -or $TestVolume -notmatch '^[D-Z]:\z') {
    throw 'Unexpected fixture path.'
}
if (($MultiScope -and $Vault) -or (($MultiScope -or $Vault) -and
    ($PeerProbe -or $StressDelivery -or !$ExpectedHashes.ContainsKey('fortress-service.exe')))) {
    throw 'Select one compatible diagnostic for this release candidate.'
}
$volume = Get-Volume -DriveLetter $TestVolume[0]
if ($volume.FileSystemLabel -cne 'FORTRESS-LAB' -or $volume.FileSystem -ne 'NTFS' -or $volume.DriveType -ne 'Fixed') {
    throw 'Unexpected test volume.'
}
foreach ($name in $ExpectedHashes.Keys) {
    if ($name -notin 'lifecycle.exe','fortress-cli.exe','vcruntime140.dll','fortress-service.exe') { throw 'Unexpected fixture entry.' }
    if ((Get-FileHash -LiteralPath (Join-Path $Workspace $name) -Algorithm SHA256).Hash -ne $ExpectedHashes[$name]) {
        throw "Unexpected fixture binary $name."
    }
}
$memory = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
if ($memory.VerifyDrivers) { throw 'Run SCM integration after resetting Driver Verifier.' }
$driver = Get-CimInstance Win32_SystemDriver -Filter "Name='FortressAudit'"
$image = [string]$driver.PathName
if ($image -like '\SystemRoot\*') { $image = Join-Path $env:WINDIR $image.Substring(12) }
elseif ($image.StartsWith('\??\')) { $image = $image.Substring(4) }
if ($driver.StartMode -ne 'Manual' -or [IO.Path]::GetFileName($image) -ine 'FortressAudit.sys' -or
    (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash -ne $DriverSha256) { throw 'Unexpected installed driver.' }

function Invoke-Native([string]$File, [string[]]$Arguments) {
    $output = & $File @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$File exit $LASTEXITCODE. $($output -join ' ')" }
    $output
}
function Set-FixtureAcl([string]$Path, [string]$Rights, [string]$ServiceSid) {
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;$Rights;;;$ServiceSid)")
    Set-Acl -LiteralPath $Path -AclObject $acl
}
function Set-ServiceImage([string]$Command) {
    $nativeArg = $Command
    if ($PSNativeCommandArgumentPassing -notin @('Standard','Windows')) { $nativeArg = $Command.Replace('"','\"') }
    $null = Invoke-Native 'sc.exe' @('config','Fortress','binPath=',$nativeArg)
    if ((Get-CimInstance Win32_Service -Filter "Name='Fortress'").PathName -cne $Command) {
        throw 'SCM did not retain the exact fixture command.'
    }
}
function Save([string]$Name, $Value) {
    $Value | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $Workspace $Name) -Encoding UTF8
}
function Read-Cli([string[]]$Arguments) {
    if ($Arguments -match '[^a-zA-Z0-9-]') { throw 'Unexpected argument in the fixture CLI request.' }
    $settings = [Diagnostics.ProcessStartInfo]::new($cli, ($Arguments -join ' '))
    $settings.UseShellExecute = $false
    $settings.CreateNoWindow = $true
    $settings.RedirectStandardOutput = $true
    $settings.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($settings)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(5000)) { throw 'The fixture CLI did not return in five seconds.' }
        if (!$output.Wait(1000) -or !$errors.Wait(1000)) { throw 'Could not read fixture CLI output.' }
        if ($process.ExitCode -ne 0) { throw "Fixture CLI exited $($process.ExitCode): $($errors.Result)" }
        $output.Result | ConvertFrom-Json
    } finally {
        if (!$process.HasExited) { $process.Kill() }
        $process.Dispose()
    }
}
function Trace([string]$Step) {
    [IO.File]::AppendAllText((Join-Path $Workspace 'stage.out'), ([DateTime]::UtcNow.ToString('o') + ' ' + $Step + [Environment]::NewLine))
}
function Assert-Watching($Response) {
    if ($Response.data.summary.state -ne 'watching') { throw 'The Win32 observer did not stay active.' }
}
function Wait-Root([int]$Rescans, [int]$ExpectedEntries, [int]$Seconds) {
    $wait = [Diagnostics.Stopwatch]::StartNew()
    do {
        $status = Read-Cli @('--json','directories','show',$scope.ToString())
        if ($status.data.summary.state -eq 'watching' -and $status.data.counters.rescans -ge $Rescans -and
            ($ExpectedEntries -lt 0 -or $status.data.indexed_entries -eq $ExpectedEntries)) { return $status }
        Start-Sleep -Milliseconds 300
    } while ($wait.Elapsed.TotalSeconds -lt $Seconds)
    Save 'root-wait.json' @{ ExpectedEntries=$ExpectedEntries; ExpectedRescans=$Rescans; Actual=$status.data }
    throw 'The Win32 watcher did not reconcile to the expected state.'
}
function Wait-Audit([string]$State, [int]$TimeoutSeconds) {
    $wait = [Diagnostics.Stopwatch]::StartNew()
    do {
        $capabilities = Read-Cli @('--json','capabilities')
        if ($capabilities.data.automatic_recovery -ne $false) { throw 'Automatic recovery unexpectedly enabled.' }
        if ($capabilities.data.kernel_audit.state -eq $State) { return $capabilities }
        Start-Sleep -Milliseconds 300
    } while ($wait.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    throw "Minifilter audit did not report $State."
}
function Invoke-Lifecycle([string]$Path, [string]$Test, [string]$Report, [int]$Timeout) {
    $info = [Diagnostics.ProcessStartInfo]::new($Path, "$Test --exact --ignored --nocapture --test-threads=1")
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.RedirectStandardInput = $Vault
    $child = [Diagnostics.Process]::Start($info)
    try {
        if ($Vault) {
            $child.StandardInput.WriteLine($fixturePassword)
            $child.StandardInput.Close()
        }
        $stdout = $child.StandardOutput.ReadToEndAsync()
        $stderr = $child.StandardError.ReadToEndAsync()
        if (!$child.WaitForExit($Timeout)) {
            $child.Kill()
            throw "The child exceeded $Timeout ms."
        }
        if (!($stdout.Wait(2000) -and $stderr.Wait(2000))) { throw 'Could not read fixture logs.' }
        Save $Report @{ ExitCode=$child.ExitCode; Stdout=$stdout.Result; Stderr=$stderr.Result }
        if ($child.ExitCode -ne 0 -or $stdout.Result -notmatch '1 passed; 0 failed') {
            throw "The fixture process exited $($child.ExitCode). Check $Report."
        }
        $stdout.Result
    } finally {
        if (!$child.HasExited) { $child.Kill() }
        $child.Dispose()
    }
}

Save 'environment.json' @{ Guest=$env:COMPUTERNAME; InteractiveDesktop=[bool]$machine.UserName }

$service = Get-CimInstance Win32_Service -Filter "Name='Fortress'"
$binary = Join-Path $env:ProgramFiles 'Fortress\fortress-service.exe'
$normalState = Join-Path $env:ProgramData 'Fortress\state'
$normalImage = '"{0}" --service --state-dir "{1}"' -f $binary,$normalState
if ($service.PathName -ine $normalImage -or $service.StartName -ine 'NT AUTHORITY\LocalService' -or
    $service.StartMode -ne 'Auto' -or $service.State -ne 'Running') { throw 'SCM is not in its verified normal configuration.' }
$filterList = Invoke-Native 'fltmc.exe' @('filters')
if ($filterList -match '^\s*FortressAudit\s') { throw 'The driver is already loaded.' }

$serviceSid = ([Security.Principal.NTAccount]::new('NT SERVICE','Fortress')).Translate([Security.Principal.SecurityIdentifier]).Value
Set-FixtureAcl $Workspace 'FRFX' $serviceSid
$data = (New-Item -ItemType Directory -Path (Join-Path $Workspace 'state')).FullName
Set-FixtureAcl $data '0x1301bf' $serviceSid
$path = Join-Path "$TestVolume\" ('scm-audit-' + [guid]::NewGuid().ToString())
$null = New-Item -ItemType Directory -Path $path
Set-FixtureAcl $path 'FRFX' $serviceSid
$secondPath = $null
if ($MultiScope -or $Vault) {
    $secondPath = Join-Path "$TestVolume\" ('scm-audit-' + [guid]::NewGuid().ToString())
    $null = New-Item -ItemType Directory -Path $secondPath
    if ($Vault) { Set-FixtureAcl $secondPath '0x1301bf' $serviceSid }
    else {
        Set-FixtureAcl $secondPath 'FRFX' $serviceSid
        $belowSecond = (New-Item -ItemType Directory -Path (Join-Path $secondPath 'below-direct-root')).FullName
    }
}
$fixtureBinary = if ($ExpectedHashes.ContainsKey('fortress-service.exe')) { Join-Path $Workspace 'fortress-service.exe' } else { $binary }
$fixtureImage = '"{0}" --service --state-dir "{1}"' -f $fixtureBinary,$data
$serviceTouched = $false
$loaded = $false
try {
    $serviceTouched = $true
    Stop-Service -Name Fortress
    Set-ServiceImage $fixtureImage
    Start-Service -Name Fortress

    $env:FORTRESS_TEST_SCM_AUDIT_ROOT = $path
    if ($MultiScope -or $Vault) { $env:FORTRESS_TEST_SCM_AUDIT_SECOND_ROOT = $secondPath }
    if ($Vault) {
        $env:FORTRESS_TEST_SCM_VAULT_WORKSPACE = $Workspace
        $fixturePassword = [Guid]::NewGuid().ToString('N')
    }
    $registrar = Join-Path $Workspace 'lifecycle.exe'
    try { $registration = Invoke-Lifecycle $registrar 'profile::stage93_scm_audit_fixture' 'registration-process.json' 30000 }
    finally {
        Remove-Item Env:FORTRESS_TEST_SCM_AUDIT_ROOT -ErrorAction SilentlyContinue
        if ($MultiScope -or $Vault) { Remove-Item Env:FORTRESS_TEST_SCM_AUDIT_SECOND_ROOT -ErrorAction SilentlyContinue }
    }
    $scopeMatches = [regex]::Matches(($registration -join [Environment]::NewLine),'(?m)\bSTAGE93_SCM_AUDIT_ROOT=([0-9a-fA-F-]{36})\s*$')
    if ($scopeMatches.Count -ne 1) { throw 'The IPC fixture did not return one registered root.' }
    $scope = [guid]$scopeMatches[0].Groups[1].Value
    if ($scope -eq [guid]::Empty) { throw 'Invalid audit root.' }
    Save 'registration.json' @{ RootId = $scope.ToString(); Method = 'Authorized IPC' }
    if ($PeerProbe) { return }

    Stop-Service -Name Fortress
    $auditArguments = "--kernel-audit $scope"
    if ($MultiScope -or $Vault) {
        $matchesSecond = [regex]::Matches(($registration -join [Environment]::NewLine),'(?m)\bSTAGE93_SCM_AUDIT_SECOND_ROOT=([0-9a-fA-F-]{36})\s*$')
        if ($matchesSecond.Count -ne 1) { throw 'The fixture did not register the second root.' }
        $second = [guid]$matchesSecond[0].Groups[1].Value
        if ($second -eq [guid]::Empty -or $second -eq $scope) { throw 'Invalid second root.' }
        $auditArguments += " --kernel-audit $second"
    }
    Set-ServiceImage "$fixtureImage $auditArguments"
    $null = Invoke-Native 'fltmc.exe' @('load','FortressAudit')
    $loaded = $true
    $null = Invoke-Native 'fltmc.exe' @('attach','FortressAudit',$TestVolume)
    Start-Service -Name Fortress

    $cli = Join-Path $Workspace 'fortress-cli.exe'
    if ($Vault) {
        $env:FORTRESS_TEST_SCM_VAULT_ORIGIN = $scope.ToString()
        $env:FORTRESS_TEST_SCM_VAULT_DESTINATION = $second.ToString()
        $proof = Invoke-Lifecycle $registrar 'profile::stage93_scm_vault_while_auditing' 'vault-process.json' 105000
        $summary = [regex]::Match($proof, '(?m)^STAGE93_SCM_VAULT=(\{[^\r\n]+\})\r?$')
        if (!$summary.Success) { throw 'Missing vault evidence.' }
        Save 'vault.json' ($summary.Groups[1].Value | ConvertFrom-Json)
        Save 'success.json' @{ Guest=$env:COMPUTERNAME; LocalService=$true; Vault=$true; Scopes=@($scope.ToString(),$second.ToString()) }
        return
    }
    if ($MultiScope) {
        $sampleTimer = [Diagnostics.Stopwatch]::StartNew()
        $sequence = 0
        $positive = $null
        do {
            [IO.File]::WriteAllText((Join-Path $path ('first-{0:D3}.txt' -f $sequence)), 'first root fixture')
            [IO.File]::WriteAllText((Join-Path $secondPath ('second-{0:D3}.txt' -f $sequence)), 'second root fixture')
            $sequence++
            if ($sequence % 5 -eq 0) {
                $reading = Read-Cli @('--json','capabilities')
                $samples = @($reading.data.kernel_audit.minifilter_scope_set.roots)
                if ($reading.data.automatic_recovery -eq $false -and $reading.data.kernel_audit.state -eq 'sampled' -and
                    @($samples | Where-Object { $_.records_with_file_id -gt 0 -and $_.records_with_requestor -gt 0 }).Count -eq 2 -and
                    $scope.ToString() -in $samples.directory -and $second.ToString() -in $samples.directory) {
                    $positive = $reading
                    break
                }
            }
            Start-Sleep -Milliseconds 105
        } while ($sampleTimer.Elapsed.TotalSeconds -lt 25)
        Save 'root-set-service.json' $positive
        if (!$positive) { throw 'The running service did not observe both selected roots.' }
        $firstWatcher = Read-Cli @('--json','directories','show',$scope.ToString())
        $secondWatcher = Read-Cli @('--json','directories','show',$second.ToString())
        Assert-Watching $firstWatcher
        Assert-Watching $secondWatcher
        $excludedTimer = [Diagnostics.Stopwatch]::StartNew()
        $sequence = 0
        do {
            [IO.File]::WriteAllText((Join-Path $belowSecond ('excluded-{0:D3}.txt' -f $sequence)), 'below direct root')
            $sequence++
            Start-Sleep -Milliseconds 125
        } while ($excludedTimer.Elapsed.TotalSeconds -lt 8)
        $negative = Read-Cli @('--json','capabilities')
        Save 'root-set-service-excluded.json' $negative
        if ($negative.data.kernel_audit.state -ne 'sampled' -or
            @($negative.data.kernel_audit.minifilter_scope_set.roots).Count -ne 2 -or
            $negative.data.kernel_audit.minifilter_sample.observed_records -ne 0) {
            throw 'A nonrecursive root admitted descendants in the isolated window.'
        }
        Save 'success.json' @{ Guest=$env:COMPUTERNAME; LocalService=$true; Scopes=@($scope.ToString(),$second.ToString()); WatchersActive=$true; ExcludedWrites=$sequence }
        return
    }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $count = 0
    $result = $null
    do {
        [IO.File]::WriteAllText((Join-Path $path ('scm-{0:D4}.txt' -f $count)), 'isolated SCM fixture')
        $count++
        if ($count % 6 -eq 0) {
            $statusJson = Invoke-Native $cli @('--json','capabilities')
            $result = ($statusJson -join [Environment]::NewLine) | ConvertFrom-Json
            $kernel = $result.data.kernel_audit
            if ($kernel.directory -eq $scope.ToString() -and $kernel.state -eq 'sampled' -and
                $kernel.minifilter_sample.observed_records -gt 0 -and $kernel.minifilter_sample.records_with_file_id -gt 0) {
                break
            }
        }
        Start-Sleep -Milliseconds 75
    } while ($timer.Elapsed.TotalSeconds -lt 25 -and $count -lt 360)
    Save 'capabilities.json' $result
    $details = ((Invoke-Native $cli @('--json','directories','show',$scope.ToString())) -join [Environment]::NewLine) | ConvertFrom-Json
    Save 'watcher.json' $details
    if (!$result -or $result.data.automatic_recovery -ne $false -or $kernel.state -ne 'sampled' -or
        $kernel.minifilter_sample.observed_records -lt 1 -or $kernel.minifilter_sample.records_with_file_id -lt 1 -or
        $details.data.summary.state -ne 'watching') {
        throw 'The guest did not confirm both scoped Minifilter telemetry and its Win32 watcher.'
    }
    if ($StressDelivery) {
        Trace 'pressure started'
        $pressure = [Diagnostics.Stopwatch]::StartNew()
        $written = 0
        $gapSample = $null
        do {
            for ($i = 0; $i -lt 96; $i++) {
                $written++
                [IO.File]::WriteAllText((Join-Path $path ('pressure-{0:D5}.txt' -f $written)), 'scoped delivery test')
            }
            $status = Read-Cli @('--json','capabilities')
            $audit = $status.data.kernel_audit
            if ($audit.directory -eq $scope.ToString() -and $audit.state -eq 'sampled' -and $audit.overflow -gt 0) {
                $gapSample = $audit
                break
            }
            Start-Sleep -Milliseconds 90
        } while ($pressure.Elapsed.TotalSeconds -lt 16 -and $written -lt 12000)
        $watcher = if ($RequireReconciliation) {
            Wait-Root 1 -1 16
        } else { Read-Cli @('--json','directories','show',$scope.ToString()) }
        Assert-Watching $watcher
        $rescansAfterPressure = $watcher.data.counters.rescans
        Save 'pressure.json' @{ Writes=$written; DurationMs=$pressure.ElapsedMilliseconds; Audit=$gapSample; Watcher=$watcher.data.summary.state; Rescans=$rescansAfterPressure }
        if (!$gapSample -or $gapSample.minifilter_sample.observed_records -gt 128 -or
            $gapSample.overflow -ne (
                $gapSample.minifilter_sample.dropped + $gapSample.minifilter_sample.evicted + $gapSample.minifilter_sample.reader_missed
            )) { throw 'The scoped burst did not demonstrate explicit bounded delivery.' }

        Trace 'pressure confirmed; unloading'
        $null = Invoke-Native 'fltmc.exe' @('unload','FortressAudit')
        $loaded = $false
        if ((Invoke-Native 'fltmc.exe' @('filters')) -match '^\s*FortressAudit\s') { throw 'FortressAudit remains loaded.' }
        $disconnected = Wait-Audit 'unavailable' 14
        $offline = Join-Path $path 'during-disconnect.txt'
        [IO.File]::WriteAllText($offline, 'Win32 observer running during driver disconnect')
        $watcher = if ($RequireReconciliation) {
            Wait-Root $rescansAfterPressure -1 8
        } else { Read-Cli @('--json','directories','show',$scope.ToString()) }
        Assert-Watching $watcher
        Save 'disconnected.json' @{ Audit=$disconnected.data.kernel_audit; Watcher=$watcher.data.summary.state }
        if ($disconnected.data.kernel_audit.minifilter_sample) { throw 'Stale Minifilter sample after disconnect.' }

        $null = Invoke-Native 'fltmc.exe' @('load','FortressAudit')
        $loaded = $true
        $null = Invoke-Native 'fltmc.exe' @('attach','FortressAudit',$TestVolume)
        Trace 'reattached; waiting for a fresh sample'
        $reconnected = Wait-Audit 'sampled' 14
        if ($RequireReconciliation) {
            Trace 'sampling after reconnect'
            $after = [Diagnostics.Stopwatch]::StartNew()
            $writes = 0
            do {
                for ($i = 0; $i -lt 6; $i++) {
                    $writes++
                    [IO.File]::WriteAllText((Join-Path $path ('reconnected-{0:D4}.txt' -f $writes)), 'new Minifilter generation')
                }
                $reconnected = Read-Cli @('--json','capabilities')
                $sample = $reconnected.data.kernel_audit.minifilter_sample
                if ($sample.observed_records -gt 0 -and $sample.records_with_file_id -gt 0) { break }
                Start-Sleep -Milliseconds 250
            } while ($after.Elapsed.TotalSeconds -lt 15)
            if ($sample.observed_records -lt 1 -or $sample.records_with_file_id -lt 1) {
                throw 'The reconnected driver did not deliver new file records.'
            }
            $expected = [IO.Directory]::GetFiles($path).Length
            Trace "new records confirmed; waiting for a second reconciliation with $expected files"
            $reconcileTimer = [Diagnostics.Stopwatch]::StartNew()
            $watcher = Wait-Root ($rescansAfterPressure + 1) $expected 42
            $reconcileTimer.Stop()
            Trace "index verified after $($reconcileTimer.ElapsedMilliseconds) ms; reading the reconciliation journal"
            $scopeText = [regex]::Escape($scope.ToString())
            $journalTimer = [Diagnostics.Stopwatch]::StartNew()
            # Read plain strings while the service holds the log open for append.
            $log = [IO.File]::Open((Join-Path $data 'logs\service.log'), [IO.FileMode]::Open,
                [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
            try {
                if ($log.Length -gt 1MB) { throw 'The fixture journal exceeded the service limit.' }
                $reader = [IO.StreamReader]::new($log)
                try { $lines = $reader.ReadToEnd().Split([char]10) }
                finally { $reader.Dispose() }
            } finally {
                $log.Dispose()
            }
            $journal = @($lines | Select-Object -Last 250 |
                Where-Object { $_ -match " code=(MONITOR_AUDIT_TELEMETRY_LOST|MONITOR_RECONCILED) directory_id=$scopeText(?: |$)" })
            $journalTimer.Stop()
            Trace "journal read after $($journalTimer.ElapsedMilliseconds) ms; writing the report"
            Save 'reconciliation.json' @{
                RescansAfterPressure=$rescansAfterPressure
                RescansAfterReconnect=$watcher.data.counters.rescans
                ExpectedEntries=$expected
                IndexedEntries=$watcher.data.indexed_entries
                OfflineFileRetained=[IO.File]::Exists($offline)
                ReconnectedWrites=$writes
                WaitForReconciliationMs=$reconcileTimer.ElapsedMilliseconds
                ReadJournalMs=$journalTimer.ElapsedMilliseconds
                Journal=$journal
            }
            Trace 'reconciliation report saved'
            if (@($journal -match ' code=MONITOR_AUDIT_TELEMETRY_LOST ').Count -lt 2 -or
                @($journal -match ' code=MONITOR_RECONCILED ').Count -lt 2 -or
                ![IO.File]::Exists($offline)) { throw 'The guest did not verify separate catalog reconciliations after the gap and reconnect.' }
        }
        $watcher = Read-Cli @('--json','directories','show',$scope.ToString())
        Assert-Watching $watcher
        Save 'reconnected.json' @{ Audit=$reconnected.data.kernel_audit; Watcher=$watcher.data.summary.state }
    }
    Save 'success.json' @{ Guest=$env:COMPUTERNAME; LocalService=$true; Writes=$count; Scope=$scope.ToString(); DurationMs=$timer.ElapsedMilliseconds }
} catch {
    Save 'guest-error.json' @{ Error=$_.Exception.Message; Line=$_.InvocationInfo.ScriptLineNumber }
    throw
} finally {
    if ($Vault) {
        $fixturePassword = $null
        foreach ($variable in 'FORTRESS_TEST_SCM_VAULT_WORKSPACE','FORTRESS_TEST_SCM_VAULT_ORIGIN','FORTRESS_TEST_SCM_VAULT_DESTINATION') {
            Remove-Item "Env:$variable" -ErrorAction SilentlyContinue
        }
    }
    Trace 'returning the original service and unloading the filter'
    if ($serviceTouched) {
        if ((Get-Service Fortress).Status -ne 'Stopped') { Stop-Service -Name Fortress }
        Set-ServiceImage $service.PathName
    }
    if ($loaded) {
        $null = Invoke-Native 'fltmc.exe' @('unload','FortressAudit')
        if ((Invoke-Native 'fltmc.exe' @('filters')) -match '^\s*FortressAudit\s') { throw 'FortressAudit remains loaded.' }
    }
    if ($serviceTouched) { Start-Service -Name Fortress }
    $restored = Get-CimInstance Win32_Service -Filter "Name='Fortress'"
    if ($restored.PathName -cne $service.PathName -or $restored.State -ne 'Running' -or
        (Invoke-Native 'fltmc.exe' @('filters')) -match '^\s*FortressAudit\s') {
        throw 'Guest cleanup did not restore the normal service and unload the filter.'
    }
    Save 'cleanup.json' @{
        Guest=$env:COMPUTERNAME
        Service=(Get-Service Fortress).Status.ToString()
        ImageRestored=$true
        Unloaded=$true
        InteractiveDesktop=[bool]$machine.UserName
    }
    Trace 'guest cleanup confirmed'
}

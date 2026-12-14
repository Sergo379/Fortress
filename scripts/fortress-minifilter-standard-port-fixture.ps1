param(
    [Parameter(Mandatory)][string]$HostComputer,
    [Parameter(Mandatory)][string]$TestVolume,
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][string]$ProbeSha256
)

$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$machine = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -cne 'FORTRESS-WIN' -or $env:COMPUTERNAME -eq $HostComputer -or
    $machine.Manufacturer -ne 'Microsoft Corporation' -or $machine.Model -ne 'Virtual Machine' -or
    $principal.Identity.Name -ine 'FORTRESS-WIN\FortressTest' -or
    !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
    $Directory -notmatch '^C:\\FortressTest\\exercise-[0-9a-f]{32}\z') { throw 'Unexpected guest or workspace.' }
$fixture = Get-Item -LiteralPath $Directory -Force
$probe = Get-Item -LiteralPath (Join-Path $Directory 'FortressAuditProbe.exe') -Force
if (!$fixture.PSIsContainer -or ($fixture.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $probe.PSIsContainer -or ($probe.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    (Get-FileHash -LiteralPath $probe.FullName).Hash -ne $ProbeSha256) { throw 'Unexpected SDK probe.' }
if ($TestVolume -notmatch '^[D-Z]:\z') { throw 'Unexpected test volume.' }
$volume = Get-Volume -DriveLetter $TestVolume[0]
if ($volume.FileSystemLabel -cne 'FORTRESS-LAB' -or $volume.FileSystem -ne 'NTFS' -or $volume.DriveType -ne 'Fixed') {
    throw 'Unexpected test volume.'
}
function Invoke-Filter([string[]]$Arguments) {
    $output = & fltmc.exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "fltmc $Arguments exited $LASTEXITCODE. $($output -join ' ')" }
    $output
}
if ((Invoke-Filter @('filters')) -match '^\s*FortressAudit\s') { throw 'FortressAudit is already loaded.' }

$account = $null
$registered = $false
$loaded = $false
$originalReportAcl = $null
$originalAcl = Get-Acl -LiteralPath $Directory
$accountName = 'F93Port-' + [guid]::NewGuid().ToString('N').Substring(0,12)
$password = 'Qa1!' + [guid]::NewGuid().ToString('N')
$secret = ConvertTo-SecureString -String $password -AsPlainText -Force
$task = 'Fortress93StandardPort-' + [guid]::NewGuid().ToString('N')
$report = Join-Path $Directory 'standard-port.out'
try {
    $account = New-LocalUser -Name $accountName -Password $secret -Description 'Temporary FortressAudit port authorization fixture'
    $users = Get-LocalGroupMember -SID 'S-1-5-32-545'
    if (!($users | Where-Object { $_.SID.Value -eq $account.SID.Value })) {
        Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $account
    }
    if (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID.Value -eq $account.SID.Value }) { throw 'Test user is an administrator.' }
    [IO.File]::WriteAllText($report,'')
    $originalReportAcl = Get-Acl -LiteralPath $report
    $acl = Get-Acl -LiteralPath $Directory
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($account.SID,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))
    Set-Acl -LiteralPath $Directory -AclObject $acl
    $reportAcl = Get-Acl -LiteralPath $report
    $reportAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($account.SID,'Write','Allow'))
    Set-Acl -LiteralPath $report -AclObject $reportAcl

    $null = Invoke-Filter @('load','FortressAudit')
    $loaded = $true
    $null = Invoke-Filter @('attach','FortressAudit',$TestVolume)
    $action = New-ScheduledTaskAction -Execute $probe.FullName -WorkingDirectory $Directory -Argument ('--verify-port "{0}"' -f $report)
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 40)
    $null = Register-ScheduledTask -TaskName $task -Action $action -Settings $settings -User "$env:COMPUTERNAME\$accountName" -Password $password -RunLevel Limited
    $registered = $true
    $password = $null
    Start-ScheduledTask -TaskName $task
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        if ((Get-Item -LiteralPath $report).Length -gt 25 -and (Get-ScheduledTask -TaskName $task).State -ne 'Running') { break }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    $lines = [IO.File]::ReadAllLines($report)
    $result = (Get-ScheduledTaskInfo -TaskName $task).LastTaskResult
    if ($result -ne 1 -or 'local_system=0' -notin $lines -or 'primary=0x80070005' -notin $lines) {
        throw "The standard user's probe did not record the expected access refusal. Task result $result."
    }
    @{Guest=$env:COMPUTERNAME; LocalStandardAccount=$true; LocalSystem=$false; Admission='0x80070005'; ProbeExit=$result} |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Directory 'standard-port.json') -Encoding UTF8
} finally {
    $password = $null
    $secret.Dispose()
    try {
        if ($registered) {
            if ((Get-ScheduledTask -TaskName $task).State -eq 'Running') { Stop-ScheduledTask -TaskName $task }
            Unregister-ScheduledTask -TaskName $task -Confirm:$false
        }
        if ($account) {
            $profile = Get-CimInstance Win32_UserProfile -Filter "SID='$($account.SID.Value)'"
            if ($profile -and !$profile.Special -and !$profile.Loaded) { Remove-CimInstance -InputObject $profile }
            Remove-LocalUser -SID $account.SID
        }
        Set-Acl -LiteralPath $Directory -AclObject $originalAcl
        if ($originalReportAcl) { Set-Acl -LiteralPath $report -AclObject $originalReportAcl }
    } finally {
        if ($loaded) { $null = Invoke-Filter @('unload','FortressAudit') }
        if ((Invoke-Filter @('filters')) -match '^\s*FortressAudit\s') { throw 'FortressAudit remains loaded.' }
        $accountRemoved = !(Get-LocalUser -Name $accountName -ErrorAction SilentlyContinue)
        if (!$accountRemoved) { throw 'The temporary fixture account remains.' }
        [IO.File]::WriteAllText((Join-Path $Directory 'progress.out'),'Filter unloaded and temporary account absent')
    }
}
[pscustomobject]@{ Guest=$env:COMPUTERNAME; Status='Completed'; FilterUnloaded=$true; TemporaryAccountRemoved=$true }

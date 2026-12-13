#Requires -Version 5.1
param(
    [Parameter(Mandatory)]
    [ValidateSet('Install', 'Remove', 'Start', 'Stop', 'Restart', 'Status')]
    [string] $Action,
    [string] $BinaryPath,
    [guid] $KernelAuditDirectory
)

$ErrorActionPreference = 'Stop'
$service = 'Fortress'
$program = Join-Path $env:ProgramFiles 'Fortress'
$data = Join-Path $env:ProgramData 'Fortress'
$state = Join-Path $data 'state'

if ($PSBoundParameters.ContainsKey('KernelAuditDirectory') -and
    ($Action -ne 'Install' -or $KernelAuditDirectory -eq [guid]::Empty)) {
    throw 'KernelAuditDirectory needs Install and a nonempty directory UUID.'
}

function Invoke-Sc([string[]] $Arguments) {
    & sc.exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "sc.exe failed with code $LASTEXITCODE." }
}

function Set-PrivateDirectory([string] $Path, [string] $AdditionalAce = '') {
    $security = Get-Acl -LiteralPath $Path
    $security.SetSecurityDescriptorSddlForm(
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)$AdditionalAce",
        [Security.AccessControl.AccessControlSections]::Access
    )
    $security.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Set-Acl -LiteralPath $Path -AclObject $security
}

function Assert-SafeDirectory([string] $Path) {
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Expected a regular directory at $Path."
        }
    }
}

if ($Action -ne 'Status') {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this action from an elevated PowerShell.'
    }
}

switch ($Action) {
    'Install' {
        if (!$BinaryPath) { throw 'Install requires -BinaryPath pointing at a built EXE.' }
        $binary = Get-Item -LiteralPath $BinaryPath
        if ($binary.PSIsContainer -or $binary.Name -ne 'fortress-service.exe' -or
            ($binary.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Expected a regular fortress-service.exe.'
        }
        if (Get-Service -Name $service -ErrorAction SilentlyContinue) {
            throw 'Fortress is already registered. Remove the registration before installing another binary.'
        }
        foreach ($path in @($program, $data, $state)) {
            Assert-SafeDirectory $path
            if (Test-Path -LiteralPath $path) {
                $owner = (Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]).Value
                if ($owner -notin @('S-1-5-18', 'S-1-5-32-544')) {
                    throw "Existing installation directory must be owned by SYSTEM or Administrators: $path"
                }
            } else {
                $null = New-Item -ItemType Directory -Path $path
            }
        }
        # The read-only executable directory and private data ACL allow the
        # non-LocalSystem process to run without a logon password.
        Set-PrivateDirectory $program '(A;OICI;FRFX;;;LS)'
        Set-PrivateDirectory $data
        Set-PrivateDirectory $state
        $installed = Join-Path $program 'fortress-service.exe'
        if (Test-Path -LiteralPath $installed) {
            $existing = Get-Item -LiteralPath $installed -Force
            if ($existing.PSIsContainer -or ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "Invalid installation destination $installed."
            }
        }
        Copy-Item -LiteralPath $binary.FullName -Destination $installed -Force
        $launch = '"{0}" --service --state-dir "{1}"' -f $installed, $state
        if ($PSBoundParameters.ContainsKey('KernelAuditDirectory')) {
            $launch += " --kernel-audit $KernelAuditDirectory"
        }
        if ($PSNativeCommandArgumentPassing -notin @('Standard', 'Windows')) {
            $launch = $launch.Replace('"', '\"')
        }
        Invoke-Sc @('create', $service, 'binPath=', $launch, 'start=', 'auto',
            'obj=', 'NT AUTHORITY\LocalService', 'DisplayName=', 'Fortress')
        try {
            Invoke-Sc @('sidtype', $service, 'unrestricted')
            & icacls.exe $data /grant:r 'NT SERVICE\Fortress:(RX)'
            if ($LASTEXITCODE -ne 0) { throw 'Could not grant the service SID access to the data directory.' }
            & icacls.exe $state /grant:r 'NT SERVICE\Fortress:(OI)(CI)M'
            if ($LASTEXITCODE -ne 0) { throw 'Could not grant the service SID access to state.' }
            Invoke-Sc @('description', $service, 'Fortress event-driven file monitoring service')
            Invoke-Sc @('failure', $service, 'reset=', '86400', 'actions=', 'restart/5000/restart/15000/none/0')
            Invoke-Sc @('failureflag', $service, '1')
        } catch {
            try { Invoke-Sc @('delete', $service) } catch { Write-Warning $_ }
            throw
        }
        Get-Service -Name $service
    }
    'Remove' {
        $current = Get-Service -Name $service
        if ($current.Status -ne 'Stopped') { Stop-Service -Name $service }
        Invoke-Sc @('delete', $service)
    }
    'Start' { Start-Service -Name $service -PassThru }
    'Stop' { Stop-Service -Name $service -PassThru }
    'Restart' { Restart-Service -Name $service -PassThru }
    'Status' { Invoke-Sc @('query', $service) }
}

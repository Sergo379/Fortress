param([Parameter(Mandatory)][string]$HostComputerName)

$ErrorActionPreference = 'Stop'
$system = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -cne 'FORTRESS-WIN' -or $env:COMPUTERNAME -eq $HostComputerName -or
    $system.Manufacturer -ne 'Microsoft Corporation' -or $system.Model -ne 'Virtual Machine') {
    throw 'Signing diagnostics must be run in the dedicated FORTRESS-WIN guest.'
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$groupOutput = whoami.exe /groups /fo csv /nh
if ($LASTEXITCODE -ne 0) { throw 'Could not read the guest process token groups.' }
$groupSids = @($groupOutput | ConvertFrom-Csv -Header Name, Type, Sid, Attributes | Select-Object -ExpandProperty Sid)

function Get-ErrorDetails($Record) {
    $exception = $Record.Exception.GetBaseException()
    [pscustomobject]@{
        Type = $exception.GetType().FullName
        HResult = '0x{0:X8}' -f $exception.HResult
        Message = $exception.Message
    }
}

$storeResults = foreach ($name in @('Root', 'TrustedPublisher')) {
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($name, 'LocalMachine')
    $storeError = $null
    try {
        $flags = [Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite -bor
            [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
        $store.Open($flags)
    } catch { $storeError = Get-ErrorDetails $_ }
    finally { $store.Close() }

    $registryPath = "SOFTWARE\Microsoft\SystemCertificates\$name\Certificates"
    $key = $null
    $keyError = $null
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($registryPath, $true)
    } catch { $keyError = Get-ErrorDetails $_ }
    finally { if ($null -ne $key) { $key.Dispose() } }

    $acl = $null
    $aclError = $null
    $readKey = $null
    try {
        $readKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($registryPath)
        if ($readKey) { $acl = $readKey.GetAccessControl().Sddl }
    }
    catch { $aclError = Get-ErrorDetails $_ }
    finally { if ($readKey) { $readKey.Dispose() } }

    [pscustomobject]@{
        Store = "Cert:\LocalMachine\$name"
        StoreOpenedReadWrite = $null -eq $storeError
        StoreError = $storeError
        RegistryKeyExists = $null -ne $readKey
        RegistryKeyOpenedWritable = $null -ne $key
        RegistryOpenError = $keyError
        RegistryAcl = $acl
        RegistryAclError = $aclError
    }
}

$certificates = @{}
$publicFileErrors = @()
if (Test-Path -LiteralPath 'C:\FortressTest') {
    $root = Get-Item -LiteralPath 'C:\FortressTest' -Force
    if (!$root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected an ordinary guest workspace.'
    }
    foreach ($directory in Get-ChildItem -LiteralPath $root.FullName -Directory) {
        if ($directory.Name -notmatch '^sign-[0-9a-f]{32}\z' -or
            ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
        $path = Join-Path $directory.FullName 'FortressAudit-Lab.cer'
        if (!(Test-Path -LiteralPath $path)) { continue }
        try {
            $file = Get-Item -LiteralPath $path -Force
            if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                [Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($path) -ne 'Cert') {
                throw 'Expected an ordinary public certificate file.'
            }
            $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($path)
            try {
                if ($certificate.Subject -cne 'CN=FortressAudit Lab') { throw 'Unexpected certificate subject.' }
                $certificates[$certificate.Thumbprint] = $file.FullName
            } finally { $certificate.Dispose() }
        } catch {
            $publicFileErrors += [pscustomobject]@{ Path = $path; Error = Get-ErrorDetails $_ }
        }
    }
}
$labByStore = @{}
$storeReadErrors = @()
foreach ($storePath in @('Cert:\CurrentUser\My', 'Cert:\LocalMachine\Root', 'Cert:\LocalMachine\TrustedPublisher')) {
    try {
        $entries = @{}
        foreach ($certificate in Get-ChildItem -LiteralPath $storePath) {
            if ($certificate.Subject -cne 'CN=FortressAudit Lab') { continue }
            $entries[$certificate.Thumbprint] = $certificate
            if (!$certificates.ContainsKey($certificate.Thumbprint)) {
                $certificates[$certificate.Thumbprint] = $null
            }
        }
        $labByStore[$storePath] = $entries
    } catch {
        $storeReadErrors += [pscustomobject]@{ Store = $storePath; Error = Get-ErrorDetails $_ }
    }
}
$personal = $labByStore['Cert:\CurrentUser\My']
$rootStore = $labByStore['Cert:\LocalMachine\Root']
$publisher = $labByStore['Cert:\LocalMachine\TrustedPublisher']
$labCertificates = foreach ($thumbprint in $certificates.Keys) {
    $entry = [ordered]@{
        Thumbprint = $thumbprint
        PublicCertificatePath = $certificates[$thumbprint]
        InCurrentUserMy = $null
        CurrentUserHasPrivateKey = $null
        InLocalMachineRoot = $null
        InLocalMachineTrustedPublisher = $null
    }
    if ($null -ne $personal) {
        $entry.InCurrentUserMy = $personal.ContainsKey($thumbprint)
        $entry.CurrentUserHasPrivateKey = [bool]$personal[$thumbprint].HasPrivateKey
    }
    if ($null -ne $rootStore) { $entry.InLocalMachineRoot = $rootStore.ContainsKey($thumbprint) }
    if ($null -ne $publisher) { $entry.InLocalMachineTrustedPublisher = $publisher.ContainsKey($thumbprint) }
    [pscustomobject]$entry
}

[pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Identity = $identity.Name
    AdministratorSidPresent = 'S-1-5-32-544' -in $groupSids
    AdministratorEnabled = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    IntegritySid = @($groupSids -match '^S-1-16-\d+\z')
    UserInteractive = [Environment]::UserInteractive
    Stores = @($storeResults)
    StoreReadErrors = @($storeReadErrors)
    PublicCertificateErrors = @($publicFileErrors)
    KnownLabCertificates = @($labCertificates)
}

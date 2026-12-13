param(
    [Parameter(Mandatory)][string]$WorkDirectory,
    [Parameter(Mandatory)][hashtable]$ExpectedHashes,
    [Parameter(Mandatory)][string]$HostComputerName,
    [Parameter(Mandatory)][ValidateSet('PrepareSignLab', 'TrustLabCertificate', 'SignLab')][string]$Action,
    [string]$CertificateSha256,
    [string]$ReplacementSystemFile
)

$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'FORTRESS-WIN' -or $env:COMPUTERNAME -eq $HostComputerName) {
    throw 'The signing script was not started in the dedicated FORTRESS-WIN guest.'
}
$system = Get-CimInstance Win32_ComputerSystem
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($system.Manufacturer -ne 'Microsoft Corporation' -or $system.Model -ne 'Virtual Machine' -or
    !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This signing script requires an administrative PowerShell Direct session in FORTRESS-WIN.'
}
if (Confirm-SecureBootUEFI) { throw 'The approved guest test-signing configuration is required.' }
$bcd = bcdedit.exe /enum '{current}'
$affirmative = 'Yes|' + [char]0x0414 + [char]0x0430
if ($LASTEXITCODE -ne 0 -or !($bcd -match "^\s*testsigning\s+($affirmative)\s*$")) {
    throw 'The current guest boot entry must have TESTSIGNING enabled.'
}

$parent = Get-Item -LiteralPath 'C:\FortressTest' -Force
$root = Get-Item -LiteralPath $WorkDirectory -Force
if (!$parent.PSIsContainer -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Expected an ordinary guest workspace.'
}
if (!$root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $root.FullName -notmatch '^C:\\FortressTest\\sign-[0-9a-f]{32}\z') {
    throw 'Unexpected guest signing workspace.'
}
if ($ReplacementSystemFile) {
    if ($Action -ne 'SignLab' -or $ReplacementSystemFile -notmatch '^C:\\FortressTest\\refresh-[0-9a-f]{32}\\FortressAudit\.sys\z') {
        throw 'Unexpected rebuilt driver path.'
    }
    $replacementDirectory = Get-Item -LiteralPath (Split-Path -Parent $ReplacementSystemFile) -Force
    if (!$replacementDirectory.PSIsContainer -or ($replacementDirectory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected an ordinary rebuilt driver directory.'
    }
}
$verifiedFiles = @{}
foreach ($name in $ExpectedHashes.Keys) {
    if ([IO.Path]::GetFileName($name) -cne $name) { throw "Unexpected signing input name: $name." }
    $inputPath = if ($name -ceq 'FortressAudit.sys' -and $ReplacementSystemFile) { $ReplacementSystemFile }
        else { Join-Path $root.FullName $name }
    $file = Get-Item -LiteralPath $inputPath -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $ExpectedHashes[$name]) {
        throw "Copied file failed verification: $name."
    }
    $verifiedFiles[$name] = $file.FullName
}

$cer = Join-Path $root.FullName 'FortressAudit-Lab.cer'
if ($Action -eq 'PrepareSignLab') {
    $certOptions = @{
        Type = 'CodeSigningCert'
        Subject = 'CN=FortressAudit Lab'
        KeyLength = 3072
        HashAlgorithm = 'SHA256'
        KeyExportPolicy = 'NonExportable'
        CertStoreLocation = 'Cert:\CurrentUser\My'
        NotAfter = (Get-Date).AddDays(14)
    }
    $cert = New-SelfSignedCertificate @certOptions
    try {
        $null = Export-Certificate -Cert $cert -FilePath $cer -NoClobber
        $certificateHash = (Get-FileHash -LiteralPath $cer -Algorithm SHA256).Hash
    } catch {
        $failure = $_
        try {
            Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey
        } catch {
            Write-Warning "Could not remove the new guest lab key $($cert.Thumbprint). Use InspectSigning. $_"
        }
        throw $failure
    }
    [pscustomobject]@{
        GuestWorkspace = $root.FullName
        PublicCertificatePath = $cer
        CertificateThumbprint = $cert.Thumbprint
        CertificateSha256 = $certificateHash
        Expires = $cert.NotAfter
    }
    return
}

$certificateFile = Get-Item -LiteralPath $cer -Force
if ($certificateFile.PSIsContainer -or ($certificateFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    (Get-FileHash -LiteralPath $cer -Algorithm SHA256).Hash -ne $CertificateSha256 -or
    [Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($cer) -ne 'Cert') {
    throw 'The public certificate did not match PrepareSignLab.'
}
$public = [Security.Cryptography.X509Certificates.X509Certificate2]::new($cer)
try {
    $thumbprint = $public.Thumbprint
    $now = Get-Date
    if ($public.Subject -cne 'CN=FortressAudit Lab' -or $now -lt $public.NotBefore -or $now -ge $public.NotAfter) {
        throw 'The lab certificate subject or validity period is unexpected.'
    }
} finally { $public.Dispose() }
$cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$thumbprint" -ErrorAction SilentlyContinue
if (!$cert -or !$cert.HasPrivateKey) {
    throw 'The private key is missing. Connect as the same guest account that ran PrepareSignLab.'
}
$trustStores = @('Root', 'TrustedPublisher')
function Test-MachineCertificate([string]$Name, [string]$Thumbprint) {
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($Name, 'LocalMachine')
    try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
        $store.Certificates.Find('FindByThumbprint', $Thumbprint, $false).Count -eq 1
    } catch {
        if ($_.Exception.GetBaseException().HResult -ne -2147024894) { throw }
        $false
    } finally { $store.Close() }
}
if ($Action -eq 'TrustLabCertificate') {
    foreach ($name in $trustStores) {
        $storePath = "Cert:\LocalMachine\$name"
        $alreadyTrusted = Test-MachineCertificate $name $thumbprint
        $createdStore = $false
        if (!$alreadyTrusted) {
            $certutil = Join-Path $env:SystemRoot 'System32\certutil.exe'
            $output = & $certutil -addstore $name $cer
            $exitCode = $LASTEXITCODE
            if ($name -eq 'TrustedPublisher' -and $exitCode -eq -2147024894) {
                # A clean guest can lack the physical publisher store until the first import.
                $output = & $certutil -f -addstore $name $cer
                $exitCode = $LASTEXITCODE
                $createdStore = $exitCode -eq 0
            }
            if ($exitCode -ne 0) {
                $status = '0x{0:X8}' -f $exitCode
                throw "Guest certutil failed for $storePath ($status). $($output -join ' ')"
            }
            # Use a new process because the provider can cache a store that did not exist before import.
            $output = & $certutil -store $name $thumbprint
            if ($LASTEXITCODE -ne 0) {
                throw "Could not verify the prepared certificate in $storePath. $($output -join ' ')"
            }
        }
        [pscustomobject]@{ Store = $storePath; Thumbprint = $thumbprint; AlreadyTrusted = $alreadyTrusted; CreatedStore = $createdStore }
    }
    return
}
$missingStores = $trustStores | Where-Object {
    !(Test-MachineCertificate $_ $thumbprint)
}
if ($missingStores) {
    throw "Approve the prepared certificate $thumbprint in an elevated FORTRESS-WIN console. Missing from $($missingStores -join ', ')."
}

$signTool = Join-Path $root.FullName 'signtool.exe'
$inf2Cat = Join-Path $root.FullName 'Inf2Cat.exe'
if ((Get-AuthenticodeSignature -LiteralPath $signTool).Status -ne 'Valid') {
    throw 'Windows could not verify the Microsoft SignTool signature in the guest.'
}
function Invoke-SigningTool {
    param([string]$Tool, [string[]]$ToolArguments)
    $output = & $Tool @ToolArguments
    if ($LASTEXITCODE -ne 0) { throw "$Tool exited with $LASTEXITCODE. $($output -join ' ')" }
}

$package = (New-Item -Path (Join-Path $root.FullName ('package-' + [Guid]::NewGuid().ToString('N'))) -ItemType Directory).FullName
foreach ($name in @('FortressAudit.sys', 'FortressAudit.inf')) {
    Copy-Item -LiteralPath $verifiedFiles[$name] -Destination $package
}
$sys = Join-Path $package 'FortressAudit.sys'
$inf = Join-Path $package 'FortressAudit.inf'
$cat = Join-Path $package 'FortressAudit.cat'
Invoke-SigningTool $signTool @('sign', '/fd', 'SHA256', '/sha1', $thumbprint, $sys)
Invoke-SigningTool $inf2Cat @("/driver:$package", '/os:10_GE_X64')
Invoke-SigningTool $signTool @('sign', '/fd', 'SHA256', '/sha1', $thumbprint, $cat)
Invoke-SigningTool $signTool @('verify', '/pa', '/v', $sys)
foreach ($file in @($inf, $sys)) {
    Invoke-SigningTool $signTool @('verify', '/pa', '/v', '/c', $cat, $file)
}
foreach ($file in @($sys, $cat)) {
    $signature = Get-AuthenticodeSignature -LiteralPath $file
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $thumbprint) {
        throw "Unexpected signing result for $file."
    }
}
$hashes = @{}
foreach ($file in @($inf, $sys, $cat)) {
    $hashes[[IO.Path]::GetFileName($file)] = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
}
[pscustomobject]@{ GuestPackage = $package; CertificateThumbprint = $thumbprint; Expires = $cert.NotAfter; Hashes = $hashes }

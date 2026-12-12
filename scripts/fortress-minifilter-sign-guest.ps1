param(
    [Parameter(Mandatory)][string]$WorkDirectory,
    [Parameter(Mandatory)][hashtable]$ExpectedHashes,
    [Parameter(Mandatory)][string]$HostComputerName,
    [bool]$PrepareCertificate,
    [string]$CertificateSha256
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
foreach ($name in $ExpectedHashes.Keys) {
    if ([IO.Path]::GetFileName($name) -cne $name) { throw "Unexpected signing input name: $name." }
    $file = Get-Item -LiteralPath (Join-Path $root.FullName $name) -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $ExpectedHashes[$name]) {
        throw "Copied file failed verification: $name."
    }
}

$cer = Join-Path $root.FullName 'FortressAudit-Lab.cer'
if ($PrepareCertificate) {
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
$missingStores = @('Cert:\LocalMachine\Root', 'Cert:\LocalMachine\TrustedPublisher') | Where-Object {
    !(Test-Path -LiteralPath "$_\$thumbprint")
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
    Copy-Item -LiteralPath (Join-Path $root.FullName $name) -Destination $package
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

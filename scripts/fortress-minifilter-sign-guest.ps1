param(
    [Parameter(Mandatory)][string]$WorkDirectory,
    [Parameter(Mandatory)][hashtable]$ExpectedHashes,
    [Parameter(Mandatory)][string]$HostComputerName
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

$root = Get-Item -LiteralPath $WorkDirectory -Force
if (!$root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $root.FullName -notmatch '^C:\\FortressTest\\sign-[0-9a-f]{32}$') {
    throw 'Unexpected guest signing workspace.'
}
foreach ($name in $ExpectedHashes.Keys) {
    if ([IO.Path]::GetFileName($name) -cne $name -or
        (Get-FileHash -LiteralPath (Join-Path $root.FullName $name) -Algorithm SHA256).Hash -ne $ExpectedHashes[$name]) {
        throw "Copied file failed verification: $name."
    }
}
$package = (New-Item -Path (Join-Path $root.FullName 'package') -ItemType Directory).FullName
foreach ($name in @('FortressAudit.sys', 'FortressAudit.inf')) {
    Move-Item -LiteralPath (Join-Path $root.FullName $name) -Destination $package
}
$sys = Join-Path $package 'FortressAudit.sys'
$inf = Join-Path $package 'FortressAudit.inf'
$cat = Join-Path $package 'FortressAudit.cat'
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
$thumbprint = $cert.Thumbprint
$cer = Join-Path $root.FullName 'FortressAudit-Lab.cer'
try {
    $null = Export-Certificate -Cert $cert -FilePath $cer
    foreach ($store in @('Cert:\LocalMachine\Root', 'Cert:\LocalMachine\TrustedPublisher')) {
        $null = Import-Certificate -FilePath $cer -CertStoreLocation $store
    }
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
} catch {
    foreach ($store in @('Cert:\LocalMachine\TrustedPublisher', 'Cert:\LocalMachine\Root', 'Cert:\CurrentUser\My')) {
        $certPath = Join-Path $store $thumbprint
        if (Test-Path -LiteralPath $certPath) { Remove-Item -LiteralPath $certPath }
    }
    throw
}
$hashes = @{}
foreach ($file in @($inf, $sys, $cat)) {
    $hashes[[IO.Path]::GetFileName($file)] = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
}
[pscustomobject]@{ GuestPackage = $package; CertificateThumbprint = $thumbprint; Expires = $cert.NotAfter; Hashes = $hashes }

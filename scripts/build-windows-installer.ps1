#Requires -Version 5.1
param(
    [Parameter(Mandatory)][string] $Compiler,
    [Parameter(Mandatory)][string] $VcRuntime,
    [string] $Commit = 'HEAD'
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'New-FortressRunDirectory.ps1')
Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1')
$root = Split-Path -Parent $PSScriptRoot
$Compiler = (Get-Item -LiteralPath $Compiler).FullName
$runtimeFile = Get-Item -LiteralPath $VcRuntime
if ($runtimeFile.Name -ne 'vcruntime140.dll' -or
    $runtimeFile.FullName -notmatch '\\VC\\Redist\\MSVC\\[^\\]+\\x64\\Microsoft\.VC\d+\.CRT\\vcruntime140\.dll$') {
    throw 'Select vcruntime140.dll from the licensed Visual Studio x64 VC Redistributable directory.'
}
foreach ($signedPath in @($Compiler, $runtimeFile.FullName)) {
    $signature = Get-AuthenticodeSignature -LiteralPath $signedPath
    $publisher = if ($signature.SignerCertificate) {
        $signature.SignerCertificate.GetNameInfo('SimpleName', $false)
    }
    $expected = if ($signedPath -eq $Compiler) {
        $publisher -ceq 'Pyrsys B.V.'
    } else {
        $publisher -cin @('Microsoft Corporation', 'Microsoft Windows Software Compatibility Publisher') -and
            $signature.SignerCertificate.Subject -match '(?:^|,\s*)O=Microsoft Corporation(?:,|$)'
    }
    if ($signature.Status -ne 'Valid' -or !$expected) {
        throw "Unexpected signature for $signedPath ($($signature.Status), $publisher)."
    }
}

Push-Location $root
try {
    $head = git rev-parse --verify HEAD
    $selected = git rev-parse --verify "$Commit^{commit}"
    if ($LASTEXITCODE -ne 0 -or $head -cne $selected -or (git status --porcelain --untracked-files=no)) {
        throw 'Build the installer from the requested commit and a clean tracked tree.'
    }
    $version = (Select-String -Path Cargo.toml -Pattern '^version = "([0-9]+\.[0-9]+\.[0-9]+)"$').Matches.Groups[1].Value
    if (!$version) { throw 'Cannot identify product version.' }
    $scratch = New-FortressRunDirectory -Parent (Join-Path $root '.fortress-test\stage96') -Purpose 'package'
    $payload = Join-Path $scratch 'payload'
    $null = New-Item -ItemType Directory -Path $payload
    $entries = @('fortress-service', 'fortress-gui', 'fortress-cli')
    $cargoArguments = @('build', '--locked', '--offline', '--release', '--target-dir',
        'target/release-validation', '--message-format=json-render-diagnostics')
    foreach ($entry in $entries) { $cargoArguments += @('-p', $entry) }
    $cargoOutput = & cargo @cargoArguments
    if ($LASTEXITCODE -ne 0) { throw 'Cargo release build failed.' }
    $cargoOutput | Set-Content -LiteralPath (Join-Path $scratch 'cargo.jsonl') -Encoding UTF8
    $artifacts = $cargoOutput | ForEach-Object { ConvertFrom-Json $_ } | Where-Object {
        $_.reason -eq 'compiler-artifact' -and $_.executable -and $_.target.kind -contains 'bin'
    }
    foreach ($entry in $entries) {
        $bin = @($artifacts | Where-Object { $_.target.name -ceq $entry })
        if ($bin.Count -ne 1) { throw "Cannot identify the exact Cargo executable for $entry." }
        Copy-Item -LiteralPath $bin[0].executable -Destination (Join-Path $payload "$entry.exe")
    }
    Copy-Item -LiteralPath $runtimeFile.FullName -Destination $payload
    $notice = Join-Path $payload 'NOTICE.txt'
    @(
        "Fortress $version Windows x64"
        "Source commit: $head"
        'Fortress GUI uses Slint under the Slint Royalty-Free License.'
        'Slint: https://slint.dev/'
        'Slint license: https://github.com/slint-ui/slint/blob/master/LICENSES/LicenseRef-Slint-Royalty-free-2.0.md'
        'Microsoft Visual C++ Runtime is provided under the Visual Studio redistribution terms.'
        'No kernel-mode component is included in this package.'
    ) | Set-Content -LiteralPath $notice -Encoding ASCII

    $files = @(Get-ChildItem -LiteralPath $payload -File | Sort-Object Name | ForEach-Object {
        Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256
    })
    $hashes = @{}
    foreach ($file in $files) { $hashes[[IO.Path]::GetFileName($file.Path)] = $file.Hash }
    $materials = Join-Path $scratch 'payload.sha256'
    $files | ForEach-Object { "$($_.Hash) *$([IO.Path]::GetFileName($_.Path))" } |
        Set-Content -LiteralPath $materials -Encoding ASCII
    $package = (Get-FileHash -LiteralPath $materials -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest = [ordered]@{
        commit = $head
        tree = (git rev-parse 'HEAD^{tree}')
        rustc = (rustc -Vv)
        target = 'x86_64-pc-windows-msvc'
        package = $package
        compiler = (Get-FileHash -LiteralPath $Compiler)
        cargoLock = (Get-FileHash -LiteralPath 'Cargo.lock')
        runtimeVersion = $runtimeFile.VersionInfo.FileVersion
        payload = $files
    }
    $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $scratch 'manifest.json') -Encoding UTF8
    if ((git rev-parse HEAD) -cne $head -or (git status --porcelain --untracked-files=no)) {
        throw 'Source tree changed while compiling.'
    }
    $compilerArguments = @("/O$scratch", "/DPayload=$payload", "/DPackageId=$package", "/DProductVersion=$version",
        "/DServiceHash=$($hashes['fortress-service.exe'])", "/DCliHash=$($hashes['fortress-cli.exe'])",
        "/DGuiHash=$($hashes['fortress-gui.exe'])", "/DCrtHash=$($hashes['vcruntime140.dll'])",
        "/DNoticeHash=$($hashes['NOTICE.txt'])", 'installers/windows/fortress.iss')
    & $Compiler @compilerArguments
    if ($LASTEXITCODE -ne 0) { throw "Installer compiler returned $LASTEXITCODE." }
    $setup = Join-Path $scratch "FORTRESS_Setup_v$version.exe"
    Get-FileHash -LiteralPath $setup -Algorithm SHA256 | Select-Object Hash,Path |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $scratch 'installer.sha256.json') -Encoding UTF8
    Get-Item -LiteralPath $setup
}
finally {
    Pop-Location
}

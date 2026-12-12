#Requires -Version 7
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release', 'Both')][string]$Configuration = 'Both',
    [switch]$Fetch,
    [switch]$Analyze,
    [string]$VisualStudioRoot,
    [string]$SdkRoot
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$kitVersion = '10.0.28000.0'
$msvcVersion = '14.53.36930'
$root = (New-Item -ItemType Directory -Path (Join-Path $repo 'target\wdk-nuget') -Force).FullName
$programFilesX86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
if (!$SdkRoot) { $SdkRoot = Join-Path $programFilesX86 'Windows Kits\10' }

function Get-PinnedPackage($Name, $Url, $Sha256, $Folder, $RequiredFile) {
    $archive = Join-Path $root $Name
    if (!(Test-Path -LiteralPath $archive)) {
        if (!$Fetch) { throw "Missing $Name. Use -Fetch to download the pinned Microsoft packages." }
        $partial = $archive + '.download'
        & curl.exe --fail --silent --show-error --location --output $partial $Url
        if ($LASTEXITCODE -ne 0) { throw "Download failed for $Name." }
        if ((Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash -ne $Sha256) {
            throw "Microsoft package SHA-256 mismatch for $Name."
        }
        Move-Item -LiteralPath $partial -Destination $archive
    }
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $Sha256) {
        throw "Microsoft package SHA-256 mismatch for $Name."
    }
    $extracted = Join-Path $root $Folder
    if (!(Test-Path -LiteralPath (Join-Path $extracted $RequiredFile))) {
        if (Test-Path -LiteralPath $extracted) { throw "Incomplete extraction at $extracted." }
        [IO.Compression.ZipFile]::ExtractToDirectory($archive, $extracted)
    }
    return $extracted
}

if (!$VisualStudioRoot) {
    $vswhere = Join-Path $programFilesX86 'Microsoft Visual Studio\Installer\vswhere.exe'
    $vswhereArgs = @('-latest', '-products', 'Microsoft.VisualStudio.Product.Community',
        '-requires', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64', '-property', 'installationPath')
    $VisualStudioRoot = & $vswhere @vswhereArgs
    if ($LASTEXITCODE -ne 0 -or !$VisualStudioRoot) {
        throw 'Supply VisualStudioRoot for a Visual Studio 2026 installation with the x64 C++ tools.'
    }
}
$vs = (Resolve-Path -LiteralPath $VisualStudioRoot).Path
$sdk = (Resolve-Path -LiteralPath $SdkRoot).Path
$msbuild = Join-Path $vs 'MSBuild\Current\Bin\amd64\MSBuild.exe'
$compiler = Join-Path $vs "VC\Tools\MSVC\$msvcVersion\bin\Hostx64\x64\cl.exe"
foreach ($file in @($msbuild, $compiler, (Join-Path $sdk "Include\$kitVersion\shared\ntdef.h"))) {
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing required tool or SDK file $file." }
}

$wdkPack = @(
    'microsoft.windows.wdk.x64.10.0.28000.3231.nupkg'
    'https://api.nuget.org/v3-flatcontainer/microsoft.windows.wdk.x64/10.0.28000.3231/microsoft.windows.wdk.x64.10.0.28000.3231.nupkg'
    '47BBA11323E1B3A5E2D3B2F1B055FD3BAFFB6D9A8F1055C325B714FB0A744666'
    'Microsoft.Windows.WDK.x64.10.0.28000.3231'
    'build\native\Microsoft.Windows.WDK.x64.props'
)
$wdk = Get-PinnedPackage @wdkPack
$integrationPack = @(
    'Microsoft.VisualStudio.WindowsDriverKit.Build.18.9.11915.232.vsix'
    'https://download.visualstudio.microsoft.com/download/pr/bb2a0130-3d29-484b-a4a0-eea5313ed282/fc94cb3a77269a0c5374ee08292cb6b5804af86da04112763566f666daccf15b/payload.vsix'
    'FC94CB3A77269A0C5374EE08292CB6B5804AF86DA04112763566F666DACCF15B'
    'vs-build'
    'Contents\MSBuild\Microsoft\VC\v180\Platforms\x64\PlatformToolsets\WindowsKernelModeDriver10.0\Toolset.targets'
)
$integration = Get-PinnedPackage @integrationPack
$spectreRelative = "Contents\VC\Tools\MSVC\$msvcVersion\lib\spectre\x64"
$spectrePack = @(
    'Microsoft.VC.14.53.CRT.x64.Desktop.spectre.base.vsix'
    'https://download.visualstudio.microsoft.com/download/pr/aad09a18-fd5d-45d3-91e5-9fc87e932d9f/dbfffd9712722279757be4fa86ee69cb3fda4862a5154215420637a2642a91b4/Microsoft.VC.14.53.CRT.x64.Desktop.spectre.base.vsix'
    'DBFFFD9712722279757BE4FA86EE69CB3FDA4862A5154215420637A2642A91B4'
    'vs-spectre'
    (Join-Path $spectreRelative 'libcmt.lib')
)
$spectre = Join-Path (Get-PinnedPackage @spectrePack) $spectreRelative

$targets = (New-Item -ItemType Directory -Path (Join-Path $root ('vc180-' + [Guid]::NewGuid().ToString('N')))).FullName
Copy-Item -Path (Join-Path $vs 'MSBuild\Microsoft\VC\v180\*') -Destination $targets -Recurse
Copy-Item -Path (Join-Path $integration 'Contents\MSBuild\Microsoft\VC\v180\*') -Destination $targets -Recurse -Force
$project = Join-Path $repo 'drivers\windows\FortressAudit.vcxproj'
$configurations = if ($Configuration -eq 'Both') { @('Debug', 'Release') } else { @($Configuration) }
foreach ($build in $configurations) {
    $buildArgs = @(
        $project, '/nologo', '/nr:false', '/m:1', '/v:minimal', '/t:Rebuild', '/p:Platform=x64'
        "/p:Configuration=$build", "/p:WindowsTargetPlatformVersion=$kitVersion", "/p:VCToolsVersion=$msvcVersion"
        "/p:VCTargetsPath=$targets\", "/p:FortressWdkRoot=$wdk", "/p:WindowsSdkDir=$sdk\"
        "/p:VCInstallDir=$vs\VC\", "/p:VC_LibraryPath_VC_Desktop_CurrentPlatform_spectre=$spectre"
    )
    if ($Analyze) { $buildArgs += '/p:RunCodeAnalysis=true' }
    & $msbuild @buildArgs
    if ($LASTEXITCODE -ne 0) { throw "Windows Driver Kit $build build exited with $LASTEXITCODE." }
    Get-FileHash -LiteralPath (Join-Path $repo "target\wdk\$build\FortressAudit.sys") -Algorithm SHA256
}

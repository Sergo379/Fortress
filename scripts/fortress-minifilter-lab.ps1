[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('PrepareInf', 'Stage', 'Remove')][string]$Action,
    [string]$Package,
    [ValidatePattern('^\d{5,6}(\.\d+)?$')][string]$AssignedAltitude,
    [ValidateSet('Legacy', '24H2')][string]$WindowsLayout = '24H2',
    [ValidatePattern('^oem\d+\.inf$')][string]$PublishedInf,
    [switch]$DedicatedVm
)

$ErrorActionPreference = 'Stop'
if ($Action -eq 'PrepareInf') {
    if (!$Package -or !$AssignedAltitude) { throw 'Provide the package directory and Microsoft-assigned altitude.' }
    $directory = Resolve-Path -LiteralPath $Package
    $inputInf = Join-Path $PSScriptRoot '..\drivers\windows\FortressAudit.inf.in'
    $registry = if ($WindowsLayout -eq '24H2') { 'Fortress.ParametersInstances' } else { 'Fortress.Instances' }
    (Get-Content -Raw -LiteralPath $inputInf).Replace('@INSTANCE_REGISTRY@', $registry).Replace(
        '@ASSIGNED_ALTITUDE@', $AssignedAltitude) |
        Set-Content -Encoding ascii -LiteralPath (Join-Path $directory 'FortressAudit.inf')
    return
}

if (!$DedicatedVm) { throw 'Use only in a dedicated authorized VM and pass -DedicatedVm.' }
if ($Action -eq 'Stage') {
    if (!$Package) { throw 'Provide the signed package directory.' }
    $directory = Resolve-Path -LiteralPath $Package
    $catalog = Join-Path $directory 'FortressAudit.cat'
    if ((Get-AuthenticodeSignature -LiteralPath $catalog).Status -ne 'Valid') { throw 'The catalog signature must be valid in the VM.' }
    pnputil.exe /add-driver (Join-Path $directory 'FortressAudit.inf') /install
    if ($LASTEXITCODE -ne 0) { throw "pnputil returned $LASTEXITCODE" }
} else {
    if (!$PublishedInf) { throw 'Provide the published name printed by the staging command.' }
    $entry = Get-WindowsDriver -Online -Driver $PublishedInf
    if ($entry.ProviderName -ne 'Fortress' -or [IO.Path]::GetFileName($entry.OriginalFileName) -ne 'FortressAudit.inf') {
        throw 'The published name does not identify the Fortress audit driver.'
    }
    fltmc.exe unload FortressAudit
    if ($LASTEXITCODE -ne 0) {
        $filters = fltmc.exe filters
        if ($LASTEXITCODE -ne 0 -or $filters -match '^\s*FortressAudit\s') { throw 'Could not confirm that the filter is unloaded.' }
    }
    pnputil.exe /delete-driver $PublishedInf /uninstall
    if ($LASTEXITCODE -ne 0) { throw "pnputil returned $LASTEXITCODE" }
}

#Requires -Version 5.1
[CmdletBinding()]
param([switch]$RequireWindowsPowerShell51)

$ErrorActionPreference = 'Stop'
if ($RequireWindowsPowerShell51 -and
    ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or
        $PSVersionTable.PSVersion.Minor -ne 1)) {
    throw 'Use Windows PowerShell 5.1 for the required desktop parser check.'
}

$scripts = @(Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -File -Filter '*.ps1')
$issues = @(foreach ($script in $scripts) {
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($script.FullName, [ref]$null, [ref]$errors)
    foreach ($parseError in $errors) {
        '{0}:{1}:{2} {3}: {4}' -f $script.Name, $parseError.Extent.StartLineNumber,
            $parseError.Extent.StartColumnNumber, $parseError.ErrorId, $parseError.Message
    }
})
if ($issues.Count -gt 0) {
    throw ($issues -join [Environment]::NewLine)
}
"PowerShell $($PSVersionTable.PSVersion) parsed $($scripts.Count) scripts."

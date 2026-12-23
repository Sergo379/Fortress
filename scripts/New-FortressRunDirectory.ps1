function New-FortressRunDirectory {
    param(
        [Parameter(Mandatory)][string] $Parent,
        [Parameter(Mandatory)][ValidatePattern('^[a-z][a-z0-9-]+$')][string] $Purpose
    )

    $null = [IO.Directory]::CreateDirectory($Parent)
    $stamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture)
    for ($sequence = 1; $sequence -le 999; $sequence++) {
        $path = Join-Path $Parent ('{0}-{1}-{2:000}' -f $Purpose, $stamp, $sequence)
        try {
            return (New-Item -ItemType Directory -Path $path -ErrorAction Stop).FullName
        } catch [IO.IOException] {
            if (!(Test-Path -LiteralPath $path)) { throw }
        }
    }
    throw "Could not reserve a directory for $Purpose at $stamp."
}

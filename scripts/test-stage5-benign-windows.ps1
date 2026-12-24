#Requires -Version 7
param(
    [string] $BinaryDirectory = (Join-Path $PSScriptRoot '../target/release'),
    [string] $RustCompiler = (Join-Path $env:USERPROFILE '.cargo/bin/rustc.exe')
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'New-FortressRunDirectory.ps1')
$binary=(Resolve-Path -LiteralPath $BinaryDirectory).Path
$run = Get-Item -LiteralPath (New-FortressRunDirectory -Parent (Join-Path $PSScriptRoot '../.fortress-test') -Purpose 'stage5-benign')
$id = $run.Name
$repository=New-Item -ItemType Directory -Path (Join-Path $run.FullName 'repo')
$build=New-Item -ItemType Directory -Path (Join-Path $run.FullName 'build')
$endpoint="benign-$id"
$cli=Join-Path $binary 'fortress-cli.exe'

function Test-Git([string[]] $Arguments) {
    & git -C $repository.FullName -c user.name=Fixture -c user.email=fixture@example.invalid @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Fixture Git operation failed: $Arguments" }
}
function Rpc([string[]] $Arguments) {
    $response=& $cli --endpoint $endpoint --json @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Fortress request failed: $Arguments" }
    ($response | ConvertFrom-Json).data
}
function Wait-Watch([string] $Directory) {
    $clock=[Diagnostics.Stopwatch]::StartNew()
    do {
        $state=Rpc @('directories','show',$Directory)
        if ($state.summary.state -eq 'watching') {return}
        Start-Sleep -Milliseconds 30
    } while ($clock.Elapsed.TotalSeconds -lt 10)
    throw 'Fixture watcher did not start.'
}
function Wait-Risk([string] $Directory) {
    $clock=[Diagnostics.Stopwatch]::StartNew()
    do {
        $state=Rpc @('risk','directory',$Directory)
        $window=$state.assessment.windows[1]
        if ($state.telemetry.normalized -gt 0 -and ($window.creates+$window.modifies+$window.removes+$window.renames) -gt 0) {
            return $state
        }
        Start-Sleep -Milliseconds 35
    } while ($clock.Elapsed.TotalSeconds -lt 5)
    throw 'No fixture events reached the analyzer.'
}

Test-Git @('init','--initial-branch=main','--quiet')
foreach ($index in 1..24) {
    [IO.File]::WriteAllText((Join-Path $repository.FullName "fixture-$index.txt"),"branch main $index")
}
Test-Git @('add','--','.')
Test-Git @('commit','-qm','Fixture main')
Test-Git @('switch','--quiet','-c','alternate')
foreach ($index in 1..24) {
    [IO.File]::WriteAllText((Join-Path $repository.FullName "fixture-$index.txt"),"alternate branch fixture text $index")
}
Test-Git @('add','--','.')
Test-Git @('commit','-qm','Fixture alternate')
Test-Git @('switch','--quiet','main')
$program=Join-Path $build.FullName 'fixture.rs'
[IO.File]::WriteAllText($program,'fn main() { println!("Synthetic Fortress build fixture"); }')

$service=$null
try {
    $config=[Diagnostics.ProcessStartInfo]::new((Join-Path $binary 'fortress-service.exe'))
    $config.UseShellExecute=$false
    $config.CreateNoWindow=$true
    $config.RedirectStandardInput=$true
    $config.RedirectStandardOutput=$true
    $config.RedirectStandardError=$true
    foreach ($argument in @('run','--state-dir',(Join-Path $run.FullName 'state'),'--endpoint',$endpoint,'--owner-control','--stop-on-eof')) {
        $config.ArgumentList.Add($argument)
    }
    $service=[Diagnostics.Process]::Start($config)
    $ready=$service.StandardOutput.ReadLineAsync()
    if (!$ready.Wait([TimeSpan]::FromSeconds(10)) -or $ready.Result -ne 'service_state=running') { throw 'Service did not start.' }
    $repoId=(Rpc @('directories','add',$repository.FullName,'--recursive','--exclude','.git')).id
    $buildId=(Rpc @('directories','add',$build.FullName,'--recursive')).id
    Wait-Watch $repoId
    Wait-Watch $buildId
    $clock=[Diagnostics.Stopwatch]::StartNew()
    Test-Git @('switch','--quiet','alternate')
    $gitMs=$clock.Elapsed.TotalMilliseconds
    $clock.Restart()
    & $RustCompiler --crate-name fortress_stage5_fixture --out-dir $build.FullName $program
    if ($LASTEXITCODE -ne 0) { throw 'Synthetic Rust compilation failed.' }
    $buildMs=$clock.Elapsed.TotalMilliseconds
    $git=Wait-Risk $repoId
    $compilation=Wait-Risk $buildId
    [ordered]@{
        branch_switch_ms=[math]::Round($gitMs,2); compile_ms=[math]::Round($buildMs,2)
        branch_switch_score=$git.assessment.score; compile_score=$compilation.assessment.score
        branch_switch_telemetry=$git.telemetry; compiler_telemetry=$compilation.telemetry
    } | ConvertTo-Json -Depth 5
} finally {
    if ($null -ne $service) {
        if (!$service.HasExited) {
            $service.StandardInput.Close()
            if (!$service.WaitForExit(3000)) { Stop-Process -InputObject $service; $service.WaitForExit() }
        }
        $service.Dispose()
    }
}

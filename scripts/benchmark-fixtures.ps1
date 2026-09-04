[CmdletBinding()]
param(
    [string]$Output = 'artifacts/benchmarks/fixtures',
    [int]$Iterations = 7,
    [int]$Warmups = 2
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $logDirectory = 'artifacts/logs'
    New-Item -ItemType Directory -Force -Path $logDirectory | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $logPath = Join-Path $logDirectory "benchmark-$stamp.log"
    $stdoutPath = Join-Path $logDirectory "benchmark-$stamp.stdout.log"
    if ($Output.Contains('"')) {
        throw 'Output may not contain a double quote.'
    }
    $cargoPath = (Get-Command cargo -ErrorAction Stop).Source
    $cargoArguments = @(
        'run', '--release', '--bin', 'piper-bench', '--',
        '--input', 'datasets/fixtures',
        '--output', ('"{0}"' -f $Output),
        '--iterations', $Iterations,
        '--warmups', $Warmups,
        '--force'
    )
    $previousRustLog = $env:RUST_LOG
    $env:RUST_LOG = 'info'
    $benchmarkProcess = Start-Process `
        -FilePath $cargoPath `
        -ArgumentList $cargoArguments `
        -WorkingDirectory $root `
        -WindowStyle Hidden `
        -Wait `
        -PassThru `
        -RedirectStandardOutput $stdoutPath `
        -RedirectStandardError $logPath
    if ($null -eq $previousRustLog) {
        Remove-Item Env:RUST_LOG -ErrorAction SilentlyContinue
    }
    else {
        $env:RUST_LOG = $previousRustLog
    }
    if (Test-Path -LiteralPath $stdoutPath) {
        Get-Content -LiteralPath $stdoutPath
    }
    if ($benchmarkProcess.ExitCode -ne 0) {
        throw "benchmark failed; diagnostics are in $logPath"
    }
    Write-Host "Diagnostic log: $logPath"
    Write-Host "Command output log: $stdoutPath"
}
finally {
    Pop-Location
}

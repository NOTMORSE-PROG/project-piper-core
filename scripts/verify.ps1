[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    cargo fmt --all -- --check
    if ($LASTEXITCODE -ne 0) { throw 'cargo fmt check failed' }
    cargo clippy --workspace --all-targets --locked -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw 'cargo clippy failed' }
    cargo test --workspace --locked --message-format=json
    if ($LASTEXITCODE -ne 0) { throw 'cargo test failed' }
    cargo clippy --workspace --all-targets --locked --features piper-bench/benchmark-ablation -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw 'feature-enabled cargo clippy failed' }
    cargo test --workspace --locked --features piper-bench/benchmark-ablation --message-format=json
    if ($LASTEXITCODE -ne 0) { throw 'feature-enabled cargo test failed' }
    Write-Host 'All Piper verification gates passed.'
}
finally {
    Pop-Location
}

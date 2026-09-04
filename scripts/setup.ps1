[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw 'Rust/Cargo is required. Install it from https://rustup.rs/.'
    }
    cargo fetch --locked
    if ($LASTEXITCODE -ne 0) { throw 'cargo fetch failed' }
    Write-Host 'Piper workspace setup complete. Run scripts/verify.ps1 next.'
}
finally {
    Pop-Location
}

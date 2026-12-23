$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (Test-Path ".tools/cargo/bin/cargo.exe") {
    $env:CARGO_HOME="$PWD\.tools\cargo"
    $env:RUSTUP_HOME="$PWD\.tools\rustup"
    $env:PATH="$env:CARGO_HOME\bin;$env:PATH"
}
New-Item -ItemType Directory -Path dist -Force | Out-Null
cargo build --locked -j 2
if ($LASTEXITCODE) { exit $LASTEXITCODE }
if (Get-Command strip.exe -ErrorAction SilentlyContinue) {
    strip.exe -o dist/HotSoul.exe target/debug/HotSoul.exe
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
} else { Copy-Item target/debug/HotSoul.exe dist/HotSoul.exe }

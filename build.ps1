$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (Test-Path ".tools/cargo/bin/cargo.exe") {
    $env:CARGO_HOME="$PWD\.tools\cargo"
    $env:RUSTUP_HOME="$PWD\.tools\rustup"
    $env:PATH="$env:CARGO_HOME\bin;$env:PATH"
}
New-Item -ItemType Directory -Path dist -Force | Out-Null
cargo build --locked --release --target-dir target -j 2
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$binary = 'target/release/HotSoul.exe'
if (Get-Command strip.exe -ErrorAction SilentlyContinue) {
    strip.exe -o target/release/HotSoul.stripped $binary
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    $binary = 'target/release/HotSoul.stripped'
}
Copy-Item -LiteralPath $binary -Destination dist/HotSoul.exe -Force
Write-Output "Built $PSScriptRoot\dist\HotSoul.exe"

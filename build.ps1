param(
    [string]$Target,
    [ValidateRange(1, 128)][int]$Jobs = 2
)

$ErrorActionPreference = 'Stop'
$previous = @{}
foreach ($key in 'CARGO_HOME', 'RUSTUP_HOME', 'PATH', 'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS') {
    $previous[$key] = [Environment]::GetEnvironmentVariable($key)
}
Push-Location -LiteralPath $PSScriptRoot
try {
    if (Test-Path -LiteralPath '.tools/cargo/bin/cargo.exe') {
        $env:CARGO_HOME = Join-Path $PWD '.tools/cargo'
        $env:RUSTUP_HOME = Join-Path $PWD '.tools/rustup'
        $env:PATH = "$env:CARGO_HOME\bin;$env:PATH"
    }
    $hostLine = rustc -vV | Where-Object { $_ -like 'host: *' }
    if ($LASTEXITCODE -or !$hostLine) { throw 'Could not detect the Rust host toolchain.' }
    $native = $hostLine.Substring(6).Trim()
    if (!$Target) { $Target = $native }
    if ($Target -notmatch '^[a-zA-Z0-9_]+(-[a-zA-Z0-9_]+)+$') { throw 'Invalid Rust target.' }

    if ($Target -like '*-windows-msvc') {
        # Explicit --target keeps static CRT flags away from host proc macros.
        if ($env:CARGO_ENCODED_RUSTFLAGS) {
            $env:CARGO_ENCODED_RUSTFLAGS += "$([char]31)-C$([char]31)target-feature=+crt-static"
        } else {
            # Even an empty encoded variable takes precedence over RUSTFLAGS.
            Remove-Item -LiteralPath Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue
            $env:RUSTFLAGS = "$env:RUSTFLAGS -C target-feature=+crt-static".Trim()
        }
    }
    cargo build --locked --release --target $Target --target-dir target -j $Jobs
    if ($LASTEXITCODE) { throw "Cargo failed for $Target (exit $LASTEXITCODE)." }

    $name = if ($Target -like '*-windows-*') { 'HotSoul.exe' } else { 'HotSoul' }
    $dest = if ($Target -eq $native) { 'dist' } else { "dist/$Target" }
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    # Cargo strips release symbols with the matching toolchain.
    Copy-Item -LiteralPath "target/$Target/release/$name" -Destination "$dest/$name" -Force
    Write-Output "Built $((Resolve-Path -LiteralPath "$dest/$name").Path)"
} finally {
    Pop-Location
    foreach ($key in $previous.Keys) {
        if ($null -eq $previous[$key]) {
            Remove-Item -LiteralPath "Env:$key" -ErrorAction SilentlyContinue
        } else {
            [Environment]::SetEnvironmentVariable($key, $previous[$key])
        }
    }
}

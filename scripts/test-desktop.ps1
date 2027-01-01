# Standalone executable checks using sample data only. Never starts sharing.
param(
    [string]$Executable = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\HotSoul.exe'),
    [switch]$SkipTray,
    [switch]$CoreOnly
)
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path -LiteralPath $Executable).Path
$oldRoot = $env:LOCALAPPDATA
$oldScale = $env:SLINT_SCALE_FACTOR
$run = Join-Path ([IO.Path]::GetTempPath()) ("HotSoul-check-" + [Guid]::NewGuid().ToString("N"))

function Invoke-HotSoulCheck {
    param([string]$Arguments)
    $process = Start-Process -FilePath $exe -ArgumentList $Arguments -WindowStyle Hidden -PassThru
    try {
        if (!$process.WaitForExit(30000)) {
            $process.Kill()
            throw "Timed out running $Arguments"
        }
        if ($process.ExitCode -ne 0) {
            throw "$Arguments failed with exit code $($process.ExitCode)"
        }
        Write-Output "Passed $Arguments"
    } finally {
        $process.Dispose()
    }
}

try {
    $env:LOCALAPPDATA = $run
    Invoke-HotSoulCheck '--core-check'
    if (!$CoreOnly) {
        foreach ($scale in '1', '1.25', '1.5') {
            $env:SLINT_SCALE_FACTOR = $scale
            $env:LOCALAPPDATA = Join-Path $run $scale
            Write-Output "Display scale $scale"
            Invoke-HotSoulCheck '--check'
            Invoke-HotSoulCheck '--portable --check'
            $images = Join-Path $env:LOCALAPPDATA 'HotSoul\Diagnostics'
            foreach ($image in 'compact', 'compact-live', 'expanded', 'dhcp', 'sources', 'warp', 'long-header', 'copied', 'source-offline', 'devices', 'limits', 'router-limits', 'approval', 'light', 'rename', 'inspection', 'diagnostics', 'advanced-closed', 'corporate-settings', 'corporate-settings-error', 'corporate-devices', 'corporate-diagnostics', 'qr', 'portable') {
                $file = Get-Item -LiteralPath (Join-Path $images "$image.png")
                if ($file.Length -eq 0) { throw "Empty screenshot $image" }
            }
        }
        if (!$SkipTray) { Invoke-HotSoulCheck '--check --tray-check' }
    }
} finally {
    $env:LOCALAPPDATA = $oldRoot
    $env:SLINT_SCALE_FACTOR = $oldScale
    Write-Output "Check output in $run"
}

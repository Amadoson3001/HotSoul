$ErrorActionPreference = 'Stop'
$exe = Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\HotSoul.exe'
if (!(Test-Path -LiteralPath $exe)) { throw "Executable not found: $exe" }

$watch = [Diagnostics.Stopwatch]::StartNew()
$app = Start-Process -FilePath $exe -ArgumentList '--check' -WindowStyle Hidden -PassThru
try {
    if (!$app.WaitForInputIdle(12000)) { throw 'No idle signal' }
    $startup = $watch.ElapsedMilliseconds
    if (!$app.WaitForExit(15000) -or $app.ExitCode -ne 0) { throw "Check failed $($app.ExitCode)" }
} finally {
    if ($app -and !$app.HasExited) { $app.Kill() }
}
Write-Output "Launch to input idle: $startup ms"
$checkLog = Join-Path $env:LOCALAPPDATA 'HotSoul\Diagnostics\check.log'
if (Test-Path -LiteralPath $checkLog) {
    Get-Content -LiteralPath $checkLog
} else {
    Write-Warning "Check log not found: $checkLog"
}

$app = Start-Process -FilePath $exe -PassThru -WindowStyle Hidden
try {
    Start-Sleep -Seconds 2
    $app.Refresh()
    if ($app.HasExited) { throw "HotSoul exited prematurely with code $($app.ExitCode)." }
    $cpu = $app.TotalProcessorTime
    $watch.Restart()
    Start-Sleep -Seconds 8
    $app.Refresh()
    if ($app.HasExited) { throw "HotSoul exited during sampling with code $($app.ExitCode)." }
    $elapsed = [Math]::Max(0.001, $watch.Elapsed.TotalSeconds)
    [PSCustomObject]@{
        WorkingSetMiB = [Math]::Round($app.WorkingSet64 / 1MB, 1)
        PrivateMiB    = [Math]::Round($app.PrivateMemorySize64 / 1MB, 1)
        CpuPercent    = [Math]::Round(100 * ($app.TotalProcessorTime - $cpu).TotalSeconds / ($elapsed * [Environment]::ProcessorCount), 2)
    }
} finally {
    if ($app -and !$app.HasExited) {
        $null = $app.CloseMainWindow()
        if (!$app.WaitForExit(3000)) { $app.Kill() }
    }
}

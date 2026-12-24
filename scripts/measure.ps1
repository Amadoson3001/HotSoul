$ErrorActionPreference='Stop'
$exe = Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\HotSoul.exe'
$watch=[Diagnostics.Stopwatch]::StartNew()
$app=Start-Process -FilePath $exe -ArgumentList '--check' -WindowStyle Hidden -PassThru
if (!$app.WaitForInputIdle(12000)) { throw 'No idle signal' }
$startup=$watch.ElapsedMilliseconds
if (!$app.WaitForExit(15000) -or $app.ExitCode -ne 0) { throw "Check failed $($app.ExitCode)" }
"Launch to input idle: $startup ms"
Get-Content -LiteralPath (Join-Path $env:LOCALAPPDATA 'HotSoul\Diagnostics\check.log')
$app=Start-Process -FilePath $exe -PassThru -WindowStyle Hidden
try {
    Start-Sleep -Seconds 2
    $app.Refresh()
    $cpu=$app.TotalProcessorTime
    $watch.Restart()
    Start-Sleep -Seconds 8
    $app.Refresh()
    [PSCustomObject]@{
        WorkingSetMiB=[Math]::Round($app.WorkingSet64 / 1MB,1)
        PrivateMiB=[Math]::Round($app.PrivateMemorySize64 / 1MB,1)
        CpuPercent=[Math]::Round(100*($app.TotalProcessorTime-$cpu).TotalSeconds/($watch.Elapsed.TotalSeconds*[Environment]::ProcessorCount),2)
    }
} finally {
    if (!$app.HasExited) { $null=$app.CloseMainWindow() }
}

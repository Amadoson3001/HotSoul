# Isolated TCP loopback traffic through the Rust gateway. No radio or external requests.
param([ValidateRange(1,100)][int]$Runs=5,[switch]$Release)
$ErrorActionPreference='Stop'
Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
try {
    $options=@('test','--locked','--offline','--lib','--no-run','--message-format=json')
    if ($Release) {$options+='--release'}
    $artifacts=& cargo @options
    if ($LASTEXITCODE) {throw 'Failed to build the gateway test harness.'}
    $exe=$artifacts | ConvertFrom-Json | Where-Object { $_.reason -eq 'compiler-artifact' -and $_.executable -and $_.profile.test } | Select-Object -Last 1 -ExpandProperty executable
    if (!$exe) {throw 'Gateway test executable not found.'}
    for ($i=1;$i -le $Runs;$i++) {
        $start=[Diagnostics.ProcessStartInfo]::new()
        $start.FileName=$exe
        $start.Arguments='bulk_download --ignored --nocapture'
        $start.UseShellExecute=$false
        $start.CreateNoWindow=$true
        $start.RedirectStandardOutput=$true
        $proc=[Diagnostics.Process]::Start($start)
        try {
            $log=$proc.StandardOutput.ReadToEndAsync()
            $peak=0
            $cpu=0
            while (!$proc.WaitForExit(15)) {
                $proc.Refresh()
                if (!$proc.HasExited) {
                    $peak=[Math]::Max([long]$peak,$proc.WorkingSet64)
                    $cpu=$proc.TotalProcessorTime.TotalMilliseconds
                }
            }
            if ($proc.ExitCode -ne 0 -or $log.Result -notmatch '([0-9.]+) Mbps') {throw "Benchmark failed. $($log.Result)"}
            [pscustomobject]@{Run=$i;Mbps=[double]$Matches[1];SampledCPUms=$cpu;SampledPeakMiB=[Math]::Round($peak/1MB,2)}
        } finally { $proc.Dispose() }
    }
} finally {Pop-Location}

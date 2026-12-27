$ErrorActionPreference='Stop'
$old=$env:LOCALAPPDATA
$run=Join-Path ([IO.Path]::GetTempPath()) ("HotSoul-management-"+[guid]::NewGuid())
$manage=Join-Path $PSScriptRoot manage.ps1
try {
    $env:LOCALAPPDATA=$run
    $dir=Join-Path $run HotSoul
    [void][IO.Directory]::CreateDirectory($dir)
    $cfg=Join-Path $dir config.ini
    $rules=Join-Path $dir router.rules
    $export=Join-Path $run sample.ini
    $sample="choice=Ethernet theme=1 custom=true windows_dhcp=false mobile=false target_band=0 keep_band=false first=100 last=180 hours=12 dns=1.1.1.1 prefer_hotspot_graph=true last_ssid=Example".Replace(" ",[Environment]::NewLine)
    [IO.File]::WriteAllText($cfg,$sample)
    & $manage SaveProfile -Name sample
    & $manage Export -Path $export
    [IO.File]::WriteAllText($cfg,'changed')
    & $manage UseProfile -Name sample
    if ([IO.File]::ReadAllText($cfg) -ne $sample -or [IO.File]::ReadAllText("$cfg.bak") -ne 'changed') {throw 'Profile restore failed.'}
    & $manage Import -Path $export
    foreach ($bad in 'first=200','dns=127.0.0.1','hours=999') {
        [IO.File]::WriteAllText($export,($sample -replace "(?m)^$($bad.Split('=')[0])=.*$",$bad))
        $rejected=$false
        try { & $manage Import -Path $export } catch { $rejected=$true }
        if (!$rejected -or [IO.File]::ReadAllText($cfg) -ne $sample) {throw "Accepted $bad"}
    }
    [IO.File]::WriteAllText($rules,"02:00:00:00:00:01 -1 0 0 0 0 0")
    & $manage RequireApproval
    if (![IO.File]::ReadAllText($rules).StartsWith('approval')) {throw 'Approval missing.'}
    & $manage AllowNew
    if ([IO.File]::ReadAllText($rules) -ne '02:00:00:00:00:01 -1 0 0 0 0 0') {throw 'Rule lost.'}
    function Get-NetAdapter { param([switch]$IncludeHidden,$ErrorAction)
        [pscustomobject]@{HardwareInterface=$true;InterfaceType=71;DriverVersion='1.2';ifIndex=1}
        [pscustomobject]@{InterfaceDescription='Wi-Fi Direct';Status='Up';ifIndex=2}
    }
    function Get-NetIPAddress {param($AddressFamily,$ErrorAction) [pscustomobject]@{InterfaceIndex=2;IPAddress='192.168.137.1';AddressState='Preferred'} }
    function Get-NetUDPEndpoint {param($ErrorAction) [pscustomobject]@{LocalAddress='192.168.137.1';LocalPort=53} }
    function Get-NetConnectionProfile {param($ErrorAction) [pscustomobject]@{InterfaceAlias='Ethernet';IPv4Connectivity='Internet'} }
    function Get-Service { param($Name,$ErrorAction) [pscustomobject]@{Status='Running'} }
    $status=& $manage Diagnostics
    if ($status.WiFiAdapters -ne 1 -or $status.HotspotIPv4Addresses -ne 1 -or $status.WindowsIPv4 -ne 'Internet' -or $status.DNS -ne 'Windows listener found') {throw 'Diagnostic mismatch.'}
    & $manage Login -HoursUtc 8-18 -Recover -VpnOnly -WhatIf
    & $manage Updates -WhatIf
    Write-Output 'Passed management checks'
} finally {
    $env:LOCALAPPDATA=$old
}

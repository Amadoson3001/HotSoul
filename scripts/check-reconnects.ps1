# Run with a single phone on the Rust hotspot. Windows does not include a
# client identifier in event 11004, so these results cover the whole adapter.
param(
    [ValidateRange(0, 1800)][int]$WatchSeconds = 300,
    [ValidateRange(1, 1440)][int]$HistoryMinutes = 10,
    [string]$GatewayAddress
)
$ErrorActionPreference = 'Stop'
$adapter = @(Get-NetAdapter -IncludeHidden | Where-Object {
    $_.Status -eq 'Up' -and $_.InterfaceDescription -like '*Wi-Fi Direct*'
})
if ($GatewayAddress) {
    $gateway = Get-NetIPAddress -IPAddress $GatewayAddress -AddressFamily IPv4
    $adapter = @($adapter | Where-Object { $_.InterfaceIndex -in $gateway.InterfaceIndex })
}
if ($adapter.Count -ne 1) { throw 'Start one hotspot or specify -GatewayAddress from the dashboard.' }
$adapter = $adapter[0]
$id = [guid]$adapter.InterfaceGuid
$log = 'Microsoft-Windows-WLAN-AutoConfig/Operational'
$start = Get-Date
if ($WatchSeconds) {
    Write-Output "Keep one phone connected for $WatchSeconds seconds."
    Start-Sleep -Seconds $WatchSeconds
}
$filter = @{LogName=$log; Id=20020,11004,8006,8007; StartTime=$start.AddMinutes(-$HistoryMinutes)}
$events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop | Sort-Object RecordId)
$joined = $null
$drops = 0
$restarts = 0
foreach ($event in $events) {
    $fields = ([xml]$event.ToXml()).Event.EventData.Data
    $guidField = $fields | Where-Object { $_.Name -in 'DeviceGuid','InterfaceGuid' }
    if (!$guidField -or [guid]$guidField.InnerText -ne $id) { continue }
    $time = $event.TimeCreated
    $inWindow = !$WatchSeconds -or $time -ge $start
    switch ($event.Id) {
        20020 { $joined = $time; Write-Output "$time  Client authenticated" }
        11004 {
            if ($inWindow) { $drops++ }
            $elapsed = if ($joined) { ' after {0:N1}s' -f ($time - $joined).TotalSeconds } else { '' }
            Write-Output "$time  Wireless security stopped$elapsed"
            $joined = $null
        }
        default {
            if ($inWindow) { $restarts++ }
            Write-Output "$time  Hosted network event $($event.Id)"
            $joined = $null
        }
    }
}
Write-Output "Observed $drops security stops and $restarts hosted network changes in the test window."
if ($drops -or $restarts) { exit 1 }
if (!$joined -or ($WatchSeconds -and $joined -gt $start)) {
    Write-Warning 'No authenticated client observed for the entire window. Reconnect one phone before testing.'
    exit 2
}

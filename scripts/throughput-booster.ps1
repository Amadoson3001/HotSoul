[CmdletBinding(SupportsShouldProcess)]
param([switch]$Disable)

$ErrorActionPreference = 'Stop'
$cards = @(Get-NetAdapter -Physical | Where-Object {
    $_.InterfaceDescription -eq 'Intel(R) Dual Band Wireless-AC 8265'
})
if ($cards.Count -ne 1) { throw 'Expected exactly one Intel Wireless-AC 8265.' }
$card = $cards[0]
$key = 'ThroughputBoosterEnabled'
$value = if ($Disable) { '0' } else { '1' }
$setting = Get-NetAdapterAdvancedProperty -Name $card.Name -RegistryKeyword $key
if (!$setting -or $setting.ValidRegistryValues -notcontains $value) { throw 'Unsupported driver setting.' }
Write-Output "Current Throughput Booster setting is $($setting.DisplayValue)."
if ($setting.RegistryValue -and $setting.RegistryValue[0] -eq $value) {
    Write-Output "Throughput Booster is already $($setting.DisplayValue)."
    return
}
if (!$PSCmdlet.ShouldProcess($card.Name, "Set Throughput Booster to $value and restart Wi-Fi")) { return }
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an administrator PowerShell window.'
}
if ($card.Status -ne 'Disconnected' -or (Get-NetAdapter -IncludeHidden | Where-Object {
    $_.InterfaceDescription -like '*Wi-Fi Direct*' -and $_.Status -eq 'Up'
})) {
    throw 'Stop hotspot sharing and disconnect Wi-Fi before running this script. Leave Ethernet connected.'
}
Set-NetAdapterAdvancedProperty -Name $card.Name -RegistryKeyword $key -RegistryValue $value -NoRestart -Confirm:$false
Restart-NetAdapter -Name $card.Name -Confirm:$false
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 500
    $current = Get-NetAdapter -Name $card.Name -ErrorAction SilentlyContinue
    if ($current -and $current.InterfaceGuid -eq $card.InterfaceGuid -and $current.Status -in 'Up', 'Disconnected') {
        $result = Get-NetAdapterAdvancedProperty -Name $card.Name -RegistryKeyword $key
        if (!$result -or !$result.RegistryValue -or $result.RegistryValue[0] -ne $value) {
            throw 'Driver did not retain the requested setting.'
        }
        Write-Output "Throughput Booster is $($result.DisplayValue). You can start HotSoul again."
        return
    }
}
throw 'Wi-Fi did not return within 20 seconds. Check the adapter before starting HotSoul.'

# Embedded in HotSoul. Compat can request one 5 to 2.4 GHz transition.
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$requested = [Console]::ReadLine()
if ($requested -notin '24','5') { exit 1 }
$description = 'Intel(R) Dual Band Wireless-AC 8265'
$id = $null
$name = $null
$previous = @{}
$changes = @{}
$ready = $false
function Read-RadioProperties([string[]]$keys) {
    $values = @{}
    foreach ($prop in (Get-NetAdapterAdvancedProperty -Name $name -RegistryKeyword $keys)) {
        if ($prop.InterfaceDescription -ne $description) { throw 'Adapter changed.' }
        $values[$prop.RegistryKeyword]=$prop
    }
    if ($values.Count -ne $keys.Length) { throw 'Missing Intel radio setting.' }
    return $values
}
function Set-RadioProperty([string]$key, [string]$value) {
    Set-NetAdapterAdvancedProperty -Name $name -RegistryKeyword $key -RegistryValue $value -NoRestart -Confirm:$false
}
function Restart-Radio {
    Restart-NetAdapter -Name $name -Confirm:$false
    for ($i=0;$i -lt 40;$i++) {
        $current = Get-NetAdapter -Name $name -ErrorAction SilentlyContinue
        if ($null -ne $current -and $current.InterfaceGuid -eq $id -and $current.Status -in 'Disconnected','Up') { return }
        Start-Sleep -Milliseconds 250
    }
    throw 'Wi-Fi restart timed out.'
}
function Apply-RadioBand([string]$band) {
    $mode = if ($band -eq '24') { '32' } else { '17' }
    $width = if ($band -eq '24') { 'ChannelWidth24' } else { 'ChannelWidth52' }
    $adapters=Get-NetAdapter -IncludeHidden
    $cards=@($adapters | Where-Object { $_.HardwareInterface -and $_.InterfaceDescription -eq $description })
    if ($cards.Count -ne 1) {throw 'Band switch needs one Intel 8265.'}
    if ($null -ne $script:id -and $cards[0].InterfaceGuid -ne $script:id) {throw 'Adapter changed.'}
    $script:name=$cards[0].Name
    $script:id=$cards[0].InterfaceGuid
    if ($name -match '[*?\[\]]' -or $cards[0].Status -ne 'Disconnected') {throw 'Disconnect Wi-Fi first. Keep Ethernet.'}
    if ($adapters | Where-Object { $_.InterfaceDescription -like '*Wi-Fi Direct*' -and $_.Status -eq 'Up' }) {throw 'Wi-Fi Direct already in use.'}
    $wanted=@{WirelessMode=$mode}
    $wanted[$width]='1'
    if ($band -eq '24') { $wanted['FatChannelIntolerant']='0' }
    $before=Read-RadioProperties -keys @($wanted.Keys)
    foreach ($key in $wanted.Keys) {
        $prop=$before[$key]
        if ($null -eq $prop.RegistryValue -or $prop.RegistryValue.Count -eq 0) {throw 'Missing Intel radio setting.'}
        $curVal=[string]$prop.RegistryValue[0]
        if ($prop.ValidRegistryValues -notcontains $wanted[$key]) {throw 'Unsupported Intel radio mode.'}
        if ($changes.ContainsKey($key) -and $curVal -ne $changes[$key]) {throw 'Radio setting changed externally.'}
        if (!$previous.ContainsKey($key)) { $previous[$key]=$curVal }
    }
    $restart=$false
    foreach ($key in $wanted.Keys) {
        if ([string]$before[$key].RegistryValue[0] -ne $wanted[$key]) {
            Set-RadioProperty $key $wanted[$key]
            $changes[$key]=$wanted[$key]
            $restart=$true
        }
    }
    if ($restart) {
        Restart-Radio
        $after=Read-RadioProperties -keys @($wanted.Keys)
        foreach ($key in $wanted.Keys) {
            if ([string]$after[$key].RegistryValue[0] -ne $wanted[$key]) {throw 'Radio mode rejected.'}
        }
    }
    [Console]::WriteLine('READY')
}
try {
    Apply-RadioBand $requested
    $ready=$true
    # EOF releases settings even if the desktop process crashes.
    while ($null -ne ($next=[Console]::ReadLine())) {
        if ($requested -eq '5' -and $next -eq '24') {
            $requested='24'
            Apply-RadioBand $requested
        } elseif ($next -eq 'CHECK') {
            $card=Get-NetAdapter -Name $name
            if ($null -eq $card -or $card.InterfaceGuid -ne $id -or $card.Status -ne 'Disconnected') {throw 'Wi-Fi changed. Disconnect and retry.'}
            $settings=Read-RadioProperties -keys @($previous.Keys)
            foreach ($key in $previous.Keys) {
                $expected=if ($changes.ContainsKey($key)) { $changes[$key] } else { $previous[$key] }
                if ([string]$settings[$key].RegistryValue[0] -ne $expected) { throw 'Wi-Fi settings changed. Retry.' }
            }
            [Console]::WriteLine('READY')
        } else { break }
    }
} catch {
    [Console]::WriteLine($_.Exception.Message)
} finally {
    if ($changes.Count) {
        $restore=$false
        $card=Get-NetAdapter -Name $name
        if ($null -eq $card -or $card.InterfaceGuid -ne $id) {throw 'Adapter changed before restore.'}
        $currentValues=Read-RadioProperties -keys @($changes.Keys)
        foreach ($key in $changes.Keys) {
            if ($previous[$key] -ne $changes[$key] -and [string]$currentValues[$key].RegistryValue[0] -eq $changes[$key]) {
                Set-RadioProperty $key $previous[$key]
                $restore=$true
            }
        }
        if ($restore) {Restart-Radio}
    }
}
if (!$ready) {exit 2}
exit 0

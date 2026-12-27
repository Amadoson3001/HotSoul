# Isolated driver model. The embedded helper uses these functions instead
# of Windows networking cmdlets. No physical adapter or elevation is needed.
$ErrorActionPreference = 'Stop'
$model = @{ WirelessMode='34'; ChannelWidth24='0'; ChannelWidth52='0'; FatChannelIntolerant='1' }
$history = [Collections.Generic.List[string]]::new()
$card = [pscustomobject]@{
    Name='Wi-Fi'; InterfaceDescription='Intel(R) Dual Band Wireless-AC 8265'
    InterfaceGuid='test'; HardwareInterface=$true; Status='Disconnected'
}
function Get-NetAdapter { param([switch]$IncludeHidden,$Name) $card }
function Get-NetAdapterAdvancedProperty {
    param($Name, $RegistryKeyword)
    foreach ($key in $RegistryKeyword) {
        [pscustomobject]@{
            InterfaceDescription=$card.InterfaceDescription
            RegistryKeyword=$key; RegistryValue=@($model[$key])
            ValidRegistryValues=@('0','1','17','32','34')
        }
    }
}
function Set-NetAdapterAdvancedProperty {
    param($Name,$RegistryKeyword,$RegistryValue,[switch]$NoRestart,[switch]$Confirm)
    $model[$RegistryKeyword]=$RegistryValue
}
function Restart-NetAdapter {
    param($Name,[switch]$Confirm)
    $history.Add($model.WirelessMode)
}
function Test-RadioSequence {
    param([string]$Commands,[string]$Expected)
    $history.Clear()
    $initial=$model.Clone()
    $original = [Console]::In
    $reader = [IO.StringReader]::new($Commands)
    $bandScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'src\platform\band.ps1'
    try {
        [Console]::SetIn($reader)
        $global:LASTEXITCODE = 0
        & $bandScript
        if ($LASTEXITCODE -ne 0) { throw "Radio helper failed with exit code $LASTEXITCODE" }
    } finally {
        [Console]::SetIn($original)
        $reader.Dispose()
    }
    $actual = $history -join ','
    if ($actual -ne $Expected) { throw "Unexpected restarts: $actual (expected $Expected)" }
    foreach ($key in $initial.Keys) {
        if ($initial[$key] -ne $model[$key]) { throw "Failed to restore $key" }
    }
}
Test-RadioSequence "5`n24`n" '17,32,34'
Test-RadioSequence "24`nCHECK`nCHECK`n" '32,34'
Test-RadioSequence "5`nCHECK`n" '17,34'
$model.WirelessMode='32'
$model.ChannelWidth24='1'
$model.FatChannelIntolerant='0'
Test-RadioSequence "24`n" ''
Write-Output 'Radio transition and restoration checks passed.'

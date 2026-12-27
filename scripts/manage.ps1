# Run explicitly. Nothing is registered during installation or a normal app start.
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory,Position=0)]
    [ValidateSet('SaveProfile','UseProfile','Profiles','Export','Import','RequireApproval','AllowNew','History','Login','DisableLogin','Updates','Diagnostics')]
    [string]$Action,
    [ValidatePattern('^[A-Za-z0-9_-]{1,40}$')][string]$Name,
    [string]$Path,
    [string]$Executable = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\HotSoul.exe'),
    [switch]$StartSharing,
    [ValidateRange(0,1440)][int]$IdleMinutes,
    [ValidatePattern('^([0-9]|1[0-9]|2[0-3])-([0-9]|1[0-9]|2[0-3])$')][string]$HoursUtc,
    [switch]$RecordHistory,
    [switch]$VpnOnly,
    [switch]$Recover
)
$ErrorActionPreference='Stop'
$root=Join-Path $env:LOCALAPPDATA HotSoul
$profiles=Join-Path $root profiles
$config=Join-Path $root config.ini
$rules=Join-Path $root router.rules
$task='HotSoul at login'
function Write-HotSoulFile([string]$Target,[string]$Text) {
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Target))
    $temp="$Target.$([Guid]::NewGuid()).tmp"
    [IO.File]::WriteAllText($temp,$Text,[Text.UTF8Encoding]::new($false))
    if ([IO.File]::Exists($Target)) {
        [IO.File]::Replace($temp,$Target,"$Target.bak")
    } else { [IO.File]::Move($temp,$Target) }
}
if ($Action -in 'SaveProfile','UseProfile') {
    if (!$Name) {throw 'Specify -Name.'}
    $profileFile=Join-Path $profiles "$Name.ini"
}
if ($Action -in 'Import','Export') {
    if (!$Path) {throw 'Specify -Path.'}
    $Path=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}
if ($Action -in 'Import','UseProfile','RequireApproval','AllowNew' -and (Get-Process -Name HotSoul -ErrorAction SilentlyContinue)) {
    throw 'Exit HotSoul from the tray before changing saved settings.'
}
switch ($Action) {
    'Profiles' { if (Test-Path -LiteralPath $profiles) { Get-ChildItem -LiteralPath $profiles -File -Filter '*.ini' | Select-Object BaseName,LastWriteTime } }
    'SaveProfile' { if ($PSCmdlet.ShouldProcess($profileFile,'Save routing preferences')) { Write-HotSoulFile $profileFile ([IO.File]::ReadAllText($config)) } }
    'Export' { if ($PSCmdlet.ShouldProcess($Path,'Export routing preferences')) { [IO.File]::Copy($config,$Path,$false) } }
    {$_ -in 'Import','UseProfile'} {
        if ($Action -eq 'UseProfile') { $Path=$profileFile }
        if ((Get-Item -LiteralPath $Path).Length -gt 65536) {throw 'Preferences file exceeds 64 KiB.'}
        $data=[IO.File]::ReadAllText($Path)
        $fields=@{}
        foreach ($line in $data.Split([char]10)) {
            $line=$line.Trim()
            if (!$line -or $line.StartsWith('#')) {continue}
            if ($line -cnotmatch '^([a-z_]+)=(.*)$') {throw 'Invalid preferences line.'}
            $key=$Matches[1]
            if ($fields.ContainsKey($key)) {throw "Duplicate setting $key"}
            $fields[$key]=$Matches[2]
        }
        foreach ($key in 'custom','windows_dhcp','mobile','keep_band','prefer_hotspot_graph') {
            if ($fields[$key] -notin 'true','false') {throw "Invalid $key"}
        }
        if (!$fields.choice -or $fields.target_band -notmatch '^[0-3]$' -or
            ($fields.ContainsKey('theme') -and $fields.theme -notmatch '^[0-2]$')) {throw 'Invalid adapter, band or theme.'}
        foreach ($key in 'first','last','hours') {
            if ($fields[$key] -notmatch '^[0-9]{1,3}$') {throw "Invalid $key"}
        }
        if ([int]$fields.first -lt 2 -or [int]$fields.last -gt 254 -or [int]$fields.first -gt [int]$fields.last -or
            [int]$fields.hours -lt 1 -or [int]$fields.hours -gt 168) {throw 'Invalid DHCP pool or lease.'}
        $ip=$null
        if (![Net.IPAddress]::TryParse($fields.dns,[ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork' -or
            $ip.ToString() -ne $fields.dns -or [Net.IPAddress]::IsLoopback($ip) -or
            $fields.dns -in '0.0.0.0','255.255.255.255' -or ($ip.GetAddressBytes()[0] -in 224..239)) {throw 'Invalid IPv4 DNS.'}
        if ($PSCmdlet.ShouldProcess($config,'Apply routing preferences and retain a backup')) { Write-HotSoulFile $config $data }
    }
    {$_ -in 'RequireApproval','AllowNew'} {
        $text=if (Test-Path -LiteralPath $rules) { [IO.File]::ReadAllText($rules) } else { '' }
        $text=$text -replace '(?m)^approval\r?\n?', ''
        if ($Action -eq 'RequireApproval') { $text="approval`n$text" }
        if ($PSCmdlet.ShouldProcess($rules,$Action)) {Write-HotSoulFile $rules $text}
    }
    'History' {
        $history=Join-Path $root last-seen.tsv
        if (Test-Path -LiteralPath $history) {
            Import-Csv -LiteralPath $history -Delimiter "`t" -Header Mac,Timestamp |
                Sort-Object Timestamp -Descending | ForEach-Object {
                    $date=[DateTimeOffset]::FromUnixTimeSeconds([long]$_.Timestamp)
                    if ($date -gt [DateTimeOffset]::Now.AddDays(-30)) { [pscustomobject]@{Mac=$_.Mac;LastSeen=$date.LocalDateTime} }
                }
        }
    }
    'Login' {
        $exe=(Resolve-Path -LiteralPath $Executable).Path
        if ([IO.Path]::GetExtension($exe) -ne '.exe') { throw 'Select the HotSoul executable.' }
        if ($StartSharing -and $HoursUtc) {throw 'Choose either -StartSharing or -HoursUtc.'}
        $options=@()
        if ($StartSharing) { $options+='--start' }
        if ($HoursUtc) {
            $pair=$HoursUtc.Split('-')
            if ($pair[0] -eq $pair[1]) {throw 'Choose distinct start and end hours.'}
            $options+="--hours-utc=$HoursUtc"
        }
        if ($IdleMinutes) { $options+="--idle-minutes=$IdleMinutes" }
        if ($RecordHistory) { $options+='--history' }
        if ($VpnOnly) { $options+='--vpn-only' }
        if ($Recover) { $options+='--recover' }
        if ($PSCmdlet.ShouldProcess($exe,"Register $task $options")) {
            $identity=[Security.Principal.WindowsIdentity]::GetCurrent().Name
            $params=@{Execute=$exe}
            if ($options.Count) {$params.Argument=$options -join ' '}
            $launch=New-ScheduledTaskAction @params
            $trigger=New-ScheduledTaskTrigger -AtLogOn -User $identity
            $level=if ($StartSharing -or $HoursUtc) {'Highest'} else {'Limited'}
            $principal=New-ScheduledTaskPrincipal -UserId $identity -LogonType Interactive -RunLevel $level
            $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
            Register-ScheduledTask -TaskName $task -Action $launch -Trigger $trigger -Principal $principal -Settings $settings
        }
    }
    'DisableLogin' { if ($PSCmdlet.ShouldProcess($task,'Remove login task')) { Unregister-ScheduledTask -TaskName $task -Confirm:$false } }
    'Diagnostics' {
        # Snapshot host-side evidence only. Never change the radio or issue an external probe.
        $adapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
        $radios=@($adapters | Where-Object { $_.HardwareInterface -and ($_.InterfaceType -eq 71 -or $_.NdisPhysicalMedium -in 1,9) })
        $aps=@($adapters | Where-Object { $_.InterfaceDescription -like '*Wi-Fi Direct*' -and $_.Status -eq 'Up' })
        $addresses=@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.InterfaceIndex -in $aps.ifIndex -and $_.AddressState -eq 'Preferred' })
        $listeners=@(Get-NetUDPEndpoint -ErrorAction Stop | Where-Object { $_.LocalAddress -eq '0.0.0.0' -or $_.LocalAddress -in $addresses.IPAddress })
        $npcap=Get-Service -Name npcap -ErrorAction SilentlyContinue
        $profiles=@(Get-NetConnectionProfile -ErrorAction Stop)
        $settings=if (Test-Path -LiteralPath $config) {Get-Content -LiteralPath $config -Raw} else {''}
        $router=$settings -match '(?m)^custom=true\s*$'
        $dhcp=$router -and $settings -notmatch '(?m)^windows_dhcp=true\s*$'
        $source=if ($settings -match '(?m)^choice=([^\r\n]+)') {$Matches[1]} else {'Automatic'}
        if ($source -ne 'Automatic') {
            $profiles=@($profiles | Where-Object { $_.InterfaceAlias -eq $source })
        }
        [pscustomobject]@{
            WiFiAdapters=$radios.Count
            DriverVersions=($radios.DriverVersion -join ', ')
            ActiveDirectAdapters=$aps.Count
            HotspotIPv4Addresses=$addresses.Count
            Npcap=if ($npcap) {$npcap.Status} else {'Not detected'}
            DHCP=if (!$aps.Count) {'Inactive'} elseif ($dhcp) {'Router configured, check live leases in Devices'} elseif (67 -in $listeners.LocalPort) {'Windows listener found'} else {'No Windows listener detected'}
            DNS=if (!$aps.Count) {'Inactive'} elseif (53 -in $listeners.LocalPort) {'Windows listener found'} elseif ($router) {'Router forwarding configured'} else {'No local listener detected'}
            WindowsIPv4=if ($profiles.Count) {($profiles.IPv4Connectivity | Sort-Object -Unique) -join ', '} else {'No matching connection profile'}
        }
    }
    'Updates' {
        if ($PSCmdlet.ShouldProcess('GitHub Releases','Check latest HotSoul version')) {
            $latest=Invoke-RestMethod -Uri 'https://api.github.com/repos/Amadoson3001/HotSoul/releases/latest'
            $version=(Select-String -LiteralPath (Join-Path $PSScriptRoot '..\Cargo.toml') -Pattern '^version = "([^"]+)"').Matches[0].Groups[1].Value
            [pscustomobject]@{Checkout=$version;Latest=$latest.tag_name;Release=$latest.html_url}
        }
    }
}

# HotSoul

[![Desktop build and tests](https://github.com/Amadoson3001/HotSoul/actions/workflows/windows.yml/badge.svg)](https://github.com/Amadoson3001/HotSoul/actions/workflows/windows.yml)

**Turn a Windows PC into a Wi-Fi hotspot and choose how connected devices reach the internet.** HotSoul is a native Rust and Slint desktop app. Share Ethernet or a compatible VPN, inspect connected devices, and manage IPv4 access from a compact dashboard.

[Setup](#start-your-first-windows-hotspot) · [Device controls](#windows-monitoring-and-device-controls) · [Recovery](#optional-startup-and-recovery) · [Contributing](CONTRIBUTING.md)

## Platform support

| Platform | Available features |
| --- | --- |
| Windows 10 and 11 desktop | Full dashboard, Mobile Hotspot, Wi-Fi Direct, device rules and optional Rust router. Features depend on the wireless driver, Windows components and local policy. |
| Linux desktop | Experimental NetworkManager hotspot and local Wi-Fi QR codes. No Windows routing or tray controls. |
| macOS | Local Wi-Fi QR codes for existing networks. Use Internet Sharing in System Settings to create the network. |

Older Windows releases and Windows installations without the desktop networking components are outside the target range. Use **Auto** when testing an unfamiliar adapter.

## Choose a Windows setup

| What you want | Hotspot technology | Sharing mode |
| --- | --- | --- |
| Let Windows manage the hotspot and address leases | Mobile Hotspot | Windows ICS |
| Use Wi-Fi Direct with Windows-managed routing | Wi-Fi Direct | Windows ICS |
| Set your own DHCP pool, lease duration and DNS server | Wi-Fi Direct | HotSoul router (experimental) |

The HotSoul router is written in Rust and uses [Npcap](https://npcap.com/#download) on the hotspot interface. It forwards IPv4 TCP and UDP traffic through the selected internet connection. Windows still controls the radio. See [routing limits](#optional-startup-and-recovery) before relying on a VPN or device policy.

## Build on Windows

Install [stable Rust](https://rustup.rs/) and the matching C++ build tools or MinGW linker. Use a Wi-Fi adapter that supports the selected hotspot technology. Install Npcap separately if you plan to use the Rust router.

Clone and build from PowerShell. If you already have the repository open, start with the build command.

```powershell
git clone https://github.com/Amadoson3001/HotSoul.git
Set-Location HotSoul
.\build.ps1
.\dist\HotSoul.exe
```

The default build writes `dist\HotSoul.exe` for your Rust host. The MSVC release script includes the C runtime. Exit the running copy from the tray before rebuilding. To build for another architecture, install the corresponding Visual Studio C++ tools and SDK libraries, then specify a target. Cross builds go into their own subdirectory under `dist`.

```powershell
rustup target add i686-pc-windows-msvc
.\build.ps1 -Target i686-pc-windows-msvc
```

For Windows on ARM, use `aarch64-pc-windows-msvc` in both commands. The [Cargo manifest](Cargo.toml) contains the current version.

## Linux and macOS

Install stable Rust and the system C/C++ toolchain. On Debian or Ubuntu, install `pkg-config`, `libfontconfig1-dev` and `libxkbcommon-x11-0`. Build on the destination OS.

```sh
cargo build --locked --release
./target/release/HotSoul
```

**Show QR code** works locally with an existing WPA network name and password. The portable form keeps these details in memory. On Windows, launch with `--portable` for the same QR tool.

For Linux sharing, run [NetworkManager with nmcli](https://networkmanager.dev/docs/api/latest/nmcli.html), connect an upstream such as Ethernet and leave one AP-capable Wi-Fi adapter disconnected. Enter a name and password, then choose **Start hotspot**. NetworkManager handles IPv4 sharing and upstream selection. **Stop hotspot** or a normal app exit removes the temporary profile. If the app crashes, check NetworkManager for the HotSoul profile before restarting.

## Start your first Windows hotspot

1. Connect the PC to a network you have permission to share. Ethernet is a good first test.
2. In **Hotspot settings**, enter a network name and a unique password. Choose a technology, start with **Auto** for the band and click **Save**.
3. In **Network → Settings**, select the internet source and routing mode, then click **Save**. Use **Run as administrator** for live sharing.
4. Turn on the dashboard switch. Connect a phone, turn off cellular data and open an HTTPS page to check the connection.

Closing the window during sharing keeps HotSoul in the system tray. Use the dashboard switch to stop sharing or choose **Stop HotSoul and exit** from the tray menu.

> [!IMPORTANT]
> HotSoul leaves SharedAccess running. When Windows already supplies DHCP on the hotspot, custom DHCP uses a temporary filter on that interface. For the Windows alternative, choose **Windows fallback** under **DHCP server**.

## Windows monitoring and device controls

Use the time button on the graph to cycle between 1, 5 and 15 minutes. Hover over a point for its age and rates. Drag the lower edge to enlarge the graph. Wi-Fi Direct session totals count bytes on the hotspot adapter, including local traffic. A missing adapter produces a gap. **Show PC** switches to the PC adapter. The title bar reports the connectivity level Windows assigns to the selected source. A connected phone may still have DNS or routing problems.

In **Network → Diagnostics**, switch between dark, light and the Windows theme read at launch. **Copy diagnostics** copies status, counters and configuration flags without passwords, device IDs, network names or IP addresses. **Recheck** refreshes adapter and hotspot state. **Restart hotspot** interrupts an active Wi-Fi Direct session and starts it again using its previous settings. This disconnects clients and resets session counters and quotas.

Select a device and choose **Limits**. Windows ICS supports download shaping. HotSoul router adds upload caps, a combined usage quota in decimal MB and a daily UTC window. For example, 22 through 6 allows access overnight. Equal hours allow all day. Zero removes a speed or quota limit. Separate rates replace the combined cap. Choosing a combined preset clears separate rates while retaining the schedule and quota.

- Blocking affects forwarded IPv4 traffic. To change a blocked device's rate, first choose **Unblock**.
- With HotSoul router selected and sharing off, open **Devices** and choose **Require** to start unknown MAC addresses blocked. Select **Unblock** to approve a device. **Allow new** disables this default. Existing explicit rules remain in place.
- Windows ICS and the router save separate rules under `%LOCALAPPDATA%\HotSoul`. Router rules apply on registration. ICS restores a rule after it observes the client and verifies its current IPv4 neighbor entry. Traffic can pass before ICS restoration. A changed or randomized MAC is a different identity.
- A tray notification identifies each newly observed MAC once per session. Windows notification settings control delivery.

## Optional startup and recovery

Run the following from an elevated PowerShell window after configuring the network. Use only the options you want. No login task is created during a normal launch.

~~~powershell
.\dist\HotSoul.exe --start --recover --idle-minutes=15
.\dist\HotSoul.exe --hours-utc=8-18 --history
.\dist\HotSoul.exe --vpn-only
~~~

**Start** requests sharing on launch. **Recover** makes one automatic restart attempt after an unexpected Wi-Fi Direct stop. The router independently waits for a disconnected upstream while keeping local leases. Automatic source selection can move to a different connection. An explicit source stays pinned to the original adapter GUID for that session.

**Hours** controls a daily window while HotSoul is running. Use whole UTC hours and different endpoints. **Idle minutes** stops an app-started session after 1–1440 minutes without reported clients. A manual stop remains in effect until the next scheduled window. **History** records MAC addresses and UTC last-seen times locally, updated about once per minute. Records older than 30 days are pruned on the next history write. Delete last-seen.tsv with HotSoul closed to clear the history.

**VPN only** requires Wi-Fi Direct, HotSoul router, HotSoul DHCP and an explicit VPN adapter with a default route or both halves of a split default route. It rejects a competing gateway DNS listener. The router binds upstream sockets to that adapter and suspends forwarding when its checks detect a lost route or adapter. These checks are periodic and do not verify tunnel encryption, client IPv6, other Windows services or a VPN provider's behavior. Do not rely on this experimental mode as a system-wide kill switch.

## Windows management script

Use the PowerShell helper for routing profiles, backup, login scheduling and history. Close HotSoul before applying a profile or importing preferences. Profiles include routing, radio and display preferences. Windows keeps the actual hotspot credentials. Device rules and history stay separate. Import and profile activation keep the previous configuration as config.ini.bak.

~~~powershell
.\scripts\manage.ps1 SaveProfile -Name Work
.\scripts\manage.ps1 Profiles
.\scripts\manage.ps1 UseProfile -Name Work
.\scripts\manage.ps1 Export -Path .\preferences.ini
.\scripts\manage.ps1 Import -Path .\preferences.ini
.\scripts\manage.ps1 History
.\scripts\manage.ps1 Diagnostics
.\scripts\manage.ps1 Updates
.\scripts\manage.ps1 Login -HoursUtc 8-18 -Recover -IdleMinutes 20 -WhatIf
.\scripts\manage.ps1 DisableLogin -WhatIf
~~~

**Diagnostics** checks local Wi-Fi drivers, Direct addresses, DNS and DHCP listeners, the Npcap service and Windows connectivity. It makes no external requests. Listener presence alone cannot confirm that a client can obtain a lease or resolve a name.

**Updates** contacts the project's GitHub Releases endpoint on demand. It only reports versions and a link. **Login** registers an interactive task for the current Windows account. Remove the preview switch to apply the change. Omit the schedule to open the app only, or use **-StartSharing** instead of **-HoursUtc** to start immediately. Use **-RecordHistory** and **-VpnOnly** to pass those options at login. Automatic sharing requires administrator privileges. Use a trusted executable in a directory protected from changes by other users.

For a live Windows test, close HotSoul, turn off sharing and run either command from an administrator PowerShell window. The second test requires an already connected Cloudflare WARP tunnel.

~~~powershell
Start-Process .\dist\HotSoul.exe -ArgumentList '--wifi-check' -Wait -WindowStyle Hidden
Start-Process .\dist\HotSoul.exe -ArgumentList '--warp-check --vpn-only' -Wait -WindowStyle Hidden
~~~

Each command starts Wi-Fi Direct with the saved Windows hotspot credentials, automatic band selection and HotSoul DHCP, then stops sharing after 45 seconds of sampling. Connect a phone with cellular data disabled and open a website during the test. Inspect `wifi-check.log` or `warp-check.log` in `%LOCALAPPDATA%\HotSoul\Diagnostics`. A successful exit confirms the router stayed active with the selected source. Check DHCP acknowledgments and return traffic separately to confirm client activity. For WARP, also check the tunnel status from the phone.

For a local performance check run `.\scripts\measure-router.ps1 -Runs 5`. Each run transfers 8 MiB over loopback and samples CPU time and working set for the test process. This does not exercise the wireless radio, Npcap or an external network.

## What to expect

- **Band support varies.** Fixed Wi-Fi Direct bands and Compat require compatible driver settings. A connected Wi-Fi uplink keeps its current channel.
- **One band at a time** on the tested adapter. Windows chooses the channel. The displayed radio rate and PC traffic graph do not measure a phone’s internet speed.
- **IPv4 device controls.** Blocking filters forwarded traffic. A device can remain associated with Wi-Fi. The Rust router does not implement IPv6 forwarding, bridging or inbound port forwarding.

For faster repeated starts on a supported adapter, enable **Keep PC on this band until exit** in Hotspot settings. To build, test or change HotSoul, start with the [contributor guide](CONTRIBUTING.md).

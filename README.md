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
| Give selected devices controlled access to a corporate AD network while other devices stay internet-only | Wi-Fi Direct | Corporate NAT (optional) |

The HotSoul router is written in Rust and uses [Npcap](https://npcap.com/#download) on the hotspot interface. It forwards IPv4 TCP and UDP traffic through the selected internet connection. Windows still controls the radio. Corporate NAT reuses that engine with a centralized destination policy, per-device DNS relay selection and Windows Filtering Platform (WFP) guard filters. See [Corporate NAT](#corporate-nat) and [routing limits](#optional-startup-and-recovery) before relying on a VPN or device policy.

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

## Corporate NAT

Corporate NAT is an opt-in sharing mode for connecting personal and corporate devices to the same Wi-Fi Direct hotspot while limiting which devices can reach corporate destinations. It requires Windows 10/11, Wi-Fi Direct, HotSoul custom DHCP, the HotSoul custom NAT engine, Npcap, administrator privileges and an **explicitly selected** upstream adapter. It never falls back to Windows ICS or Mobile Hotspot if validation, adapter pinning, DNS-listener checks or WFP enforcement setup fails.

### Configure

1. Turn sharing off and open **Network → Settings**.
2. Select the upstream adapter explicitly (do not use **Automatic**).
3. Choose **Corporate NAT** as the sharing mode.
4. In **Corporate network**, fill in or review:
   - Active Directory domain name.
   - Primary/secondary corporate DNS servers.
   - Domain controllers (comma-separated IPv4 addresses).
   - Protected corporate networks in CIDR notation (comma-separated; private ranges, domain controllers, corporate DNS and additional internal destinations are always restricted).
   - Administrator-approved internet-only DNS resolvers.
   - Optional approved internal resources in CIDR notation. Use `10.10.20.0/24|443+445` to limit an approved resource to specific ports.
   - New-device default (Internet only or Blocked), optional direct public DNS for corporate devices, and the required protection/fail-closed checks.
5. **Suggest** inspects only the selected adapter's configured DNS servers, DNS connection suffix, IPv4 address/subnet, relevant routes and Windows domain-join name when available. It does not scan the network and it only fills fields for administrator review; nothing is enabled until you click **Save** and save the network settings.
6. **Test** runs bounded checks against the configured corporate DNS servers and domain controllers (no network-wide scans). **Forget offline** removes saved corporate permissions for MAC addresses that are not currently connected.
7. Start sharing. DHCP advertises the hotspot gateway as DNS, and the relay routes each device according to its access level.

### Device access

Each device has an **Access** selector in **Devices**:

- **Internet only** (default for every new device): ordinary public IPv4 internet traffic through the selected upstream adapter. Corporate DNS/DCs, configured protected networks, private IPv4 networks, link-local destinations, the hotspot subnet, host management services and the upstream adapter's own address are denied.
- **Corporate**: public internet access plus only approved corporate DNS (53), approved domain controllers and the Active Directory service matrix, and explicitly approved resources. It does **not** grant unrestricted corporate LAN access.
- **Blocked**: the existing overriding device block. A blocked device cannot forward traffic; choosing Internet only or Corporate unblocks it again while preserving saved bandwidth caps, quotas and schedules.

Permission changes are saved to `corporate.rules` (scoped to the current corporate domain) and applied immediately. Revoking access or blocking a device clears its active TCP and UDP flows. Bandwidth limits, schedules and quotas continue to use the existing `router.rules`/ICS controls. New devices never default to corporate access. Randomized or changed MAC addresses are treated as new devices and receive the default access level. Reconnecting with the same MAC restores its saved permission. The existing **Require approval** feature remains compatible and blocking remains a separate overriding state.

The Active Directory service matrix for Corporate devices is DNS 53 TCP/UDP, Kerberos 88 TCP/UDP, Windows Time 123 UDP, RPC Endpoint Mapper 135 TCP, LDAP 389 TCP/UDP, SMB/SYSVOL 445 TCP, Kerberos password changes 464 TCP/UDP, LDAPS 636 TCP, Global Catalog 3268 TCP, Secure Global Catalog 3269 TCP, and configurable dynamic RPC (default 49152–65535 TCP). Review this against your organization's actual AD firewall configuration and enable only the services needed.

### DNS and enforcement

- The gateway relay handles UDP DNS and filters DNS/TCP queries. Corporate devices resolve through the configured corporate DNS servers. Internet-only devices use the administrator-approved internet resolver. Queries for the configured corporate domain (and subdomains) from internet-only devices are dropped before forwarding and never sent to public DNS. Only resolvers within the same policy are tried on failure; there is no cross-policy fallback, and malformed queries are dropped. No DNS cache is implemented, so there is no cache to leak between policies.
- Internet-only devices cannot contact corporate DNS or domain controllers directly. Devices with manually configured DNS remain subject to the same destination policy.
- Corporate NAT requires exclusive UDP and TCP 53 on the hotspot gateway; activation refuses to start if a competing listener is detected or if a protected network/approved resource overlaps the hotspot subnet.
- Upstream sockets are checked against policy before they are opened and before existing TCP/UDP flows are reused. Active flows are removed on permission changes, configuration changes, lease expiry, IP reassignment and fail-closed transitions. Startup and automatic recovery use the same checks; the selected upstream adapter is pinned by GUID and is not replaced by another adapter if it disconnects.
- A dynamic WFP guard blocks Windows IPv4/IPv6 kernel forwarding on the hotspot adapter (preventing ICS or `IpEnableRouter` bypasses), blocks inbound transport to local Windows services except the DHCP listener needed by WlanSvc, and blocks IPv6 transport/forwarding/advertisements on the hotspot interface. If the guard cannot be installed, Corporate NAT refuses to activate. The guard is removed when sharing stops.

### Files and diagnostics

For direct internet, choose **Ethernet** in **Network → Settings** and save. Choosing the same Ethernet adapter again also clears HotSoul’s **Use Cloudflare WARP for internet traffic** option. Opening settings, refreshing adapters or restarting HotSoul preserves a previously saved split. The **Direct** label means that the HotSoul router binds internet and DNS connections to Ethernet. Windows ICS uses Windows-managed routing.

When WARP is present or changes, the router checks direct Ethernet access with TCP connections to 1.1.1.1 and 8.8.8.8 on port 443. It sends no application data. If Windows denies access, HotSoul retries about every 15 seconds and continues accepting new connections on Ethernet. It does not modify WARP, switch to the tunnel or change PC routes. Direct internet requires Windows to permit those connections.

If Ethernet reaches AD but public sites work only through Cloudflare WARP, connect WARP, select Ethernet, then enable **Use Cloudflare WARP for internet traffic** in Corporate NAT settings. Save before starting the hotspot. This option defaults to off. It requires one active WARP adapter separate from the selected corporate adapter.

HotSoul keeps corporate DNS, domain controllers, protected networks and approved resources on the selected adapter. Permitted public TCP and UDP traffic and guest DNS use WARP. If the tunnel disappears, internet traffic pauses until the same adapter returns. The **WARP on** indicator reports adapter availability only. Device permissions still apply.

Corporate settings use `%LOCALAPPDATA%\HotSoul\corporate.ini` and permissions use `%LOCALAPPDATA%\HotSoul\corporate.rules`. Both are written atomically; saved configuration is validated before activation. Corrupted or missing files never grant corporate access, and permissions from a different corporate profile are ignored. Existing `config.ini`, `router.rules` and `ics.rules` settings are preserved. No Active Directory passwords or credentials are stored.

HotSoul treats every approved resource network as protected, including public IP ranges. Guests cannot reach these resources or use them as internet DNS resolvers. Corporate devices can use the configured ports and any separately authorized domain controller or DNS services. The gateway DNS relay accepts exactly one question per request.

HotSoul saves corporate grants last. If a later write fails after a revocation, the device loses corporate access immediately. Check the device's access level and retry after resolving the save error.

**Network → Diagnostics** shows the Windows filter installation status. DNS isolation and IPv6 protection remain unverified until tested from a connected client. **Test** binds DNS and domain controller probes to the selected upstream adapter. Domain discovery requires a matching SRV answer. A reachable controller does not confirm authentication. **Copy diagnostics** includes only status values and counts.

### Limitations and required lab testing

Automated tests cover the pure policy/config/DNS/diagnostics modules, simulated DHCP/TCP/UDP frames, local test sockets, persistence parsing and the desktop UI checks. They do **not** prove real Active Directory domain authentication, Group Policy refresh, SYSVOL access, or a physical Wi-Fi Direct + WFP hotspot. Before advertising enterprise suitability, validate the implementation in an authorized Windows AD lab with the organization's actual firewall rules.

- MAC-based permissions are convenient device controls, not authenticated identity. MAC addresses can be spoofed; this is not 802.1X, device certificate or AD-based authentication.
- Windows Wi-Fi Direct drivers may allow layer-2 peer traffic or ARP behavior that HotSoul does not arbitrate. HotSoul does not claim enterprise isolation against a malicious on-link peer.
- The WFP guard and adapter pinning cover Windows kernel forwarding on the hotspot adapter while HotSoul is running. Clients can still use cellular/other networks, and a client with administrator privileges on the shared PC is outside the threat model. WFP filter interaction must be verified on the target Windows and Wi-Fi driver versions.
- IPv6 is not forwarded by HotSoul; the WFP guard blocks IPv6 on the hotspot interface during Corporate NAT. If the guard cannot be installed, activation is refused.
- The relay does not inspect DNS-over-HTTPS/TLS payloads; destination enforcement still blocks corporate ranges, DNS servers and domain controllers, and internal AD names are not published by public resolvers. Corporate devices' direct public DNS is off by default and configurable.
- TCP DNS uses the configured resolver list with immediate connect failover only; UDP DNS retries additional resolvers within the same policy after a short timeout. There is no DNS cache.
- Corporate settings are applied on start; saving them while sharing is disabled. Diagnostic checks are bounded and point-in-time.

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

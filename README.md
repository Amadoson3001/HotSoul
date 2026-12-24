# HotSoul

A compact Windows hotspot controller built with Rust and Slint. The native dashboard lets you select an Ethernet or VPN adapter, configure Wi-Fi Direct and manage IPv4 clients.

![HotSoul dashboard with sample data and Rust router settings](docs/dashboard.png)

## 0.6.1 for Windows

Use **×** or **Alt+F4** during Wi-Fi Direct sharing to hide HotSoul in the system tray. Click the tray icon to reopen the dashboard. Use the power switch to stop sharing, or right-click the icon and choose **Stop HotSoul and exit**. Closing while idle exits the app.

| Area | Status |
| --- | --- |
| Desktop UI | Native Slint interface with software rendering and a collapsible settings panel |
| Windows sharing | Uses Internet Connection Sharing where Windows policy allows it |
| Rust router | Experimental DHCPv4, ARP, TCP and UDP forwarding, per-client IPv4 blocking and rate limits |
| Verification | Loopback tests and a simulated client's external DNS and HTTP requests through WARP passed. A Windows Wi-Fi Direct test confirmed DHCP acknowledgment and bidirectional TCP and UDP traffic for a phone using the WARP uplink. The 0.6.0 tray check also passed. Verify phone connectivity, VPN exit and throughput on your own hardware. |

## Build

Use Windows, a current stable Rust toolchain with Cargo and the matching C++ build tools or MinGW linker. The build script also recognizes a project-local toolchain under `.tools`.

```powershell
.\build.ps1
.\dist\HotSoul.exe
```

Alternatively, run `cargo build --locked` and launch `target/debug/HotSoul.exe`. Only launch one copy. Build and run automated checks without administrator privileges.

## Start sharing

1. Use a network you are authorized to share. Start HotSoul as administrator for live sharing.
2. Under **Hotspot settings**, choose a network name and a unique password.
3. Under **Internet & DHCP**, select the upstream adapter and sharing mode. Windows ICS manages its own DHCP. Rust router requires [Npcap](https://npcap.com/#download) installed separately and a compatible Wi-Fi Direct adapter.
4. For Rust router, choose a host range from 2 through 254, a lease duration from 1 through 168 hours and a reachable IPv4 DNS server. HotSoul adds `192.168.213.1/24` to the private Wi-Fi Direct interface for the session and advertises it as the gateway. Existing addresses stay in place.
5. Turn on the hotspot. On a trusted phone, disable cellular data and check the assigned IP, gateway, DNS and HTTPS connectivity. Verify the public exit IP separately for each VPN.

**DHCP conflict** — When Windows SharedAccess binds UDP 67 on the new private adapter, HotSoul offers to pause it. Choose Yes only if other Windows sharing can be interrupted. HotSoul checks the owner again before pausing it. Unknown or ambiguous listeners still block startup.

The service stays paused while the Rust router runs, including in the tray. HotSoul requests restoration on startup failure, normal stop or exit. No service startup type is changed. Forced termination or a crash can prevent cleanup. Check Windows Services if this happens.

## Development

```powershell
cargo test --locked
.\target\debug\HotSoul.exe --check
.\target\debug\HotSoul.exe --check --tray-check
.\target\debug\HotSoul.exe --probe
```

Tests include local TCP and UDP echo servers. The UI check uses sample data and writes screenshots. The probe reports Windows hotspot status, source adapters, Npcap and DHCP listeners without starting sharing. The optional `measure.ps1` script reports startup time, CPU and memory usage.

See [network design and limitations](docs/networking.md) for the packet path, session lifecycle and test boundaries. Keep personal screenshots, logs, captures, installers and local configuration out of commits.

# HotSoul

A compact Windows hotspot controller built with Rust and Slint. The native dashboard lets you select an Ethernet or VPN adapter, configure Wi-Fi Direct and manage IPv4 clients.

![HotSoul dashboard with sample data and Rust router settings](docs/dashboard.png)

**Development branch** — Tray behavior and the SharedAccess pause prompt still need hardware verification. The new build script outputs `dist/HotSoul.exe`. Use `main` for the previous prototype.

## Project status

The `main` branch contains the 0.5.1 prototype. The `feature/tray-dhcp` branch contains work in progress on background operation and DHCP conflict handling.

| Area | Status |
| --- | --- |
| Desktop UI | Native Slint interface with software rendering and a collapsible settings panel |
| Windows sharing | Uses Internet Connection Sharing where Windows policy allows it |
| Rust router | Experimental DHCPv4, ARP, TCP and UDP forwarding, per-client IPv4 blocking and rate limits |
| Verification | Local socket tests passed. Wi-Fi Direct startup succeeded in a controlled test. Phone internet access, VPN exit and real throughput still need verification. |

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
4. For Rust router, choose a host range from 2 through 254, a lease duration from 1 through 168 hours and a reachable IPv4 DNS server. The gateway is `192.168.213.1/24`.
5. Turn on the hotspot. On a trusted phone, disable cellular data and check the assigned IP, gateway, DNS and HTTPS connectivity. Verify the public exit IP separately for each VPN.

**Another DHCP server is active** means a second responder could give clients conflicting addresses. Windows SharedAccess can bind UDP 67 as soon as the radio starts. Version 0.5.1 stops startup in this case. It does not disable Windows services. Closing this version ends the HotSoul session.

## Development

```powershell
cargo test --locked
.\target\debug\HotSoul.exe --check
.\target\debug\HotSoul.exe --probe
```

Tests include local TCP and UDP echo servers. The UI check uses sample data and writes screenshots. The probe reports Windows hotspot status, source adapters, Npcap and DHCP listeners without starting sharing. The optional `measure.ps1` script reports startup time, CPU and memory usage.

See [network design and limitations](docs/networking.md) for the packet path, session lifecycle and test boundaries. Keep personal screenshots, logs, captures, installers and local configuration out of commits.

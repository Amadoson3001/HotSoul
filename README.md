# HotSoul

[![Windows build and tests](https://github.com/Amadoson3001/HotSoul/actions/workflows/windows.yml/badge.svg)](https://github.com/Amadoson3001/HotSoul/actions/workflows/windows.yml)

**Turn a Windows PC into a Wi-Fi hotspot and choose how connected devices reach the internet.** HotSoul is a native Rust and Slint desktop app. Share Ethernet or a compatible VPN, inspect connected devices, and manage IPv4 access from a compact dashboard.

[Setup and controls](docs/README.md) · [Troubleshooting](docs/troubleshooting.md) · [Network design](docs/networking.md) · [Contributing](CONTRIBUTING.md)

![HotSoul dashboard with the Rust DHCP settings open and a sample Ethernet source](docs/dashboard.png)

*Sample data from the built-in dashboard check.*

## Choose a setup

| What you want | Hotspot technology | Sharing mode |
| --- | --- | --- |
| Let Windows manage the hotspot and address leases | Mobile Hotspot | Windows ICS |
| Use Wi-Fi Direct with Windows-managed routing | Wi-Fi Direct | Windows ICS |
| Set your own DHCP pool, lease duration and DNS server | Wi-Fi Direct | Rust router · experimental |

The Rust router uses [Npcap](https://npcap.com/#download) on the hotspot interface. It forwards IPv4 TCP and UDP traffic through the selected internet connection. Windows still controls the radio. See [routing limits](docs/networking.md#rust-router) before relying on a VPN or device policy.

## Build on Windows

Install [stable Rust](https://rustup.rs/) and the matching C++ build tools or MinGW linker. Use a Wi-Fi adapter that supports the selected hotspot technology. Install Npcap separately if you plan to use the Rust router.

Clone and build from PowerShell. If you already have the repository open, start with the build command.

```powershell
git clone https://github.com/Amadoson3001/HotSoul.git
Set-Location HotSoul
.\build.ps1
.\dist\HotSoul.exe
```

The build writes one executable to `dist\HotSoul.exe`. Exit the running copy from the tray before rebuilding. The [Cargo manifest](Cargo.toml) contains the current version.

## Start your first hotspot

1. Connect the PC to a network you have permission to share. Ethernet is a good first test.
2. In **Hotspot settings**, enter a network name and a unique password. Choose a technology, start with **Auto** for the band and click **Save**.
3. In **Network → Settings**, select the internet source and routing mode. Use **Run as administrator** for live sharing.
4. Turn on the dashboard switch. Connect a phone, turn off cellular data and open an HTTPS page to check the connection.

Closing the window during sharing keeps HotSoul in the system tray. Use the dashboard switch to stop sharing or choose **Stop HotSoul and exit** from the tray menu.

> [!IMPORTANT]
> If Windows is already serving DHCP on the hotspot, the Rust router may ask to pause SharedAccess. This can interrupt other Windows sharing. HotSoul requests restoration when sharing stops. Read the [DHCP conflict guide](docs/troubleshooting.md#dhcp-conflict) before accepting.

## What to expect

- **Windows only.** The desktop networking backend currently targets Windows. Fixed Wi-Fi Direct bands and Compat mode target the Intel Wireless-AC 8265.
- **One band at a time** on the tested adapter. Windows chooses the channel. The displayed radio rate and PC traffic graph do not measure a phone’s internet speed.
- **IPv4 device controls.** Blocking filters forwarded traffic. A device can remain associated with Wi-Fi. The Rust router does not implement IPv6 forwarding, bridging or inbound port forwarding.

For faster repeated starts, see [Keep a band ready](docs/README.md#keep-a-band-ready). To build, test or change HotSoul, start with the [contributor guide](CONTRIBUTING.md).

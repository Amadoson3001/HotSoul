# Network design

[User guide](README.md) · [Troubleshooting](troubleshooting.md) · [Contributing](../CONTRIBUTING.md)

| Source | Responsibility |
| --- | --- |
| `src/main.rs`, `src/ui/dashboard.slint` | Slint window, UI checks and PC adapter counters |
| `src/platform/network.rs`, `src/platform/adapter.rs` | Windows worker, source selection, policy and diagnostics |
| `src/platform/direct.rs` | Wi-Fi Direct publisher and optional Windows ICS configuration |
| `src/platform/port.rs`, `src/platform/dhcp.rs` | Npcap private Ethernet port and router worker lifetime |
| `src/lease.rs`, `src/gateway.rs` | DHCP lease allocation, ARP, socket NAT and client policies |
| `src/platform/rules.rs` | Windows Filtering Platform and Traffic Control rules for Windows mode |
| `src/nat.rs`, `src/lib.rs` | Standalone mapping model and offline self-check |

During Rust startup, `src/platform/shared_access.rs` checks the current SharedAccess process ID against the IPv4 UDP listener table. All port 67 listeners must belong to that process and the new private interface. The service guard is owned by the Wi-Fi Direct session. The independent tray window in `src/platform/tray.rs` keeps that session accessible while the dashboard is hidden.

## Rust router

The Wi-Fi Direct publisher creates a private interface. HotSoul opens that interface in non-promiscuous mode using the system Npcap installation. HotSoul reuses a suitable private /24 gateway on the hotspot interface. If none is available, it adds a temporary address using [CreateUnicastIpAddressEntry](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-createunicastipaddressentry). The session owner removes only its own temporary address on normal shutdown. In custom DHCP mode, the Rust gateway associates each lease with a client MAC address. In Windows DHCP mode, HotSoul leaves the Windows allocator running, learns peers from the interface neighbor table and Wi-Fi Direct endpoints, and requests address resolution for missing entries. An overlapping local subnet or unresolved DHCP conflict prevents startup.

TCP uses smoltcp on the client side and a separate outbound stream. UDP uses connected sockets per flow. The router binds outbound sockets to the selected Windows IPv4 interface and address. Windows routing and VPN policy affect reachability. The current limits are 256 TCP flows and 512 UDP flows.

Device entries represent leases and can remain after disconnection. The combined upload and download limit drops excess packets. IPv4 blocking affects forwarded traffic and does not prevent Wi-Fi association. The dashboard graph shows PC traffic. Treat clients as trusted because they may reach networks available through the selected upstream.

No IPv6 routing, ICMP relay, fragmentation, inbound port forwarding or bridging is implemented. The independent router still uses Windows APIs for the radio and saved hotspot configuration.

## Verification

Use `--timings` to refresh `timings.log` in the running account's diagnostics directory. It records elapsed milliseconds from worker initialization. Subtract the action timestamp from the completion timestamp. The interval between the DHCP confirmation and the next service check includes user input. The radio release and the end of Windows restoration are separate milestones. Closing the tray app stops Mobile Hotspot only when HotSoul started it.

The dashboard uses `--mobile` when elevating the Windows Mobile Hotspot selection. The [Windows tethering manager](https://learn.microsoft.com/en-us/uwp/api/windows.networking.networkoperators.networkoperatortetheringmanager) is created from the selected upstream profile. The driver helper and Rust packet router run only for Wi-Fi Direct. In Compat mode one helper retains the original driver state over both band attempts.

With `--keep-band` and a fixed Wi-Fi Direct band, the network worker retains the radio helper across an explicit stop. The helper checks the adapter identity, connection state and advanced properties before reuse. The router, gateway, Wi-Fi Direct publisher and SharedAccess pause still belong to the individual session. Saving another band, disabling this option or exiting releases the helper. The dashboard uses the same flag during elevation.

HotSoul writes diagnostic files under `%LOCALAPPDATA%\HotSoul\Diagnostics`. Apart from timings, live tests create files only when the name is available. Move previous logs before repeating a test. The dashboard check refreshes its sample images on each run.

- `--core-check` exercises the offline lease and mapping model.
- `cargo test --locked` includes simulated client Ethernet frames and real loopback sockets.
- `--check` tests the dashboard with sample data. `--probe` inspects Windows configuration.
- `--share-test`, `--start-check`, `--client-check` and `--cycle` can change live networking. Use only on an authorized test system. They are excluded from CI.

Add `--live-tray-check` to a Rust `--share-test` session to exercise the dashboard close callback and tray restore event. The diagnostic writes `tray.log` in the diagnostics folder and skips the check if that file already exists. It leaves the hotspot running for manual testing.

For hardware acceptance, verify an actual lease, DNS resolution, HTTPS with cellular data disabled, VPN exit, blocking and unblocking, sustained transfer rate and session cleanup. Successful startup alone establishes none of those results.


## WARP diagnostics

For an authorized live test, set `HOTSOUL_IF` and `HOTSOUL_IP` to the upstream interface index and IPv4 address. Run `cargo test --locked --lib internet_uplink -- --ignored --nocapture`. This sends a DNS query for example.com and an HTTP HEAD request to Cloudflare through HotSoul's socket router. The simulated client uses the same forwarding code as a physical device. The test does not exercise the Wi-Fi radio.

With `--router-stats`, the app records changing lease counts, DHCP offers and acknowledgments, gateway requests, outbound UDP and TCP counters and response totals for up to 15 minutes. The file is named `router.log` in the diagnostics folder. Move the previous file before repeating the test. No payloads or client identifiers are recorded.


## Throughput checks

Run `cargo test --release --locked --lib bulk_download -- --ignored --nocapture` to send 8 MiB from a local TCP server through the gateway to a simulated client. The test verifies the bytes received. It excludes the Wi-Fi radio, Npcap, VPN, and internet connection.

The router drains ready TCP segments up to a batch budget and uses Npcap send queues where supported. After sending any frames it checks for more work immediately. Between bursts, an Npcap event and a Windows timer wake the worker. It falls back to polling if these are unavailable.

The diagnostic log reports cumulative bytes submitted to the driver, batches and individual frames. The limited count shows how many clients have a positive rate cap. Byte counts include framing overhead and retransmissions. Compare them with phone-reported throughput over the same interval. The adapter link rate in the probe is a separate radio measurement.

## Band and discovery

The Wi-Fi Direct router uses [WiFiDirectAdvertisement](https://learn.microsoft.com/en-us/uwp/api/windows.devices.wifidirect.wifidirectadvertisement). Windows chooses the operating channel. In explicit mode the app first limits the Intel AC 8265 to the requested band. The embedded Windows PowerShell helper in `src/platform/band.ps1` uses the NetAdapter module, retains the original advanced properties, and restores only settings still matching the session values when its stdin closes. Its control pipe stays open through tray operation. Driver changes may survive an abrupt machine shutdown. Check Wireless Mode, channel width and Fat Channel Intolerant in Device Manager if recovery fails. HotSoul queries the virtual adapter with [WlanQueryInterface](https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/ne-wlanapi-wlan_intf_opcode) and displays the Wi-Fi 5 band and channel when available. If the device is missing from a phone's scan, compare bands and channels before troubleshooting DHCP. A phone supporting 5 GHz may still have channel restrictions. A restart can select the same channel again.

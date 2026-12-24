# Network design

| Source | Responsibility |
| --- | --- |
| `src/main.rs`, `src/dashboard.slint` | Slint window, UI checks and PC adapter counters |
| `src/network.rs`, `src/adapter.rs` | Windows worker, source selection, policy and diagnostics |
| `src/direct.rs` | Wi-Fi Direct publisher and optional Windows ICS configuration |
| `src/port.rs`, `src/dhcp.rs` | Npcap private Ethernet port and router worker lifetime |
| `src/lease.rs`, `src/gateway.rs` | DHCP lease allocation, ARP, socket NAT and client policies |
| `src/rules.rs` | Windows Filtering Platform and Traffic Control rules for Windows mode |
| `src/nat.rs`, `src/lib.rs` | Standalone mapping model and offline self-check |

During Rust startup, `src/shared_access.rs` checks the current SharedAccess process ID against the IPv4 UDP listener table. All port 67 listeners must belong to that process and the new private interface. The service guard is owned by the Wi-Fi Direct session. The independent tray window in `src/tray.rs` keeps that session accessible while the dashboard is hidden.

## Rust router

The Wi-Fi Direct publisher creates a private interface. HotSoul opens that interface in non-promiscuous mode using the system Npcap installation. HotSoul attaches a temporary, secondary IPv4 gateway using [CreateUnicastIpAddressEntry](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-createunicastipaddressentry). The session owner removes the address on normal shutdown. The Rust gateway answers DHCP, gateway echo requests and ARP and associates each lease with a client MAC address. An overlapping local subnet or unresolved DHCP conflict prevents startup.

TCP uses smoltcp on the client side and a separate outbound stream. UDP uses connected sockets per flow. The router binds outbound sockets to the selected Windows IPv4 interface and address. Windows routing and VPN policy affect reachability. The current limits are 256 TCP flows and 512 UDP flows.

Device entries represent leases and can remain after disconnection. The combined upload and download limit drops excess packets. IPv4 blocking affects forwarded traffic and does not prevent Wi-Fi association. The dashboard graph shows PC traffic. Treat clients as trusted because they may reach networks available through the selected upstream.

No IPv6 routing, ICMP relay, fragmentation, inbound port forwarding or bridging is implemented. The independent router still uses Windows APIs for the radio and saved hotspot configuration.

## Verification

- `--core-check` exercises the offline lease and mapping model.
- `cargo test --locked` includes simulated client Ethernet frames and real loopback sockets.
- `--check` tests the dashboard with sample data. `--probe` inspects Windows configuration.
- `--share-test`, `--start-check`, `--client-check` and `--cycle` can change live networking. Use only on an authorized test system. They are excluded from CI.

Add `--live-tray-check` to a Rust `--share-test` session to exercise the dashboard close callback and tray restore event. The diagnostic writes a new .tray.log beside the executable and skips the check if that file already exists. It leaves the hotspot running for manual testing.

For hardware acceptance, verify an actual lease, DNS resolution, HTTPS with cellular data disabled, VPN exit, blocking and unblocking, sustained transfer rate and session cleanup. Successful startup alone establishes none of those results.


## WARP diagnostics

For an authorized live test, set `HOTSOUL_IF` and `HOTSOUL_IP` to the upstream interface index and IPv4 address. Run `cargo test --locked --lib internet_uplink -- --ignored --nocapture`. This sends a DNS query for example.com and an HTTP HEAD request to Cloudflare through HotSoul's socket router. The simulated client uses the same forwarding code as a physical device. The test does not exercise the Wi-Fi radio.

With `--router-stats`, the app records changing lease counts, DHCP offers and acknowledgments, gateway requests, outbound UDP and TCP counters and response totals for up to 15 minutes. The new file ends in `.router.log` next to the executable. Move the previous file before repeating the test. No payloads or client identifiers are recorded.

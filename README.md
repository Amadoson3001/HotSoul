# HotSoul 0.5.1 • Windows

Run HotSoul-0.5.1.exe. Older HotSoul executables in this development directory are earlier builds. Use one instance at a time. Keep other hotspot programs off while testing.

## Live sharing and offline testing

The experimental Rust router uses Wi-Fi Direct for the radio, a separately installed Npcap driver for private Ethernet frames, and Rust for DHCPv4, ARP and socket NAT. It does not call EnableSharing. The UI still reads Windows Mobile Hotspot configuration. Windows ICS remains available separately and is the default.

Choose Internet & DHCP, an active source and Rust router, then start as administrator on an authorized network. Use a trusted test phone. Npcap must support Ethernet frames in both directions on the virtual adapter. HotSoul does not install it or stop other DHCP services. Windows may start its own DHCP listener when the radio starts, which can prevent router startup. The domain ICS restriction applies to Windows mode. Use the independent router only where authorized.

The Rust gateway uses 192.168.213.1/24. Configure host numbers 2–254, lease time 1–168 hours and reachable IPv4 DNS. TCP uses smoltcp and a second outbound stream. UDP uses connected sockets per flow. Outbound sockets bind the selected IPv4 and Windows interface. VPN routing and DNS depend on provider policy. Limits are 256 TCP and 512 UDP flows. No IPv6 routing, ICMP relay, IP fragmentation, port forwarding or bridging. Use only trusted clients since the router can reach networks accessible to the upstream adapter. It is not network isolation.

On a phone with cellular data off, check for a 192.168.213.x lease, gateway .1 and configured DNS. Open a fresh HTTPS site and verify the expected public IP separately for each upstream. Check blocking, unblocking and a sustained download with a limit. Stop sharing when done. If startup fails, use --probe for diagnostics.

Run HotSoul-0.5.1.exe --core-check to exercise a DHCP exchange followed by two simulated flows. Results go to core-check.log. The test opens no sockets and changes no network settings.

## Internet & DHCP

Choose a row in the scrollable adapter list while the hotspot is off. Automatic uses the Windows internet profile. The list includes active IPv4 adapters, such as Ethernet and VPN interfaces. Windows and VPN policy determine whether an adapter can be shared. Choosing an adapter does not change the PC’s default route or guarantee a VPN exit IP. Explicit selection can temporarily replace a source already paired to this Wi-Fi Direct target. HotSoul attempts to restore that assignment on normal shutdown. Do not terminate it abruptly.

Windows ICS manages NAT, DHCP and the private subnet in the default mode. HotSoul checks for DHCP and DNS listeners. Listening does not prove that a client got a lease or that forwarding works. Wireless broadcasting alone does not indicate internet connectivity. The graph measures PC traffic, preferring physical Ethernet.

## Devices

In Rust mode, Devices shows DHCP leases, which can outlast a connection. Per-MAC IPv4 blocks and combined upload/download token bucket limits last for the session. Excess packets are dropped. These controls only apply to forwarded traffic.

In Windows mode, select a client from the scrollable IPv4 and MAC list. Selection follows the MAC address across refreshes and clears when a device disappears. Windows Filtering Platform blocking and Traffic Control downstream caps require administrator rights. They target IPv4 forwarded traffic and scheduled downloads respectively. These temporary rules cannot prevent Wi-Fi association, IPv6, alternate routes or local network access. A cap replaces a block. Device discovery uses the Windows neighbor table, which can include stale clients. A rule request must be tested with client traffic to confirm enforcement. Stop the hotspot to release the session.

## Build and verify

Run build.ps1 to build with the project-local Rust toolchain or cargo build --locked on a configured Windows Rust machine. Use cargo test --locked for DHCP packet and bandwidth conversion tests. The --check flag runs an isolated UI test with sample data. The --probe flag reports Windows Mobile Hotspot state, sharing policy and source adapters in network-check.log. It does not start sharing. The --share-test flag starts a live session using the selected source and pool. The --client-check flag followed by a single confirmed test client IPv4 address temporarily requests a download cap and a block, then releases them. Run only with explicit permission for the test device. It requires elevation, a sustained client transfer and no existing client-test.log.

The gateway tests exchange Ethernet frames with a simulated client and real TCP and UDP servers on loopback. They require local socket access. Physical phone, Wi-Fi Direct frame I/O, VPN exit and throughput remain unverified.

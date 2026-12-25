# Troubleshooting HotSoul

[User guide](README.md) · [Network design](networking.md) · [Report a bug](../CONTRIBUTING.md#report-a-bug)

Start with the first step that fails. A phone must discover the network, connect, receive an address and reach the gateway before internet routing can work.

## The phone cannot see the hotspot

1. Check that the dashboard says **Active**. During startup, Windows may briefly create and remove a network while HotSoul checks channels.
2. Check the band and channel. A phone can support 5 GHz and still miss certain channels. Try **2.4 GHz** for a compatibility test or **Compat** on the supported Intel adapter.
3. If the adapter cannot change bands, disconnect the PC from Wi-Fi and keep Ethernet connected. Try **Auto** on other adapters.

If Windows aborts Wi-Fi Direct during startup, HotSoul has not started DHCP yet. For **Wi-Fi busy**, check whether Mobile Hotspot, another copy of HotSoul or wireless projection is using the adapter. For **Wi-Fi radio unavailable**, turn Wi-Fi on and try **Auto**.

## Use HotSoul DHCP

Choose **Wi-Fi Direct** in **Hotspot settings**, save, then select **Rust router** under **Network → Settings**. The router requires Npcap. If Windows ICS is restricted and Npcap is detected, **Start with Rust router** selects Wi-Fi Direct and starts the router. Use this mode only where network sharing is permitted.

Approve the Windows administrator prompt to continue startup. After joining, check the phone's Wi-Fi details for an address on the subnet shown on the dashboard. If the phone has a saved static address, switch it to DHCP and reconnect.

## DHCP conflict

Windows SharedAccess may already be listening on UDP port 67 on the new Wi-Fi Direct adapter. Two DHCP servers can give a phone conflicting settings.

When HotSoul verifies that SharedAccess owns the private DHCP listener, choose **Yes** in **Choose DHCP server** to let Windows assign addresses while HotSoul routes traffic. The custom pool, lease time and DNS fields do not apply in this mode. Choose **No** to use the custom pool. This opens a separate confirmation to pause SharedAccess. Choose **Yes** only if interrupting other Windows sharing is acceptable. Choosing **No** leaves the service running and cancels Rust router startup.

If ownership is unclear, HotSoul stops startup. Check for another running copy, Windows Mobile Hotspot or another sharing utility. Stop only sessions you manage. There is no need to disable the Windows service permanently.

## Connected but no internet

| Phone Wi-Fi details | What to check |
| --- | --- |
| No IPv4 address or a `169.254.x.x` address | Use DHCP on the phone, check for a conflict and reconnect. |
| Unexpected gateway | In Rust mode, compare with the dashboard gateway. Windows ICS uses its own addressing. Check for a saved static address. |
| Correct gateway but no sites open | Check the selected adapter, DNS server and internet access from the PC. Try a direct Ethernet source to isolate VPN routing. |
| Only one device fails | Inspect **Devices** for a block or cap. Recheck the phone’s current private Wi-Fi address. |

When checking internet access, disable mobile data temporarily. For a VPN, verify the public exit address on the phone. Some VPN policies restrict sharing.

## Slow starts and transfers

- **First start** can include a driver restart, DHCP confirmation and Windows address validation. **Auto** avoids Wi-Fi Direct driver changes. [Keep a band ready](README.md#keep-a-band-ready) helps repeated starts.
- **Low speed** can come from the radio, upstream or a per-device cap. Check the same test on the PC and one phone. The displayed link speed is a radio measurement. The [loopback benchmark](networking.md#throughput-checks) excludes Wi-Fi.
- **Long shutdown** can mean the hotspot has already stopped while Windows is restoring the adapter. Wait for the status to settle.

## After an unexpected exit

Open the tray first to check for a hidden session. After a crash, check the state of Internet Connection Sharing (SharedAccess) and the Intel adapter’s wireless mode and channel width against their previous settings. A normal stop requests restoration without changing the service startup type. Consult your administrator if the PC is managed.

## Collect diagnostics

Run `.\dist\HotSoul.exe --probe` from the project root to inspect Windows sharing status without starting it. To measure a session, start the app with `--timings`. Look under `%LOCALAPPDATA%\HotSoul\Diagnostics` **for the account that ran the app**.

Review any files before sharing. Remove network names, addresses, user paths and device identifiers. Never post hotspot passwords or raw packet captures.

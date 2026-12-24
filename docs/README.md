# HotSoul user guide

[Overview](../README.md) · [Troubleshooting](troubleshooting.md) · [Network design](networking.md)

## Three choices control sharing

| Setting | What it controls |
| --- | --- |
| **Hotspot settings → Hotspot technology** | How the PC creates the Wi-Fi network phones join |
| **Internet & DHCP → Share internet from** | Which Ethernet, VPN or other available connection carries internet traffic |
| **Internet & DHCP → Sharing mode** | Which service assigns addresses and routes traffic |

Stop sharing before changing settings. **Mobile Hotspot** uses Windows tethering and Windows Internet Connection Sharing (ICS). Saving it switches the sharing mode to Windows ICS. Choose **Wi-Fi Direct** to use either Windows ICS or the experimental Rust router. A missing internet profile or a Windows policy can prevent ICS from starting.

## Set up the Rust router

Select Wi-Fi Direct, then choose **Rust router** in Internet & DHCP. HotSoul needs administrator access and a separate [Npcap installation](https://npcap.com/#download).

| Field | Default | Meaning |
| --- | --- | --- |
| Start | `100` | First address, `192.168.213.100` |
| End | `180` | Last address, `192.168.213.180` |
| Hours | `12` | Lease duration, from 1 to 168 hours |
| DNS IPv4 | `1.1.1.1` | Reachable DNS server advertised to clients |

Choose host numbers from 2 through 254, with the start at or below the end. The gateway is fixed at `192.168.213.1/24`. The router refuses to use an overlapping subnet. A VPN may require its own DNS server. Check the phone’s public exit IP before assuming its traffic follows the VPN.

## Pick a band

| Mode | When to use it |
| --- | --- |
| **Auto** | Start here. Windows chooses a band. Wi-Fi Direct skips Intel driver changes. |
| **2.4 GHz** | Try this if a phone cannot find the 5 GHz network. Width is automatic on the Intel 8265. |
| **5 GHz** | Try this for higher throughput if every client can see the network. |
| **Compat** | Wi-Fi Direct checks up to four starts for channels 36, 40, 44 or 48. If none is available, it tries 2.4 GHz. |

Fixed Wi-Fi Direct bands and Compat require a disconnected Intel Wireless-AC 8265. Keep Ethernet connected. The driver can restart during a band change. Windows chooses the exact channel and may repeat it. Mobile Hotspot offers Auto, 2.4 GHz and 5 GHz subject to Windows support.

## Keep a band ready

For frequent restarts, choose Wi-Fi Direct and a fixed band. Turn on **Keep PC on 2.4 GHz until exit** or its 5 GHz equivalent, then save. This option defaults to off.

Stop still releases the hotspot, temporary gateway and Rust DHCP service. The PC’s own Wi-Fi stays limited to the selected band while HotSoul is idle. To restore the original settings, disable the option and save, or exit from the tray. The first start still has to prepare the adapter.

## Manage devices

![Sample device list with an IPv4 block button and speed presets](devices.png)

Choose a device to block or unblock IPv4 traffic or set a speed limit. Choose **Off** to remove the cap. In Rust mode, the cap covers upload and download combined. Lease entries may remain visible after a phone disconnects. A limit replaces a block.

The laptop graph shows PC traffic. To measure one phone, run the same test on that phone with cellular data off. Compare the same server, band and location.

## Stop and restore

Use the dashboard switch and wait for **Ready** before starting again. Closing the window during sharing hides HotSoul in the tray. Right-click its icon and choose **Stop HotSoul and exit** to close it completely. See [recovery steps](troubleshooting.md#after-an-unexpected-exit) if Windows or HotSoul shuts down unexpectedly.

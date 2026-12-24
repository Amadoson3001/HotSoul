# Contributing to HotSoul

Start with the [user guide](docs/README.md) and [network design](docs/networking.md). Small changes that can be tested without administrator privileges are especially easy to review.

## Build and test

Use a Windows checkout with stable Rust, Cargo, rustfmt and the matching linker. Run the following in PowerShell from the project root.

```powershell
cargo fmt --all --check
cargo test --release --locked
.\scripts\test-radio.ps1
.\build.ps1
.\dist\HotSoul.exe --core-check
.\dist\HotSoul.exe --check
.\dist\HotSoul.exe --check --tray-check
```

The standard suite uses simulated Ethernet frames and real local TCP and UDP sockets. The radio script models the adapter in memory. The UI checks use sample data. The [Windows workflow](.github/workflows/windows.yml) builds and tests without a physical hotspot.

The build replaces `dist\HotSoul.exe`. Exit the tray app before building. The optional `scripts\measure.ps1` measures launch time, memory and CPU. It does not measure phone throughput.

## Find the right code

| Path | Responsibility |
| --- | --- |
| [src/main.rs](src/main.rs) | Application entry point, dashboard binding and UI checks |
| [src/ui](src/ui/) | Slint dashboard and SVG icons |
| [src/platform](src/platform/) | Windows adapters, tethering, Npcap, sharing lifecycle and tray |
| [src/gateway.rs](src/gateway.rs) | Ethernet frames, TCP and UDP forwarding, client policy |
| [src/lease.rs](src/lease.rs) | DHCP pool validation and lease allocation |
| [src/nat.rs](src/nat.rs) | Standalone translation model for offline checks |
| [scripts](scripts/) | Radio tests and resource measurements |

## Test changes safely

Use a network you have permission to share for [live checks](docs/networking.md#verification). Live tests can change routing, Wi-Fi settings or services. Keep them separate from CI. For lifecycle changes, verify startup failure, normal stop and tray exit. Confirm that the temporary gateway is removed and previously running services are restored.

For a UI change, include a screenshot using `--check` sample data. For a performance change, include the measurement method, hardware, band and separate times spent at confirmation prompts.

## Report a bug

Include the Windows build, adapter model, hotspot technology, routing mode, band and the first failed step. Give reproduction steps, the expected result and the actual dashboard message. Redact network names, passwords, addresses, device identifiers and account paths from screenshots and logs. Avoid publishing sensitive security details in a public issue.

## Submit a change

Use a branch based on `main`. Describe the behavior change, tests run and anything still unverified. Keep local binaries, captures and generated diagnostics out of commits. Include `Cargo.lock` when changing dependencies.

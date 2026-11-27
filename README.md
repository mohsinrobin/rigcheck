# RigCheck

A small Windows and Linux app that reads your PC's hardware in one click and tells you, in plain language:

- what's inside (CPU, RAM sticks and slots, GPU, drives and their PCIe link, battery, displays)
- how far each part can be upgraded, and what limits it
- exactly what to buy for more performance, with alternative models, and what **not** to buy
- which kinds of work the machine is good for: 20 use cases (office, programming, Android dev, local AI, CAD/BIM, video editing, gaming …) marked ✅ good / ⚠ limited / ⬆ good after a named upgrade / ❌ not suitable
- **Security** (Windows): open ports, firewall, antivirus, disk encryption, updates and Windows end of support, Remote Desktop and remote-access tools, accounts, hardening settings, old drivers — each with why it matters and how to fix it
- **Speed** (Windows): why the PC feels slow — startup apps, always-on services, full disk and temp files, memory pressure, power plan, CPU hogs, plus the hardware causes (e.g. mismatched RAM)

Useful before buying a laptop: run it on the machine in the shop.

Read-only (it never changes your PC; fixes are explained, with buttons that open the right Windows settings page), no admin rights, no internet, no install. Values that come from RigCheck's own tables instead of the hardware are labelled `from parts database` / `estimate`.

## Download

From [Releases](../../releases):

- **Windows 10/11 (64-bit):** `RigCheck.exe`. It isn't code-signed, so SmartScreen may warn on first run: **More info → Run anyway**.
- **Linux (x86_64):** `rigcheck-linux-x86_64.tar.gz`. Works on Ubuntu 20.04, Debian 11, Fedora 34 and newer, on X11 or Wayland:
  ```sh
  tar -xzf rigcheck-linux-x86_64.tar.gz && ./rigcheck
  ```
  No root needed. Per-stick RAM details come from systemd's udev database (systemd 248+); on older systems RigCheck shows an estimate and says so. On Linux the use-case table also says how each kind of software runs there (native, via Proton, or Windows-only with Linux alternatives).

**Save report** writes a self-contained HTML report (it includes the raw scan data at the bottom).

## Build

Rust stable with the `x86_64-pc-windows-gnu` toolchain and [WinLibs](https://winlibs.com/) (MinGW-w64, POSIX/MSVCRT) installed via winget:

```powershell
winget install BrechtSanders.WinLibs.POSIX.MSVCRT
powershell -ExecutionPolicy Bypass -File build.ps1
```

`build.ps1` runs the tests and writes `RigCheck.exe` next to it.

Linux (from a Linux shell, with [zig](https://ziglang.org/) and `cargo install cargo-zigbuild` for an old-glibc build):

```sh
cargo test
cargo zigbuild --release --target x86_64-unknown-linux-gnu.2.31
```

## How it works

On Windows embedded PowerShell scripts (`src/scan_hw.ps1`, `src/scan_security.ps1`, `src/scan_speed.ps1`, run in parallel) collect data through WMI/CIM as JSON; on Linux `src/linux_scan.rs` and `src/linux_devices.rs` read `/sys`, `/proc`, the udev database and `pci.ids` directly. Both produce the same `Spec` (`src/spec.rs`) → `src/advisor.rs` applies plain if/else rules using `src/cpu_db.rs` (CPU families 2018+), `src/gpu_db.rs` (GPU classes) and `src/knowledge.rs` (part alternatives, use-case requirements, per-model overrides) → shown by `src/main.rs` (egui) and `src/report.rs` (HTML).

To teach it a new part or machine, add a row to those tables. Tests use realistic machine scans in `tests/fixtures/` (Windows) and fake `/sys` trees in `tests/linux/` (Linux).

Part numbers and table values are best-effort; check them before buying.

## License

[MIT](LICENSE)

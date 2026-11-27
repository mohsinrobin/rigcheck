# RigCheck

A small Windows app that reads your PC's hardware in one click and tells you, in plain language:

- what's inside (CPU, RAM sticks and slots, GPU, drives and their PCIe link, battery, displays)
- how far each part can be upgraded, and what limits it
- exactly what to buy for more performance, with alternative models, and what **not** to buy
- which kinds of work the machine is good for: 20 use cases (office, programming, Android dev, local AI, CAD/BIM, video editing, gaming …) marked ✅ good / ⚠ limited / ⬆ good after a named upgrade / ❌ not suitable

Useful before buying a laptop: run it on the machine in the shop.

Read-only, no admin rights, no internet, no install. Values that come from RigCheck's own tables instead of the hardware are labelled `from parts database` / `estimate`.

## Download

Get `RigCheck.exe` from [Releases](../../releases). Windows 10/11, 64-bit.

The exe isn't code-signed, so Windows SmartScreen may warn on first run: **More info → Run anyway**.

**Save report** writes a self-contained HTML report (it includes the raw scan data at the bottom).

## Build

Rust stable with the `x86_64-pc-windows-gnu` toolchain and [WinLibs](https://winlibs.com/) (MinGW-w64, POSIX/MSVCRT) installed via winget:

```powershell
winget install BrechtSanders.WinLibs.POSIX.MSVCRT
powershell -ExecutionPolicy Bypass -File build.ps1
```

`build.ps1` runs the tests and writes `RigCheck.exe` next to it.

## How it works

`src/scan.ps1` (embedded) collects hardware data through WMI/CIM as JSON → `src/spec.rs` parses it → `src/advisor.rs` applies plain if/else rules using `src/cpu_db.rs` (CPU families 2018+), `src/gpu_db.rs` (GPU classes) and `src/knowledge.rs` (part alternatives, use-case requirements, per-model overrides) → shown by `src/main.rs` (egui) and `src/report.rs` (HTML).

To teach it a new part or machine, add a row to those tables. Tests use realistic machine scans in `tests/fixtures/`.

Part numbers and table values are best-effort; check them before buying.

## License

[MIT](LICENSE)

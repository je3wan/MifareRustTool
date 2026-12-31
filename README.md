# MifareRustTool — native cross-platform MIFARE Classic S50 1K tool

[![Build](https://github.com/je3wan/MifareRustTool/actions/workflows/build.yml/badge.svg)](https://github.com/je3wan/MifareRustTool/actions/workflows/build.yml)

MifareRustTool reads, writes, resets and formats MIFARE Classic S50 1K tags
over ACR122U USB and PN532 V2.0 UART readers. It is a native cross-platform
rewrite of the original Yet Another Mifare Tool (YAMT) v1.4.0 (see
[Credits and license](#credits-and-license)).

The network/protocol core is Rust. The user interfaces are native per platform:

| Platform | Front-end | Location |
| --- | --- | --- |
| Linux | Qt6 Widgets (follows the KDE/Breeze platform theme) | `platform/linux-qt/` |
| macOS | SwiftUI | `platform/macos/` |
| Windows | WinUI 3 (Windows App SDK, C#) | `platform/windows/` |
| CLI / core | Rust (`mifarerusttool`) | `src/` |

There is no egui, no .NET/WinForms UI on other platforms, and no dependency on
`libnfc.dll` on Windows.

## Features

- **Identify** — reads UID, BCC, SAK, ATQA, magic-card type and sector 0 access conditions.
- **Read** — reads all 64 blocks and saves a 1024-byte `.dump` (unlocked access conditions).
- **Write** — writes a dump to Gen1, Gen1A, Gen1B and Gen2 CUID tags.
- **Reset** — clears the tag's data blocks (same 42-block list as the original).
- **Format** — factory formats Gen1A/Gen1B tags, optionally with a new 4-byte UID
  (8 hex digits) or a full 16-byte block 0 (32 hex digits). Unchecking the wipe
  option only rewrites the manufacturer block.
- **ACR122U** over direct USB CCID (via `rusb`/libusb) — no `libnfc`, no PC/SC
  daemon required. If the system PC/SC stack already owns the USB interface
  (`pcscd` on Linux, `PCSC.framework` on macOS), the tool automatically falls
  back to PC/SC through `libpcsclite` (loaded at runtime on Linux) or Apple's
  native `PCSC.framework` (macOS), so no root privileges, service restarts,
  security changes or driver changes are needed.
- **PN532 V2.0** over UART (`serialport`, 115200 8N1).
- **Automatic reader detection.** Every operation scans USB (all buses, including
  behind hubs) and serial ports. There is no reader selector in the GUI; `--device`
  is only a CLI override.
- **Simulator** (protocol-accurate PN532/magic-card model) is a Cargo feature used
  only by tests and hardware-free QA. It is compiled out of release builds and
  never listed or reachable in the product UI.

## Repository layout

```
src/                 Rust core library + CLI
  nfc/acr122.rs      ACR122U CCID/USB transport + automatic PC/SC fallback
  nfc/pcsc.rs        ACR122U PC/SC transport (Linux dlopen + macOS PCSC.framework)
  nfc/pn532.rs       PN532 command layer (shared by USB and UART)
  nfc/uart.rs        PN532 UART transport
  nfc/mock.rs        test simulator (feature = "simulator" only)
  nfc/mod.rs         discovery, auto-detection, connection strings
  app.rs             high-level operations and log messages
  mifare/            MIFARE Classic, dump format and key helpers
  ffi.rs             C ABI for the native GUIs
  main.rs            CLI
include/yamt_core.h  C header for the native GUIs (stable yamt_* ABI)
assets/              logo, hicolor icons, desktop entry, udev rules
platform/linux-qt/   Qt6 Widgets GUI + CMake + install script
platform/macos/      SwiftUI app + build script
platform/windows/    WinUI 3 app + build script
tests/               CLI and operation tests (require --features simulator)
```

## Requirements

- Rust 1.75+ (tested with 1.98) and Cargo.
- Linux GUI: Qt 6 (Widgets), CMake 3.21+, Ninja (or Make), C++17 compiler,
  `libudev` headers (for libusb hotplug support).
- macOS GUI: Xcode command line tools (Swift 5.9+) and macOS 13+ deployment target.
- Windows GUI: .NET 8 SDK, Windows App SDK workload (restored by NuGet), MSVC
  Rust target `x86_64-pc-windows-msvc` (or `aarch64-pc-windows-msvc`).

libusb is compiled from source and linked statically (`rusb` feature `vendored`),
so the macOS and Windows builds do not need a preinstalled libusb. On Linux the
PC/SC fallback loads `libpcsclite.so.1` at runtime with `dlopen`; it is not a
build or link dependency, and direct USB/UART operation works without it. On
macOS the fallback links Apple's system `PCSC.framework`, which is present on
every supported macOS installation.

The Rust library crate, shared library (`libyamt.*`), header (`include/yamt_core.h`),
`yamt_*` C symbols and `YAMT_*` environment variables keep their internal names
for ABI and test compatibility; the installed application and binaries are
named `mifarerusttool` / `mifarerusttool-gui` / `MifareRustTool`.

## Build

GitHub Actions builds every target on pushes, pull requests and manual runs
(**Actions → Build → Run workflow**). Download the resulting artifacts from the
workflow run:

| Artifact | Contents |
| --- | --- |
| `MifareRustTool-linux-x86_64` | Standalone `MifareRustTool-linux-x86_64.AppImage` plus the staged Linux install tree tarball (CLI, Qt6 GUI, `libyamt.so`, desktop entry, icons, udev rule) |
| `MifareRustTool-macos-arm64` | `MifareRustTool.app` for Apple Silicon |
| `MifareRustTool-macos-x86_64` | `MifareRustTool.app` for Intel Macs |
| `MifareRustTool-windows-x64` | Single-file self-contained `MifareRustTool-windows-x64.exe` (WinUI 3 + `yamt.dll` bundled, no installer or extra DLLs) |

### Core library and CLI

```sh
cargo build --release
./target/release/mifarerusttool --help
./target/release/mifarerusttool list-devices
./target/release/mifarerusttool identify          # auto-detects the connected reader
```

The release build produces:

- `target/release/mifarerusttool` — CLI binary
- `target/release/libyamt.so` / `.dylib` / `yamt.dll` — shared core for the GUIs
- `target/release/libyamt.a` — static core for the macOS SwiftUI bundle

### Linux (Qt6 Widgets)

```sh
cmake -S platform/linux-qt -B platform/linux-qt/build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build platform/linux-qt/build
./platform/linux-qt/build/mifarerusttool-gui
```

Or build and install (CMake installs `mifarerusttool`, `mifarerusttool-gui`,
`libyamt.so`, the desktop entry, the hicolor icons and the udev rule):

```sh
./platform/linux-qt/install-linux.sh                    # /usr/local, reloads udev
PREFIX=$HOME/.local ./platform/linux-qt/install-linux.sh  # per-user install
```

The Qt UI uses the platform theme (Breeze/KDE on Plasma, Adwaita/GNOME on GNOME)
so it looks native. It shows the auto-detected reader in the header (e.g.
`ACR122U - bus 1 addr 9`), and `mifarerusttool` with no subcommand launches the
sibling `mifarerusttool-gui` binary.

To build a standalone AppImage (Qt6 runtime, plugins, `libyamt.so`, GUI and CLI
bundled into one executable):

```sh
./platform/linux-qt/build-appimage.sh
./dist/MifareRustTool-linux-x86_64.AppImage            # launches the GUI
./dist/MifareRustTool-linux-x86_64.AppImage identify   # CLI inside the AppImage
```

The script downloads `linuxdeploy`, its Qt plugin and `appimagetool` into
`platform/linux-qt/build/appimage-tools/` and writes the AppImage to `dist/`.

### macOS (SwiftUI)

```sh
./platform/macos/build.sh
open platform/macos/build/MifareRustTool.app
```

`build.sh` compiles the Rust static library for the host architecture, compiles
the SwiftUI sources with a bridging header to `include/yamt_core.h`, assembles
`MifareRustTool.app` (Info.plist, icon, generated `.icns`) and ad-hoc signs it.
Untested on this Linux host: the project files and build script are complete,
but a macOS machine is required to compile and run them.

### Windows (WinUI 3)

```powershell
.\platform\windows\build.ps1
.\platform\windows\build\publish-x64\MifareRustTool.exe
```

`build.ps1` builds `yamt.dll` for the MSVC target and publishes the unpackaged,
self-contained WinUI 3 app (`WindowsPackageType=None`,
`WindowsAppSDKSelfContained=true`) as a single file. `yamt.dll`, the Windows
App SDK runtime and the .NET runtime are bundled into
`platform/windows/build/publish-x64/MifareRustTool.exe`; the EXE extracts its
bundled components to a temporary directory on first launch and needs no
installer or side-by-side DLLs. Untested on this Linux host: the C#/XAML
project is complete, but Windows is required to compile and run it.

## Reader permissions and pcscd (Linux)

The udev rule in `assets/99-mifarerusttool.rules` grants the active session
access (`TAG+="uaccess"`) to ACR122U USB readers (`072f:2200`, `072f:2214`,
`072f:90cc`) and PN532 UART ports (`ttyUSB*`, `ttyACM*`). It is installed by
CMake/`install-linux.sh`; manually:

```sh
sudo cp assets/99-mifarerusttool.rules /etc/udev/rules.d/99-mifarerusttool.rules
sudo udevadm control --reload && sudo udevadm trigger
```

The rule is only needed for the direct USB path (systems without `pcscd`, or
when forcing `--device acr122`). Desktops that run `pcscd` work without it:
`pcscd` claims the reader through usbfs, and MifareRustTool uses the PC/SC
fallback described below. This is the common reason a reader appears to work
only on one port (or only after running a script such as `direct-usb.sh`): the
helper script stops `pcscd` with `sudo`, which is disruptive, requires an
interactive terminal and is specific to one init system. MifareRustTool does
not do that — it talks to the reader through the already-running PC/SC service
instead.

## How automatic reader detection works

- ACR122U: every USB bus and port is enumerated (root ports and ports behind
  USB hubs alike) for ACS VID `0x072F` PIDs `0x2200` (ACR122U PICC Interface),
  `0x2214` and `0x90CC`. The driver speaks CCID directly (`PC_to_RDR_Escape` /
  `PC_to_RDR_XfrBlock`), tracks the CCID sequence number, skips asynchronous
  notifications, and retries interface claiming. Some ACR122U firmware revises
  return `0x80`/`0x81` in the CCID status byte on successful exchanges; only the
  standard `0xE0..0xEF` error range is treated as a failure.
- PN532 UART: available `/dev/ttyUSB*`, `/dev/ttyACM*`, `/dev/ttyAMA*` and
  `/dev/rfcomm*` ports are probed with the PN532 SAMConfiguration/firmware
  handshake.
- **PC/SC fallback (automatic, Linux and macOS).** If direct USB
  opening/claiming fails with `Busy` or `Access` — typically because `pcscd`
  on Linux or the system CCID/PC/SC stack on macOS claimed the ACR122U — the
  tool opens the ACR122U through the platform PC/SC stack
  (`libpcsclite.so.1` via `dlopen` on Linux, native `PCSC.framework` on macOS)
  and sends the same ACR122U PN532 pseudo-APDUs with `SCardTransmit` (raw
  direct mode on Linux, the shared PICC interface on macOS). Works behind USB
  hubs, needs no udev rule, no root password, no security/driver changes and
  no service stops, and keeps PC/SC available to other applications.
  `--device pcsc[:N]` forces this transport explicitly.
- `auto` tries each attached hardware reader in order (ACR122U first, then PN532
  UART). The GUI header shows the detected reader; **Rescan** re-runs detection.

Connected log lines name the physical transport:

- ACR122U: `Connected to ACR122U (PN532 firmware v1.6).`
- PN532 UART: `Connected to PN532 v1.7.`
- Test simulator (QA builds only): `Connected to Simulator (PN532 v1.7).`

## Simulator (tests / QA only)

The simulator implements the PN532 host protocol and a MIFARE Classic card
model, including Gen1/Gen1-locked/Gen1A/Gen1B/Gen2 CUID behaviour. It is gated
behind the `simulator` Cargo feature (off by default) and is not present in
release binaries:

```sh
cargo test                        # product tests
cargo test --features simulator   # full suite including simulator tests
```

For hardware-free GUI QA, build a simulator-enabled core in an isolated target
directory and point the FFI layer at a simulator connection (only honoured in
`--features simulator` builds):

```sh
cmake -S platform/linux-qt -B platform/linux-qt/build-sim -G Ninja \
      -DCMAKE_BUILD_TYPE=Release -DYAMT_SIMULATOR=ON
cmake --build platform/linux-qt/build-sim
YAMT_SIMULATOR_CONNECTION=mock:gen1a:01020304 ./platform/linux-qt/build-sim/mifarerusttool-gui
```

Mock connection strings: `mock[:kind[:uid8hex]]` where `kind` is one of `gen1`,
`gen1-locked`, `gen1a`, `gen1b`, `gen2`, `gen2-fresh`. Release builds reject
them (`unknown NFC reader connection string`), and `cargo build --release`
contains no simulator strings.

## CLI

```
mifarerusttool [OPTIONS] [COMMAND]

Commands:
  gui           Open the graphical interface (default when no command is given)
  identify      Identify the tag in the field and print its details
  read          Read the tag and save it as dumps/<UID>_<timestamp>.dump
  write <dump>  Write a dump to the tag
  reset         Reset the data on the tag
  format        Factory format a Gen1A/Gen1B tag and optionally set a new UID or block 0
  list-devices  List detected USB/UART readers

Options:
  --device <CONNECTION>   Reader override (default: auto-detect)
  --log-level <LEVEL>     trace|debug|info|warning|error|critical (default: info)
```

`--device` accepts `auto`, `acr122[:N|:usb:BUS:ADDR|:VID:PID]`,
`pcsc[:N]` (Linux/macOS PC/SC transport), `pn532[:/dev/ttyUSB0[@baud]]`, `uart:...`,
or a device path such as `/dev/ttyUSB0`. In normal use none of this is needed:
the reader is detected automatically and the working transport is chosen for
you.

CLI dumps are written to `<cwd or $YAMT_HOME>/dumps/`. Native GUIs write to
`Documents/MifareRustTool/dumps/` and offer an **Open Dumps Folder** button.

## Native FFI

The Qt6, SwiftUI and WinUI 3 front-ends link the same Rust core through
`include/yamt_core.h` (the C ABI keeps its original `yamt_*` symbol names):

- `yamt_core_new/free`, `yamt_core_set_log_callback`, `yamt_core_set_base_dir`
- `yamt_identify`, `yamt_read`, `yamt_write`, `yamt_reset`, `yamt_format`
- `yamt_reader_describe` / `yamt_string_free`
- `yamt_validate_dump` (Write-tab validation/summary)
- `yamt_version`

All operations auto-detect the reader. Logs are streamed synchronously through
the callback; each GUI marshals them to its UI thread (Qt queued signal, Swift
`Task { @MainActor }`, WinUI `DispatcherQueue`). Return values are `0` on
success; the last error text is available from `yamt_core_last_error`.

## Parity with the original v1.4.0 and intentional deviations

Kept identical:

- Command set, operation flow and confirmation prompts.
- `RESET_BLOCK_IDXS`: the same 42 blocks in the same order as the original
  (it omits 0x04, 0x22 and 0x3E).
- Gen1/Gen1-locked/Gen1A/Gen1B/Gen2 CUID flows, dump header layout and
  1024-byte dump format (unlocked access conditions when saving).
- `format --no-format` logs `NFC tag updated.` / `NFC tag UID updated.` and
  restores CRC/easy framing on failure.
- `SetUid` reports success only after a successful write.

Deviations:

- Reader I/O is implemented natively in Rust instead of libnfc;
  `Failed to initialize libnfc.` becomes `Failed to initialize NFC reader.`
- The Identify connection line names the physical reader
  (`Connected to ACR122U (PN532 firmware v1.6).`) instead of reporting a bare
  PN532 firmware version, because an ACR122U contains a PN532 chip.
- The GUI is a native per-platform app instead of WinForms; the simulator is
  removed from product builds.
- Fixed `ReadAccessConditions` deriving keys for the wrong sector in the
  original (uses the sector of the block being read).
- The product is branded MifareRustTool and its UI text describes a general
  MIFARE Classic S50 1K tool; the original branding and game-specific wording
  were replaced.

## Credits and license

**Author:** Jeewan

**Credit:** this project is based on the code and operation flow of
[Yet Another Mifare Tool (YAMT)](https://github.com/skylandersNFC/Yet-Another-Mifare-Tool)
v1.4.0 by skylandersNFC. Thanks to the original author — this rewrite takes
his code as its starting point and would not exist without it.

**AI assistance:** this project was developed with the assistance of AI.

MifareRustTool is released under the MIT License (see `LICENSE`). Third-party
components and their licenses — including the vendored libusb (LGPL-2.1) and
serialport (MPL-2.0) — are listed in `THIRD-PARTY-NOTICES.md`, with license
texts in `LICENSES/`.

The original Yet Another Mifare Tool repository had no license file when this
rewrite was prepared.

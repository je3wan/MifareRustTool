# Third-party notices

MifareLinuxTool is released under the MIT License (see `LICENSE`). It uses the following
third-party components. None of them are modified by this repository unless
noted in the build scripts.

| Component | Version | License | Project |
| --- | --- | --- | --- |
| `rusb` / `libusb1-sys` (Rust bindings) | 0.9.4 / 0.7.0 | MIT | https://github.com/a1ien/rusb |
| libusb (vendored C library built by `libusb1-sys`) | 1.0.27 | LGPL-2.1-or-later | https://libusb.info/ |
| `serialport` | 4.10.1 | MPL-2.0 | https://github.com/serialport/serialport-rs |
| `chrono` | 0.4 | MIT OR Apache-2.0 | https://github.com/chronotope/chrono |
| `clap` | 4.x | MIT OR Apache-2.0 | https://github.com/clap-rs/clap |
| `libc` | 0.2 | MIT OR Apache-2.0 | https://github.com/rust-lang/libc |
| Qt 6 Widgets (Linux GUI, linked dynamically to the system Qt) | 6.x | LGPL-3.0 / GPL-3.0 (Qt dual license) | https://www.qt.io/ |
| PC/SC (`libpcsclite`, loaded at runtime by the Linux fallback) | system | LGPL-2.1-or-later | https://pcsclite.apdu.fr/ |
| WinUI 3 / Windows App SDK / .NET (Windows GUI, fetched at build time) | see project | Microsoft terms | https://github.com/microsoft/WindowsAppSDK |

A complete transitive Rust dependency list, including license identifiers and
repository URLs, can be generated with:

```sh
cargo metadata --format-version 1
cargo tree
```

## libusb (LGPL-2.1-or-later)

The `vendored` feature of `rusb` compiles libusb 1.0.27 from the source
bundled in the `libusb1-sys` crate and links it statically. The libusb license
text is in `LICENSES/libusb-LGPL-2.1.txt`.

The full source of MifareLinuxTool, the Cargo lockfile pinning `libusb1-sys` 0.7.0 (and
therefore the exact libusb source), and the build instructions in `README.md`
are provided so that anyone can rebuild or relink MifareLinuxTool against a modified
libusb. If you distribute prebuilt binaries, make sure your distribution
satisfies LGPL-2.1 section 6 — for example by also offering the relinkable
object files, or by building against a system shared libusb instead of the
vendored static copy.

## serialport (MPL-2.0)

`serialport` is used unmodified as a Cargo dependency. Its license text is in
`LICENSES/serialport-MPL-2.0.txt`.

## Qt (Linux GUI)

The Linux GUI is built from source against the system Qt 6 installation and
links Qt dynamically; Qt itself is not distributed in this repository.
If you package a self-contained Linux bundle (AppImage, Flatpak, etc.), review
Qt's LGPL-3.0 obligations for relinking and license notices before publishing
it.

## Windows GUI packages

The WinUI 3 project is unpackaged and self-contained and pulls Windows App SDK
and .NET runtime packages from NuGet during `dotnet publish`. Review Microsoft's
redistribution terms for those packages before uploading a self-contained
Windows build.

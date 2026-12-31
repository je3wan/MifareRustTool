//! MifareLinuxTool — native cross-platform MIFARE Classic S50 1K utility.
//!
//! This crate implements the full feature set without .NET or
//! `libnfc`: direct ACR122U (USB CCID) and PN532 (UART) drivers, the PN532
//! command layer, MIFARE Classic S50 1K operations (including the Gen1A /
//! Gen1B backdoor and Gen2 CUID handling) and 1024-byte dump handling.
//!
//! The same crate provides:
//! - the `mifarelinuxtool` command-line tool,
//! - a stable C ABI ([`ffi`]) consumed by the native GUIs (Qt6 on Linux,
//!   SwiftUI on macOS, WinUI 3 on Windows).
//!
//! The protocol simulator (`nfc::mock`) is compiled only with the
//! `simulator` Cargo feature. It is used by the test-suite and never included
//! in release builds of the application or its GUIs.

pub mod app;
pub mod crypto;
pub mod error;
pub mod ffi;
pub mod log;
pub mod mifare;
pub mod nfc;

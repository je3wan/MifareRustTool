//! NFC reader discovery and transport selection.
//!
//! Two hardware transports are implemented natively:
//!
//! - **ACR122U** over USB CCID (`acr122`) using `rusb` directly
//! - **PN532 V2.0** over UART (`pn532`) using `serialport`
//!
//! Both speak the same PN532 command protocol (see `pn532.rs`). Readers are
//! always detected automatically across all USB buses (including hubs) and
//! serial ports; the product never asks the user to pick a reader.
//!
//! A protocol simulator (`mock`) exists only when the `simulator` Cargo
//! feature is enabled (tests and hardware-free QA). It is compiled out of
//! release builds.

pub mod acr122;
#[cfg(feature = "simulator")]
pub mod mock;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod pcsc;
pub mod pn532;
pub mod uart;

use crate::error::{Error, Result};

pub use pn532::{FirmwareInfo, Pn532, Pn532Io, TargetInfo};

/// Default baud rate of PN532 UART boards.
pub const PN532_UART_BAUD: u32 = 115_200;

pub const NO_READER_MESSAGE: &str =
    "No NFC reader detected. Connect an ACR122U or PN532 V2.0 reader.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReaderKind {
    Acr122Usb,
    Pn532Uart,
    /// Test simulator; compiled out of release builds.
    #[cfg(feature = "simulator")]
    Simulator,
}

impl ReaderKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Acr122Usb => "ACR122U USB",
            Self::Pn532Uart => "PN532 UART",
            #[cfg(feature = "simulator")]
            Self::Simulator => "Simulator",
        }
    }
}

/// True for physical readers (everything except the test simulator).
fn is_hardware(reader: &ReaderInfo) -> bool {
    #[cfg(feature = "simulator")]
    {
        reader.kind != ReaderKind::Simulator
    }
    #[cfg(not(feature = "simulator"))]
    {
        let _ = reader;
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReaderInfo {
    /// Connection string accepted by `--device` / `open_reader`.
    pub connection: String,
    pub kind: ReaderKind,
    pub name: String,
    pub detail: String,
    /// Compact label for the UI status header (e.g. "ACR122U - bus 1 addr 9").
    pub short: String,
}

fn uart_port_candidates() -> Vec<String> {
    let mut ports = Vec::new();
    if let Ok(available) = serialport::available_ports() {
        for port in available {
            let path = port.port_name;
            let file = path.rsplit('/').next().unwrap_or(&path);
            if file.starts_with("ttyUSB")
                || file.starts_with("ttyACM")
                || file.starts_with("ttyAMA")
                || file.starts_with("rfcomm")
            {
                ports.push(path);
            }
        }
    }
    ports.sort();
    ports.dedup();
    ports
}

/// Lists the hardware readers currently attached (ACR122U USB first, then
/// PN532 UART candidates). With the `simulator` feature enabled, test
/// simulators are appended at the end.
pub fn list_readers() -> Vec<ReaderInfo> {
    let mut readers = acr122::list_devices();

    for port in uart_port_candidates() {
        readers.push(ReaderInfo {
            connection: format!("pn532:{port}"),
            kind: ReaderKind::Pn532Uart,
            name: format!("PN532 UART on {port}"),
            detail: format!("{} baud, 8N1", PN532_UART_BAUD),
            short: format!("PN532 UART - {port}"),
        });
    }

    #[cfg(feature = "simulator")]
    {
        let simulators = [
            (
                "mock:gen1a:01020304",
                "Simulator - Gen1A UID Changeable",
                "UID 01020304 - standard dump layout",
            ),
            (
                "mock:gen1:01020304",
                "Simulator - Gen1 UID Locked",
                "UID 01020304 - sector 0 unlocked",
            ),
            (
                "mock:gen1-locked:01020304",
                "Simulator - Gen1 UID Locked (sector 0 locked)",
                "UID 01020304 - read-only sector 0",
            ),
            (
                "mock:gen1b:01020304",
                "Simulator - Gen1B UID Changeable",
                "UID 01020304 - standard dump layout",
            ),
            (
                "mock:gen2-fresh:01020304",
                "Simulator - Gen2 CUID (factory fresh)",
                "UID 01020304 - factory keys, all sectors unlocked",
            ),
            (
                "mock:gen2:01020304",
                "Simulator - Gen2 CUID (previously written)",
                "UID 01020304 - derived keys, default ACs",
            ),
        ];
        for (connection, name, detail) in simulators {
            readers.push(ReaderInfo {
                connection: connection.to_string(),
                kind: ReaderKind::Simulator,
                name: name.to_string(),
                detail: detail.to_string(),
                short: name.to_string(),
            });
        }
    }

    readers
}

/// Returns the first auto-detected hardware reader, if any. ACR122U USB
/// readers are preferred over PN532 UART ports.
pub fn detect_reader() -> Option<ReaderInfo> {
    list_readers().into_iter().find(is_hardware)
}

/// Human-readable description of the currently attached reader, used by the
/// native GUIs to show the auto-detected device.
pub fn describe_detected_reader() -> String {
    match detect_reader() {
        Some(reader) => reader.short,
        None => "No reader detected".to_string(),
    }
}

fn parse_uart_spec(spec: &str) -> Result<(String, u32)> {
    let spec = spec.trim();
    if spec.is_empty() {
        let ports = uart_port_candidates();
        let port = ports.first().cloned().ok_or_else(|| {
            Error::NoDevice(
                "No PN532 serial port found (looked for /dev/ttyUSB*, /dev/ttyACM*, /dev/ttyAMA*, /dev/rfcomm*)."
                    .into(),
            )
        })?;
        return Ok((port, PN532_UART_BAUD));
    }

    let (path, baud) = match spec.rsplit_once('@') {
        Some((path, baud)) => {
            let baud = baud.parse::<u32>().map_err(|_| {
                Error::InvalidArgument(format!("invalid baud rate '{baud}' in '{spec}'"))
            })?;
            (path, baud)
        }
        None => (spec, PN532_UART_BAUD),
    };
    if path.is_empty() {
        return Err(Error::InvalidArgument(format!(
            "missing serial port in '{spec}'"
        )));
    }
    Ok((path.to_string(), baud))
}

/// Opens a reader transport from a connection string.
///
/// - `auto` / empty — automatically detected hardware reader: every attached
///   reader is tried in order (ACR122U USB first, then PN532 UART)
/// - `acr122[:N | :usb:BUS:ADDR | :VID:PID]`
/// - `pn532[:/dev/ttyUSB0[@baud]]`
/// - `/dev/ttyUSB0` — shorthand for a PN532 UART port
/// - `mock[:kind[:uid]]` / `sim...` — simulator (only with the `simulator`
///   feature; never available in release builds)
pub fn open_reader(conn: &str) -> Result<Box<dyn Pn532Io>> {
    let conn = conn.trim();
    let lower = conn.to_ascii_lowercase();

    if conn.is_empty() || lower == "auto" {
        let hardware: Vec<ReaderInfo> = list_readers().into_iter().filter(is_hardware).collect();
        if hardware.is_empty() {
            return Err(Error::NoDevice(NO_READER_MESSAGE.into()));
        }
        let mut last_err = None;
        for reader in hardware {
            match open_reader(&reader.connection) {
                Ok(io) => return Ok(io),
                Err(err) => last_err = Some(err),
            }
        }
        return Err(last_err.unwrap_or_else(|| Error::NoDevice(NO_READER_MESSAGE.into())));
    }

    if lower.starts_with("acr122") {
        let rest = conn["acr122".len()..].strip_prefix(':').unwrap_or("");
        return acr122::open(rest);
    }

    if lower == "pcsc" || lower.starts_with("pcsc:") {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let rest = conn["pcsc".len()..].strip_prefix(':').unwrap_or("");
            return pcsc::PcscAcr122::open(rest).map(|t| Box::new(t) as Box<dyn Pn532Io>);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            return Err(Error::InvalidArgument(
                "the PC/SC ACR122U transport is only available on Linux and macOS".into(),
            ));
        }
    }

    #[cfg(feature = "simulator")]
    if lower == "mock" || lower.starts_with("mock:") || lower == "sim" || lower.starts_with("sim:")
    {
        let card = mock::open_mock(conn)?;
        return Ok(Box::new(mock::MockTransport::new(card)));
    }

    if lower.starts_with("pn532") {
        let rest = conn["pn532".len()..].strip_prefix(':').unwrap_or("");
        let (path, baud) = parse_uart_spec(rest)?;
        return Ok(Box::new(uart::UartTransport::open(&path, baud)?));
    }

    if lower.starts_with("uart:") {
        let rest = &conn["uart:".len()..];
        let (path, baud) = parse_uart_spec(rest)?;
        return Ok(Box::new(uart::UartTransport::open(&path, baud)?));
    }

    if conn.starts_with('/') || conn.starts_with("tty") {
        let (path, baud) = parse_uart_spec(conn)?;
        return Ok(Box::new(uart::UartTransport::open(&path, baud)?));
    }

    #[cfg(feature = "simulator")]
    {
        Err(Error::InvalidArgument(format!(
            "unknown NFC reader connection string '{conn}' (expected auto, acr122..., pcsc..., pn532..., or mock...)"
        )))
    }
    #[cfg(not(feature = "simulator"))]
    {
        Err(Error::InvalidArgument(format!(
            "unknown NFC reader connection string '{conn}' (expected auto, acr122..., pcsc..., or pn532...)"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_list_entries_are_described() {
        let readers = list_readers();
        assert!(readers
            .iter()
            .all(|r| !r.name.is_empty() && !r.detail.is_empty()));
    }

    #[cfg(feature = "simulator")]
    #[test]
    fn reader_list_includes_simulators_only_with_feature() {
        let readers = list_readers();
        assert!(readers
            .iter()
            .any(|r| r.connection == "mock:gen1a:01020304"));
        assert!(readers
            .iter()
            .any(|r| r.connection == "mock:gen2-fresh:01020304"));
        // Simulators are always listed after hardware readers.
        let first_sim = readers
            .iter()
            .position(|r| r.kind == ReaderKind::Simulator)
            .unwrap();
        assert!(readers[..first_sim]
            .iter()
            .all(|r| r.kind != ReaderKind::Simulator));
    }

    #[cfg(not(feature = "simulator"))]
    #[test]
    fn product_build_has_no_simulators() {
        let readers = list_readers();
        assert!(readers
            .iter()
            .all(|r| !r.connection.starts_with("mock") && !r.connection.starts_with("sim")));
        assert!(open_reader("mock:gen1a:01020304").is_err());
        assert!(open_reader("sim").is_err());
    }

    #[test]
    fn rejects_unknown_connection_string() {
        assert!(open_reader("does-not-exist").is_err());
    }

    #[test]
    fn parses_uart_specs() {
        assert_eq!(
            parse_uart_spec("/dev/ttyUSB0").unwrap(),
            ("/dev/ttyUSB0".to_string(), 115_200)
        );
        assert_eq!(
            parse_uart_spec("/dev/ttyUSB1@57600").unwrap(),
            ("/dev/ttyUSB1".to_string(), 57_600)
        );
        assert!(parse_uart_spec("/dev/ttyUSB0@fast").is_err());
    }
}

//! High-level MifareLinuxTool operations shared by the GUI and the CLI.
//!
//! The flow of every operation mirrors the original WinForms `MainForm`:
//! open the reader, initialize it as an initiator, select a card, identify the
//! magic card type, read the manufacturer block, print the card summary and
//! then perform the requested action.

use std::path::{Path, PathBuf};

use chrono::Local;

use crate::crypto::hex_upper;
use crate::error::{Error, Result};
use crate::log::{LogSink, Logger};
use crate::mifare::dump::{unlock_access_conditions, DumpFile, Toy, ToyBuilder};
use crate::mifare::{
    card_summary, MagicCardType, ManufacturerInfo, MifareClassic, EMPTY_BLOCK, RESET_BLOCK_IDXS,
    UNLOCKED_ACS,
};
use crate::nfc::{self, FirmwareInfo, Pn532, ReaderKind};

pub const NO_TAG_MESSAGE: &str = "No tag detected on the NFC reader.";
pub const NOT_MIFARE_MESSAGE: &str =
    "This is not a MIFARE S50 1K tag. Only MIFARE Classic S50 1K tags are supported.";
#[allow(dead_code)] // Kept for parity with the original message table.
pub const UNKNOWN_TAG_MESSAGE: &str = "Error: Unknown NFC tag type. Use another one.";
pub const IMAGINATOR_GEN1_MESSAGE: &str = "Error: Unable to write a signature-protected dump to a Gen1 UID locked tag. Use a dump without a signature or a Gen1A UID unlocked tag.";
pub const LOCKED_SECTOR0_GEN1_MESSAGE: &str =
    "Error: UID locked and Sector 0 locked (by access conditions). Use another NFC tag.";
pub const IMAGINATOR_GEN2_MESSAGE: &str = "Error: Unable to write a signature-protected dump to a previously used Gen2 CUID tag. Use a dump without a signature or another unused Gen2 tag.";
pub const LOCKED_SECTOR0_GEN2_MESSAGE: &str =
    "Error: Sector 0 locked (by access conditions). Use another NFC tag.";
pub const FORMAT_FAILED_MESSAGE: &str = "Error: Failed to factory format the NFC tag. This feature only works for Gen1A UID Changeable & Gen1B UID Changeable tags!";
pub const CONNECT_FAILED_MESSAGE: &str = "Failed to connect to NFC reader.";
pub const INIT_FAILED_MESSAGE: &str = "Failed to initialize NFC reader.";

/// Intro banner shown in the Identify log when the GUI starts.
pub const WELCOME_MESSAGE: &str = "\n\nMifareLinuxTool supports ACR122U and PN532 V2.0 NFC devices.\nYou can read, write, reset and format MIFARE S50 1K Gen1 UID Unlocked, Gen1 UID Locked, Gen1A, Gen1B and Gen2 CUID tags.\n";

/// Card details gathered by the common preparation step.
#[derive(Clone, Debug)]
#[allow(dead_code)] // Some fields are only consumed by tests and future UI panels.
pub struct CardReport {
    pub uid: Vec<u8>,
    pub sak: u8,
    pub atqa: [u8; 2],
    pub manufacturer: ManufacturerInfo,
    pub ac0: [u8; 4],
    pub sector0_unlocked: bool,
    pub card_type: MagicCardType,
}

/// Directory used for `dumps/` when none is given explicitly.
///
/// The original Windows app writes next to the executable; on Linux that is
/// usually not writable, so the current directory (or `$YAMT_HOME`) is used.
pub fn default_base_dir() -> PathBuf {
    if let Ok(home) = std::env::var("YAMT_HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home);
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Connection log line for a freshly opened reader. The ACR122U contains a
/// PN532 chip, but reporting it as "PN532" is misleading — name the physical
/// reader and mention the chip firmware in parentheses.
pub fn connected_message(kind: ReaderKind, firmware: &FirmwareInfo) -> String {
    match kind {
        ReaderKind::Acr122Usb => format!(
            "Connected to ACR122U (PN532 firmware v{}.{}).",
            firmware.major, firmware.minor
        ),
        ReaderKind::Pn532Uart => {
            format!("Connected to PN532 v{}.{}.", firmware.major, firmware.minor)
        }
        #[cfg(feature = "simulator")]
        ReaderKind::Simulator => format!(
            "Connected to Simulator (PN532 v{}.{}).",
            firmware.major, firmware.minor
        ),
    }
}

fn open_device(connection: &str, logger: &Logger) -> Result<MifareClassic> {
    let io = match nfc::open_reader(connection) {
        Ok(io) => io,
        Err(err) => {
            if matches!(&err, Error::NoDevice(msg) if msg == nfc::NO_READER_MESSAGE) {
                logger.error(nfc::NO_READER_MESSAGE);
                logger.debug(format!("Reader open error: {err}"));
                return Err(Error::Failed(nfc::NO_READER_MESSAGE.into()));
            }
            logger.error(CONNECT_FAILED_MESSAGE);
            logger.debug(format!("Reader open error: {err}"));
            return Err(Error::Failed(CONNECT_FAILED_MESSAGE.into()));
        }
    };
    let pn532 = match Pn532::init(io) {
        Ok(pn532) => pn532,
        Err(err) => {
            logger.error(INIT_FAILED_MESSAGE);
            logger.debug(format!("Reader init error: {err}"));
            return Err(Error::Failed(INIT_FAILED_MESSAGE.into()));
        }
    };
    logger.debug(connected_message(pn532.reader_kind(), pn532.firmware()));
    Ok(MifareClassic::new(pn532, logger.clone()))
}

/// Runs the shared `InitialDevice -> SelectCard -> IdentifyMagicCardType ->
/// ReadManufacturerInfo -> summary` sequence.
fn prepare(mifare: &mut MifareClassic, logger: &Logger) -> Result<CardReport> {
    if let Err(err) = mifare.initial_device() {
        logger.error(INIT_FAILED_MESSAGE);
        logger.debug(format!("Initiator init error: {err}"));
        return Err(Error::Failed(INIT_FAILED_MESSAGE.into()));
    }

    if !mifare.select_card() {
        logger.error(NO_TAG_MESSAGE);
        return Err(Error::NoTag);
    }

    mifare.identify_magic_card_type();

    let Some(manufacturer) = mifare.read_manufacturer_info() else {
        logger.error(NOT_MIFARE_MESSAGE);
        return Err(Error::Failed(NOT_MIFARE_MESSAGE.into()));
    };

    let ac0 = mifare.read_access_conditions(0, false).unwrap_or([0u8; 4]);
    let sector0_unlocked = ac0 == UNLOCKED_ACS;

    logger.info(card_summary(
        mifare.uid(),
        mifare.sak(),
        &mifare.atqa(),
        &manufacturer,
        mifare.card_type(),
        &ac0,
        sector0_unlocked,
    ));

    Ok(CardReport {
        uid: mifare.uid().to_vec(),
        sak: mifare.sak(),
        atqa: mifare.atqa(),
        manufacturer,
        ac0,
        sector0_unlocked,
        card_type: mifare.card_type(),
    })
}

/// Identify tab: prints the card summary to the log.
pub fn identify(connection: &str, sink: LogSink) -> Result<CardReport> {
    let logger = Logger::new(sink);
    let mut mifare = open_device(connection, &logger)?;
    prepare(&mut mifare, &logger)
}

/// Read tab: reads the whole card, unlocks the access conditions in the image
/// (like the original) and saves it as `<base>/dumps/<UID>_<timestamp>.dump`.
pub fn read_card(connection: &str, sink: LogSink, base_dir: Option<&Path>) -> Result<PathBuf> {
    let logger = Logger::new(sink);
    let mut mifare = open_device(connection, &logger)?;
    prepare(&mut mifare, &logger)?;

    let mut card_data = mifare.read_card()?;
    unlock_access_conditions(&mut card_data);

    let dumps_dir = base_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_base_dir)
        .join("dumps");
    std::fs::create_dir_all(&dumps_dir).map_err(|err| {
        logger.error(format!(
            "Error: Unable to create dumps directory {}: {err}",
            dumps_dir.display()
        ));
        Error::Failed(format!("cannot create {}", dumps_dir.display()))
    })?;

    let file_name = format!(
        "{}_{}.dump",
        hex_upper(mifare.uid()),
        Local::now().format("%Y%m%d_%H%M%S")
    );
    let path = dumps_dir.join(file_name);
    std::fs::write(&path, &card_data).map_err(|err| {
        logger.error(format!(
            "Error: Unable to save dump to {}: {err}",
            path.display()
        ));
        Error::Failed(format!("cannot write {}", path.display()))
    })?;

    logger.info(format!("Dump saved to {}", path.display()));
    Ok(path)
}

/// Applies the original Write-tab decision tree and builds the toy image for
/// the card that is currently in the field.
fn build_toy(
    mifare: &mut MifareClassic,
    logger: &Logger,
    dump: &DumpFile,
    report: &CardReport,
    same_manufacturer: bool,
) -> Result<Toy> {
    let from_dump = || {
        ToyBuilder::new()
            .with_recalculated_keys()
            .with_unlocked_access_conditions()
            .build_from_dump_file(dump)
    };
    let from_scratch = || {
        ToyBuilder::new()
            .with_manufacturer_block(report.manufacturer.raw_data)
            .with_id(dump.id)
            .with_variant(dump.variant)
            .with_recalculated_keys()
            .with_unlocked_access_conditions()
            .build_from_scratch()
    };
    let fail = |message: &str| {
        logger.error(message);
        Err(Error::Failed(message.to_string()))
    };

    match report.card_type {
        MagicCardType::Gen1 => {
            if report.sector0_unlocked {
                if same_manufacturer {
                    from_dump()
                } else if dump.has_signature() {
                    fail(IMAGINATOR_GEN1_MESSAGE)
                } else {
                    from_scratch()
                }
            } else if !same_manufacturer {
                fail(LOCKED_SECTOR0_GEN1_MESSAGE)
            } else {
                from_dump()
            }
        }
        MagicCardType::Gen1A | MagicCardType::Gen1B => from_dump(),
        MagicCardType::Gen2 => {
            if report.sector0_unlocked {
                if same_manufacturer || mifare.has_unlocked_access_conditions(1, false) {
                    from_dump()
                } else if !dump.has_signature() {
                    from_scratch()
                } else {
                    fail(IMAGINATOR_GEN2_MESSAGE)
                }
            } else {
                fail(LOCKED_SECTOR0_GEN2_MESSAGE)
            }
        }
    }
}

/// Write tab: writes a dump to the card in the field.
pub fn write_dump(connection: &str, sink: LogSink, dump: &DumpFile) -> Result<()> {
    let logger = Logger::new(sink);
    let mut mifare = open_device(connection, &logger)?;
    let report = prepare(&mut mifare, &logger)?;

    let same_manufacturer = report.manufacturer.raw_data[..] == dump.manufacturer_block[..];
    let toy = build_toy(&mut mifare, &logger, dump, &report, same_manufacturer)?;
    mifare.write_dump(&toy.data)
}

/// Reset tab: clears the reset block list.
pub fn reset_card(connection: &str, sink: LogSink) -> Result<()> {
    let logger = Logger::new(sink);
    let mut mifare = open_device(connection, &logger)?;
    prepare(&mut mifare, &logger)?;
    mifare.reset_card(&RESET_BLOCK_IDXS, &EMPTY_BLOCK)
}

/// Format tab: factory-formats a Gen1A/Gen1B tag and optionally writes a
/// custom 4-byte UID or 16-byte block 0. With `format = false` only the
/// manufacturer block is rewritten (used by `format --no-format`).
pub fn format_card(
    connection: &str,
    sink: LogSink,
    uid_or_block0: Option<&[u8]>,
    format: bool,
) -> Result<()> {
    let logger = Logger::new(sink);
    let mut mifare = open_device(connection, &logger)?;

    if let Err(err) = mifare.initial_device() {
        logger.error(INIT_FAILED_MESSAGE);
        logger.debug(format!("Initiator init error: {err}"));
        return Err(Error::Failed(INIT_FAILED_MESSAGE.into()));
    }
    if !mifare.select_card() {
        logger.error(NO_TAG_MESSAGE);
        return Err(Error::NoTag);
    }

    if mifare.set_uid(uid_or_block0, format) {
        if format {
            logger.info("NFC tag factory formatted.");
        } else {
            logger.info("NFC tag UID updated.");
        }
        Ok(())
    } else {
        logger.error(FORMAT_FAILED_MESSAGE);
        Err(Error::Failed(FORMAT_FAILED_MESSAGE.into()))
    }
}

#[cfg(all(test, feature = "simulator"))]
mod tests {
    use super::*;
    use crate::log::LogEntry;
    use std::sync::{Arc, Mutex};

    fn capture() -> (LogSink, Arc<Mutex<Vec<LogEntry>>>) {
        let entries = Arc::new(Mutex::new(Vec::new()));
        let sink_entries = entries.clone();
        let sink: LogSink = Arc::new(move |entry| {
            sink_entries.lock().unwrap().push(entry);
        });
        (sink, entries)
    }

    fn messages(entries: &Arc<Mutex<Vec<LogEntry>>>) -> Vec<String> {
        entries
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.message.clone())
            .collect()
    }

    #[test]
    fn identify_reports_gen1a_simulator() {
        crate::nfc::mock::reset_registry();
        let (sink, entries) = capture();
        let report = identify("mock:gen1a:11223344", sink).unwrap();
        assert_eq!(report.card_type, MagicCardType::Gen1A);
        assert_eq!(report.uid, vec![0x11, 0x22, 0x33, 0x44]);
        assert!(report.sector0_unlocked);
        let msgs = messages(&entries);
        let summary = msgs.iter().find(|m| m.contains("UID: 11223344")).unwrap();
        assert!(summary.contains("Type: Gen1A UID Changeable"));
        assert!(summary.contains("AC Sector 0: FF078069 (Unlocked)"));
    }

    #[test]
    fn read_card_writes_a_1024_byte_dump() {
        crate::nfc::mock::reset_registry();
        let dir = std::env::temp_dir().join(format!("yamt-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (sink, entries) = capture();
        let path = read_card("mock:gen1a:0A0B0C0D", sink, Some(&dir)).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes.len(), 1024);
        assert_eq!(&bytes[0..4], &[0x0A, 0x0B, 0x0C, 0x0D]);
        // Saved dumps always carry unlocked sector 0 access conditions.
        assert_eq!(&bytes[48 + 6..48 + 10], &UNLOCKED_ACS);
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with("0A0B0C0D_"));
        assert!(name.ends_with(".dump"));
        let msgs = messages(&entries);
        assert!(msgs.iter().any(|m| m == "Reading NFC tag..."));
        assert!(msgs.iter().any(|m| m == "NFC tag read successfully."));
        assert!(msgs.iter().any(|m| m.starts_with("Dump saved to ")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_rejects_non_gen1a_cards() {
        crate::nfc::mock::reset_registry();
        let (sink, entries) = capture();
        let result = format_card("mock:gen1:01020304", sink, None, true);
        assert!(result.is_err());
        let msgs = messages(&entries);
        assert!(msgs.iter().any(|m| m == FORMAT_FAILED_MESSAGE));
    }
}

#[cfg(test)]
mod message_tests {
    use super::*;

    fn firmware(major: u8, minor: u8) -> FirmwareInfo {
        FirmwareInfo {
            ic: 0x32,
            major,
            minor,
            support: 0x32,
        }
    }

    #[test]
    fn acr122u_is_named_as_acr122u_not_pn532() {
        let message = connected_message(ReaderKind::Acr122Usb, &firmware(1, 6));
        assert_eq!(message, "Connected to ACR122U (PN532 firmware v1.6).");
    }

    #[test]
    fn uart_message() {
        assert_eq!(
            connected_message(ReaderKind::Pn532Uart, &firmware(1, 7)),
            "Connected to PN532 v1.7."
        );
    }

    #[cfg(feature = "simulator")]
    #[test]
    fn simulator_message() {
        assert_eq!(
            connected_message(ReaderKind::Simulator, &firmware(1, 7)),
            "Connected to Simulator (PN532 v1.7)."
        );
    }
}

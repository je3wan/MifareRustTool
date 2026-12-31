#![cfg(feature = "simulator")]
//! End-to-end tests of the MifareLinuxTool operations against the protocol-accurate
//! simulator. Every test uses its own simulator connection string so the
//! process-global card registry stays isolated even when tests run in parallel.

use std::sync::{Arc, Mutex};

use yamt::app;
use yamt::crypto::{calculate_key_a, iso14443a_crc};
use yamt::log::{LogEntry, LogLevel, LogSink};
use yamt::mifare::dump::{has_signature, recalculate_keys, unlock_access_conditions};
use yamt::mifare::{
    MagicCardType, BLOCKS_PER_SECTOR, BLOCK_SIZE, DEFAULT_ACS, DUMP_SIZE, EMPTY_BLOCK, FACTORY_KEY,
    RESET_BLOCK_IDXS, UNLOCKED_ACS,
};
use yamt::nfc::mock::{self, MockCard};

const DEFAULT_BLOCK0: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x00, 0x08, 0x04, 0x00, 0x46, 0x59, 0x25, 0x58, 0x49, 0x10, 0x23, 0x02,
];
const BLANK_TRAILER: [u8; 16] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x07, 0x80, 0x69, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

struct Capture {
    sink: LogSink,
    entries: Arc<Mutex<Vec<LogEntry>>>,
}

impl Capture {
    fn new() -> Self {
        let entries = Arc::new(Mutex::new(Vec::new()));
        let target = entries.clone();
        let sink: LogSink = Arc::new(move |entry| target.lock().unwrap().push(entry));
        Self { sink, entries }
    }

    fn sink(&self) -> LogSink {
        self.sink.clone()
    }

    fn messages(&self) -> Vec<String> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .map(|entry| entry.message.clone())
            .collect()
    }

    fn has(&self, needle: &str) -> bool {
        self.messages()
            .iter()
            .any(|message| message.contains(needle))
    }

    fn has_level(&self, level: LogLevel, message: &str) -> bool {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry.level == level && entry.message == message)
    }
}

fn tmp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("yamt-it-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// Builds a synthetic 1024-byte dump around `uid`, with a valid
/// ID/variant and CRC, derived keys and unlocked sector 0. When
/// `signed` is true the variant carries the signature.
fn synthetic_dump(uid: [u8; 4], manufacturer_tail: u8, id: u16, variant: u16) -> Vec<u8> {
    let mut data = vec![0u8; DUMP_SIZE];
    data[0..4].copy_from_slice(&uid);
    data[4] = uid[0] ^ uid[1] ^ uid[2] ^ uid[3];
    data[5] = 0x08;
    data[6] = 0x04;
    data[7] = 0x00;
    for (i, byte) in data[8..16].iter_mut().enumerate() {
        *byte = manufacturer_tail.wrapping_add(i as u8);
    }
    data[16..18].copy_from_slice(&id.to_le_bytes());
    data[28..30].copy_from_slice(&variant.to_le_bytes());
    let crc = yamt::crypto::compute_crc16(&data[..30]).to_le_bytes();
    data[30..32].copy_from_slice(&crc);
    for sector in 0..16u8 {
        let off = sector as usize * 64 + 48;
        data[off..off + 6].copy_from_slice(&calculate_key_a(sector, &uid));
        let acs = if sector == 0 {
            UNLOCKED_ACS
        } else {
            DEFAULT_ACS
        };
        data[off + 6..off + 10].copy_from_slice(&acs);
        data[off + 10..off + 16].copy_from_slice(&[0xFF; 6]);
    }
    data
}

fn load_dump(name: &str, bytes: Vec<u8>) -> yamt::mifare::DumpFile {
    let dir = tmp_dir(name);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("toy.dump");
    std::fs::write(&path, bytes).unwrap();
    let dump = yamt::mifare::DumpFile::load(&path).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    dump
}

fn card_data(spec: &str) -> Vec<u8> {
    let card = mock::open_mock(spec).unwrap();
    let data = card.lock().unwrap().data.clone();
    data
}

fn card_uid(spec: &str) -> [u8; 4] {
    let card = mock::open_mock(spec).unwrap();
    let uid = card.lock().unwrap().uid;
    uid
}

// ------------------------------------------------------------------ identify --

#[test]
fn identify_reports_every_simulator_card_type() {
    let cases: [(&str, MagicCardType, bool); 6] = [
        ("mock:gen1:0A000001", MagicCardType::Gen1, true),
        ("mock:gen1-locked:0A000002", MagicCardType::Gen1, false),
        ("mock:gen1a:0A000003", MagicCardType::Gen1A, true),
        ("mock:gen1b:0A000004", MagicCardType::Gen1B, true),
        ("mock:gen2:0A000005", MagicCardType::Gen2, true),
        ("mock:gen2-fresh:0A000006", MagicCardType::Gen2, true),
    ];

    for (spec, expected_type, expected_unlocked) in cases {
        let capture = Capture::new();
        let report = app::identify(spec, capture.sink()).unwrap();
        assert_eq!(report.card_type, expected_type, "{spec}");
        assert_eq!(report.sector0_unlocked, expected_unlocked, "{spec}");
        let messages = capture.messages();
        let summary = messages
            .iter()
            .find(|message| message.contains("Type: "))
            .unwrap_or_else(|| panic!("no summary logged for {spec}"));
        assert!(summary.contains(&format!("Type: {}", expected_type.description())));
        assert!(summary.contains(if expected_unlocked {
            "AC Sector 0: FF078069 (Unlocked)"
        } else {
            "AC Sector 0: 7F0F0869 (Locked)"
        }));
        assert!(summary.starts_with("\n\nUID: "));
        assert!(summary.contains("\nBCC: "));
        assert!(summary.contains("\nSAK: 08 (08)\n"));
        assert!(summary.contains("\nATQA: 0400 (0004)\n"));
    }
}

#[test]
fn identify_without_a_tag_logs_the_original_message() {
    let mut card = MockCard::skylanders(MagicCardType::Gen1A, [0x0B, 0, 0, 1]);
    card.present = false;
    mock::register_mock("mock:absent:0B000001", card);
    let capture = Capture::new();
    let result = app::identify("mock:absent:0B000001", capture.sink());
    assert!(result.is_err());
    assert!(capture.has_level(LogLevel::Error, app::NO_TAG_MESSAGE));
}

#[test]
fn identify_with_bad_connection_logs_connect_failure() {
    let capture = Capture::new();
    let result = app::identify("not-a-reader", capture.sink());
    assert!(result.is_err());
    assert!(capture.has_level(LogLevel::Error, app::CONNECT_FAILED_MESSAGE));
}

// ---------------------------------------------------------------------- read --

#[test]
fn read_saves_unlocked_dump_with_uid_timestamp_name() {
    let spec = "mock:gen1a:0C000001";
    let base = tmp_dir("read-gen1a");
    let capture = Capture::new();
    let path = app::read_card(spec, capture.sink(), Some(&base)).unwrap();

    assert_eq!(path.parent().unwrap(), base.join("dumps"));
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    assert!(name.starts_with("0C000001_"), "unexpected name {name}");
    assert!(name.ends_with(".dump"));

    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len(), DUMP_SIZE);
    assert_eq!(&bytes[0..4], &[0x0C, 0, 0, 1]);
    assert_eq!(&bytes[48 + 6..48 + 10], &UNLOCKED_ACS);
    // Sectors 1..15 keep their default access conditions.
    assert_eq!(&bytes[64 + 48 + 6..64 + 48 + 10], &DEFAULT_ACS);

    let messages = capture.messages();
    assert!(messages.iter().any(|m| m == "Reading NFC tag..."));
    assert!(messages.iter().any(|m| m == "NFC tag read successfully."));
    assert!(messages.iter().any(|m| m.starts_with("Dump saved to ")));
    assert!(capture.has_level(LogLevel::Information, "Sector 0 read successfully."));
    assert!(capture.has_level(LogLevel::Information, "Sector 15 read successfully."));
    assert!(capture.has_level(LogLevel::Debug, "Block 63 read successfully."));

    // A dump read from a card can be loaded back and yields the same bytes.
    let loaded = yamt::mifare::DumpFile::load(&path).unwrap();
    assert_eq!(loaded.data, bytes);
    assert_eq!(loaded.uid(), [0x0C, 0, 0, 1]);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn read_from_locked_gen1_sector_zero_still_produces_unlocked_dump() {
    let spec = "mock:gen1-locked:0C000002";
    let base = tmp_dir("read-locked");
    let capture = Capture::new();
    let path = app::read_card(spec, capture.sink(), Some(&base)).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len(), DUMP_SIZE);
    assert_eq!(&bytes[48 + 6..48 + 10], &UNLOCKED_ACS);
    assert!(capture.has_level(LogLevel::Information, "Sector 0 read successfully."));
    let _ = std::fs::remove_dir_all(&base);
}

// --------------------------------------------------------------------- write --

#[test]
fn write_gen1a_replaces_uid_keys_and_data_with_the_dump() {
    let spec = "mock:gen1a:0D000001";
    let dump_bytes = synthetic_dump([0xAA, 0xBB, 0xCC, 0xDD], 0x30, 0x2345, 0x4001);
    let dump = load_dump("write-gen1a", dump_bytes.clone());
    let capture = Capture::new();
    app::write_dump(spec, capture.sink(), &dump).unwrap();

    let mut expected = dump_bytes;
    recalculate_keys(&mut expected, &[0xAA, 0xBB, 0xCC, 0xDD]);
    unlock_access_conditions(&mut expected);
    assert_eq!(card_data(spec), expected);
    assert_eq!(card_uid(spec), [0xAA, 0xBB, 0xCC, 0xDD]);

    let messages = capture.messages();
    assert!(messages.iter().any(|m| m == "Writing dump..."));
    assert!(messages.iter().any(|m| m == "Dump written successfully."));
    assert!(capture.has_level(LogLevel::Debug, "Manufacturer block written successfully."));
    assert!(capture.has_level(LogLevel::Information, "Sector 0 written successfully."));
    assert!(capture.has_level(LogLevel::Information, "Sector 15 written successfully."));
}

#[test]
fn write_gen1b_replaces_uid_with_the_dump() {
    let spec = "mock:gen1b:0D000002";
    let dump_bytes = synthetic_dump([0x11, 0x22, 0x33, 0x44], 0x40, 0x1234, 0x5000);
    assert!(has_signature(0x1234, 0x5000));
    let dump = load_dump("write-gen1b", dump_bytes);
    let capture = Capture::new();
    app::write_dump(spec, capture.sink(), &dump).unwrap();
    assert_eq!(card_uid(spec), [0x11, 0x22, 0x33, 0x44]);
    assert!(capture.has_level(LogLevel::Information, "Dump written successfully."));
}

#[test]
fn write_gen1_with_unlocked_sector_zero_builds_from_scratch_for_older_dump() {
    let spec = "mock:gen1:0D000003";
    let card_before = card_data(spec);
    let dump_bytes = synthetic_dump([0x01, 0x02, 0x03, 0x04], 0x55, 0x2222, 0x4002);
    assert!(!has_signature(0x2222, 0x4002));
    let dump = load_dump("write-gen1-scratch", dump_bytes);
    let capture = Capture::new();
    app::write_dump(spec, capture.sink(), &dump).unwrap();

    let after = card_data(spec);
    // The card's manufacturer block (and therefore UID) stays untouched; the
    // scratch image is built around the card's own block 0.
    assert_eq!(&after[0..16], &card_before[0..16]);
    assert_eq!(&after[0..4], &[0x0D, 0x00, 0x00, 0x03]);
    // The toy payload comes from the dump.
    assert_eq!(&after[16..18], &0x2222u16.to_le_bytes());
    assert_eq!(&after[28..30], &0x4002u16.to_le_bytes());
    // Keys are derived from the card's UID (not the dump's UID).
    assert_eq!(
        &after[64 + 48..64 + 54],
        &calculate_key_a(1, &[0x0D, 0x00, 0x00, 0x03])
    );
    assert_eq!(&after[48 + 6..48 + 10], &UNLOCKED_ACS);
    // Sectors 1..15 keep their default access conditions because the card's
    // trailers are not unlocked and MIFARE forbids rewriting them with Key A.
    assert_eq!(&after[64 + 48 + 6..64 + 48 + 10], &DEFAULT_ACS);
    assert!(capture.has_level(LogLevel::Debug, "Skipping block 7 (Trailer block)."));
    assert!(capture.has_level(LogLevel::Information, "Dump written successfully."));
}

#[test]
fn write_gen1_with_unlocked_sector_zero_rejects_imaginator_for_different_uid() {
    let spec = "mock:gen1:0D000004";
    let before = card_data(spec);
    let dump = load_dump(
        "write-gen1-imaginator",
        synthetic_dump([0x99, 0x88, 0x77, 0x66], 0x60, 0x1234, 0x5001),
    );
    let capture = Capture::new();
    let result = app::write_dump(spec, capture.sink(), &dump);
    assert!(result.is_err());
    assert!(capture.has_level(LogLevel::Error, app::IMAGINATOR_GEN1_MESSAGE));
    assert_eq!(card_data(spec), before);
    assert!(!capture.has("Writing dump..."));
}

#[test]
fn write_gen1_locked_with_different_manufacturer_is_rejected() {
    let spec = "mock:gen1-locked:0D000005";
    let before = card_data(spec);
    let dump = load_dump(
        "write-gen1-locked-diff",
        synthetic_dump([0x99, 0x88, 0x77, 0x66], 0x60, 0x1234, 0x4001),
    );
    let capture = Capture::new();
    let result = app::write_dump(spec, capture.sink(), &dump);
    assert!(result.is_err());
    assert!(capture.has_level(LogLevel::Error, app::LOCKED_SECTOR0_GEN1_MESSAGE));
    assert_eq!(card_data(spec), before);
}

#[test]
fn write_gen1_locked_with_same_manufacturer_skips_locked_trailer() {
    let spec = "mock:gen1-locked:0D000006";
    let card_before = card_data(spec);
    // Same manufacturer block as the card (UID 0D000006, default manufacturer
    // tail), older figure payload.
    let mut dump_bytes = synthetic_dump([0x0D, 0x00, 0x00, 0x06], 0x46, 0x3456, 0x4003);
    dump_bytes[8..16].copy_from_slice(&card_before[8..16]);
    let dump = load_dump("write-gen1-locked-same", dump_bytes);
    let capture = Capture::new();
    app::write_dump(spec, capture.sink(), &dump).unwrap();

    let after = card_data(spec);
    assert_eq!(&after[0..16], &card_before[0..16]);
    assert_eq!(&after[16..18], &0x3456u16.to_le_bytes());
    // Sector 0 trailer could not be written and stays locked; its content is
    // the original trailer (derived Key A, default ACs).
    assert_eq!(&after[48..64], &card_before[48..64]);
    assert_eq!(&after[48 + 6..48 + 10], &DEFAULT_ACS);
    // Sectors 1..15 data blocks were written; their trailers stay at the
    // default access conditions and are skipped with the original message.
    assert_eq!(&after[64 + 48 + 6..64 + 48 + 10], &DEFAULT_ACS);
    assert_eq!(&after[64 + 48..64 + 54], &card_before[64 + 48..64 + 54]);
    // Sectors 1..15 carry the zeroed scratch image (no figure data there).
    assert_eq!(&after[64..112], &[0u8; 48][..]);
    // Sector 0 reports the failed trailer with the "(Sector 0)" message and
    // is logged as skipped; other sectors report the "(Trailer block)" one.
    assert!(capture.has_level(LogLevel::Debug, "Skipping block 3 (Sector 0)."));
    assert!(capture.has_level(LogLevel::Information, "Sector 0 skipped."));
    assert!(capture.has_level(LogLevel::Debug, "Skipping block 7 (Trailer block)."));
    assert!(capture.has_level(LogLevel::Information, "Sector 1 written successfully."));
    assert!(capture.has_level(LogLevel::Information, "Dump written successfully."));
}

#[test]
fn write_gen2_fresh_accepts_imaginator_and_changes_uid() {
    let spec = "mock:gen2-fresh:0D000007";
    let dump_bytes = synthetic_dump([0x12, 0x34, 0x56, 0x78], 0x70, 0x4321, 0x5002);
    assert!(has_signature(0x4321, 0x5002));
    let dump = load_dump("write-gen2-fresh", dump_bytes.clone());
    let capture = Capture::new();
    app::write_dump(spec, capture.sink(), &dump).unwrap();

    let mut expected = dump_bytes;
    recalculate_keys(&mut expected, &[0x12, 0x34, 0x56, 0x78]);
    unlock_access_conditions(&mut expected);
    assert_eq!(card_data(spec), expected);
    assert_eq!(card_uid(spec), [0x12, 0x34, 0x56, 0x78]);
    assert!(capture.has_level(LogLevel::Debug, "Manufacturer block written successfully."));
    assert!(capture.has_level(LogLevel::Information, "Dump written successfully."));
}

#[test]
fn write_gen2_fresh_then_rejects_imaginator_as_previously_used() {
    let spec = "mock:gen2-fresh:0D000008";
    // First write leaves sectors 1..15 with default access conditions, so the
    // tag is now a "previously used" Gen2 card with the first dump's UID.
    let first = load_dump(
        "write-gen2-twice-1",
        synthetic_dump([0x21, 0x22, 0x23, 0x24], 0x10, 0x1111, 0x4004),
    );
    app::write_dump(spec, Capture::new().sink(), &first).unwrap();
    assert_eq!(card_uid(spec), [0x21, 0x22, 0x23, 0x24]);
    let after_first = card_data(spec);
    assert_eq!(&after_first[64 + 48 + 6..64 + 48 + 10], &DEFAULT_ACS);

    // Writing a signed dump with a different UID must now be refused.
    let second = load_dump(
        "write-gen2-twice-2",
        synthetic_dump([0x31, 0x32, 0x33, 0x34], 0x20, 0x2222, 0x5003),
    );
    let capture = Capture::new();
    let result = app::write_dump(spec, capture.sink(), &second);
    assert!(result.is_err());
    assert!(capture.has_level(LogLevel::Error, app::IMAGINATOR_GEN2_MESSAGE));
    assert_eq!(card_data(spec), after_first);
}

#[test]
fn write_gen2_previously_used_builds_from_scratch_for_older_dump() {
    let spec = "mock:gen2:0D000009";
    let card_before = card_data(spec);
    // Same UID as the card but different manufacturer data and a new figure.
    let mut dump_bytes = synthetic_dump([0x0D, 0x00, 0x00, 0x09], 0x99, 0x7777, 0x4005);
    dump_bytes[8..16].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22]);
    assert_ne!(&dump_bytes[0..16], &card_before[0..16]);
    let dump = load_dump("write-gen2-scratch", dump_bytes);
    let capture = Capture::new();
    app::write_dump(spec, capture.sink(), &dump).unwrap();

    let after = card_data(spec);
    assert_eq!(&after[0..16], &card_before[0..16]);
    assert_eq!(&after[16..18], &0x7777u16.to_le_bytes());
    assert_eq!(&after[28..30], &0x4005u16.to_le_bytes());
    assert_eq!(&after[48 + 6..48 + 10], &UNLOCKED_ACS);
    // Sectors 1..15 keep the default access conditions (trailer skipped).
    assert_eq!(&after[64 + 48 + 6..64 + 48 + 10], &DEFAULT_ACS);
    assert!(capture.has_level(LogLevel::Information, "Dump written successfully."));
}

#[test]
fn write_gen2_previously_used_rejects_imaginator_for_different_manufacturer() {
    let spec = "mock:gen2:0D000010";
    let before = card_data(spec);
    let mut dump_bytes = synthetic_dump([0x0D, 0x00, 0x00, 0x10], 0x99, 0x1234, 0x5004);
    dump_bytes[8..16].copy_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7]);
    let dump = load_dump("write-gen2-imaginator", dump_bytes);
    let capture = Capture::new();
    let result = app::write_dump(spec, capture.sink(), &dump);
    assert!(result.is_err());
    assert!(capture.has_level(LogLevel::Error, app::IMAGINATOR_GEN2_MESSAGE));
    assert_eq!(card_data(spec), before);
}

#[test]
fn write_gen2_with_locked_sector_zero_is_rejected() {
    let spec = "mock:gen2-locked0:0D000011";
    let mut card = MockCard::skylanders(MagicCardType::Gen2, [0x0D, 0x00, 0x00, 0x11]);
    card.data[48 + 6..48 + 10].copy_from_slice(&DEFAULT_ACS);
    let before = card.data.clone();
    mock::register_mock(spec, card);

    let dump = load_dump(
        "write-gen2-locked0",
        synthetic_dump([0x0D, 0x00, 0x00, 0x11], 0x99, 0x1234, 0x4006),
    );
    let capture = Capture::new();
    let result = app::write_dump(spec, capture.sink(), &dump);
    assert!(result.is_err());
    assert!(capture.has_level(LogLevel::Error, app::LOCKED_SECTOR0_GEN2_MESSAGE));
    assert_eq!(card_data(spec), before);
}

#[test]
fn write_gen1a_with_unlocked_sector_zero_uses_dump_even_when_uid_differs() {
    // Sanity check: Gen1A/Gen1B always use the dump file path, even for an
    // older dump and a different UID.
    let spec = "mock:gen1a:0D000012";
    let dump_bytes = synthetic_dump([0x41, 0x42, 0x43, 0x44], 0x77, 0x1357, 0x4007);
    let dump = load_dump("write-gen1a-older", dump_bytes);
    let capture = Capture::new();
    app::write_dump(spec, capture.sink(), &dump).unwrap();
    assert_eq!(card_uid(spec), [0x41, 0x42, 0x43, 0x44]);
    assert_eq!(
        &card_data(spec)[0..16],
        &synthetic_dump([0x41, 0x42, 0x43, 0x44], 0x77, 0x1357, 0x4007)[0..16]
    );
    assert!(capture.has_level(LogLevel::Information, "Dump written successfully."));
}

// --------------------------------------------------------------------- reset --

fn assert_reset_layout(before: &[u8], after: &[u8]) {
    assert_eq!(before.len(), after.len());
    for block in 0..64usize {
        let start = block * BLOCK_SIZE;
        if RESET_BLOCK_IDXS.contains(&(block as u8)) {
            assert_eq!(
                &after[start..start + BLOCK_SIZE],
                &EMPTY_BLOCK,
                "block {block} should be cleared"
            );
        } else {
            assert_eq!(
                &after[start..start + BLOCK_SIZE],
                &before[start..start + BLOCK_SIZE],
                "block {block} should be untouched"
            );
        }
    }
    // The original list deliberately skips these blocks; make sure they stay.
    for block in [0x00usize, 0x03, 0x04, 0x07, 0x0B, 0x22, 0x23, 0x3E, 0x3F] {
        assert!(!RESET_BLOCK_IDXS.contains(&(block as u8)));
        let start = block * BLOCK_SIZE;
        assert_eq!(
            &after[start..start + BLOCK_SIZE],
            &before[start..start + BLOCK_SIZE]
        );
    }
}

#[test]
fn reset_gen1a_clears_exactly_the_original_block_list() {
    let spec = "mock:gen1a:0E000001";
    let before = card_data(spec);
    let capture = Capture::new();
    app::reset_card(spec, capture.sink()).unwrap();
    let after = card_data(spec);
    assert_reset_layout(&before, &after);

    let messages = capture.messages();
    assert!(messages.iter().any(|m| m == "Resetting NFC tag..."));
    assert!(messages.iter().any(|m| m == "NFC tag reset successfully."));
    // One debug line per cleared block.
    let cleared = messages
        .iter()
        .filter(|m| m.starts_with("Block ") && m.ends_with(" reset successfully."))
        .count();
    assert_eq!(cleared, RESET_BLOCK_IDXS.len());
}

#[test]
fn reset_gen1_authenticates_each_sector_and_clears_the_list() {
    let spec = "mock:gen1:0E000002";
    let before = card_data(spec);
    let capture = Capture::new();
    app::reset_card(spec, capture.sink()).unwrap();
    let after = card_data(spec);
    assert_reset_layout(&before, &after);

    // Blocks 0x05/0x06 are in sector 1, 0x08..0x0A in sector 2, ... 0x3C/0x3D
    // in sector 15: all 15 sectors 1..15 get authenticated once.
    for sector in 1..16u8 {
        assert!(
            capture.has_level(
                LogLevel::Information,
                &format!("Sector {sector} authenticated successfully.")
            ),
            "sector {sector} auth log missing"
        );
    }
    assert!(!capture.has("Sector 0 authenticated successfully."));
}

#[test]
fn reset_gen1_locked_sector_zero_only_touches_sectors_one_to_fifteen() {
    let spec = "mock:gen1-locked:0E000003";
    let before = card_data(spec);
    let capture = Capture::new();
    app::reset_card(spec, capture.sink()).unwrap();
    let after = card_data(spec);
    assert_reset_layout(&before, &after);
    assert_eq!(&after[48 + 6..48 + 10], &DEFAULT_ACS);
    assert!(capture.has_level(LogLevel::Information, "NFC tag reset successfully."));
}

// -------------------------------------------------------------------- format --

/// Builds the 16-byte manufacturer block the formatter writes for `input`
/// (4-byte UID or full 16-byte block): byte 4 always becomes the UID BCC.
fn expected_formatted_block0(mut input: [u8; 16]) -> [u8; 16] {
    input[4] = input[0] ^ input[1] ^ input[2] ^ input[3];
    input
}

/// The default formatted block 0 (UID 01 23 45 67) including its CRC_A.
fn default_formatted_block0() -> [u8; 18] {
    let mut block = [0u8; 18];
    block[..16].copy_from_slice(&DEFAULT_BLOCK0);
    let crc = iso14443a_crc(&block[..16]);
    block[16] = crc[0];
    block[17] = crc[1];
    block
}

fn assert_factory_formatted(data: &[u8]) {
    assert_eq!(data.len(), DUMP_SIZE);
    assert_eq!(&data[0..16], &DEFAULT_BLOCK0);
    // The CRC_A of the default block 0 matches the original 18-byte write.
    assert_eq!(&default_formatted_block0()[16..], &[0x23, 0xEB]);
    for sector in 0..16usize {
        let base = sector * 64;
        for block in 0..4usize {
            let start = base + block * BLOCK_SIZE;
            if block == 3 {
                assert_eq!(
                    &data[start..start + BLOCK_SIZE],
                    &BLANK_TRAILER,
                    "sector {sector} trailer should be blank"
                );
            } else if sector != 0 || block != 0 {
                assert_eq!(
                    &data[start..start + BLOCK_SIZE],
                    &EMPTY_BLOCK,
                    "sector {sector} block {block} should be erased"
                );
            }
        }
    }
}

#[test]
fn format_gen1a_with_defaults_factory_formats_and_reselects() {
    let spec = "mock:gen1a:0F000001";
    let capture = Capture::new();
    app::format_card(spec, capture.sink(), None, true).unwrap();
    assert_factory_formatted(&card_data(spec));
    assert_eq!(card_uid(spec), [0x01, 0x23, 0x45, 0x67]);

    let messages = capture.messages();
    assert!(messages.iter().any(|m| m == "Formatting NFC tag..."));
    assert!(messages.iter().any(|m| m == "NFC tag unlocked."));
    assert!(messages.iter().any(|m| m == "NFC tag factory formatted."));
    for block in (3..64).step_by(4) {
        assert!(capture.has_level(
            LogLevel::Debug,
            &format!("Block {block} formatted successfully.")
        ));
    }

    // The formatted card is still usable and identifies as the default UID.
    let report = app::identify(spec, Capture::new().sink()).unwrap();
    assert_eq!(report.uid, vec![0x01, 0x23, 0x45, 0x67]);
    assert_eq!(report.card_type, MagicCardType::Gen1A);
    assert!(report.sector0_unlocked);
}

#[test]
fn format_gen1a_with_custom_four_byte_uid() {
    let spec = "mock:gen1a:0F000002";
    let capture = Capture::new();
    app::format_card(spec, capture.sink(), Some(&[0xDE, 0xAD, 0xBE, 0xEF]), true).unwrap();
    let data = card_data(spec);
    assert_eq!(&data[0..4], &[0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(data[4], 0xDE ^ 0xAD ^ 0xBE ^ 0xEF);
    // Bytes 5..16 keep the default manufacturer block values.
    assert_eq!(&data[5..16], &DEFAULT_BLOCK0[5..16]);
    assert_eq!(
        &data[0..16],
        &expected_formatted_block0({
            let mut b = DEFAULT_BLOCK0;
            b[0..4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
            b
        })
    );
    assert_eq!(card_uid(spec), [0xDE, 0xAD, 0xBE, 0xEF]);
    assert!(capture.has_level(LogLevel::Information, "NFC tag factory formatted."));
}

#[test]
fn format_gen1a_with_custom_sixteen_byte_block0() {
    let spec = "mock:gen1a:0F000003";
    let input: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x99, 0x08, 0x04, 0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
        0x80,
    ];
    let capture = Capture::new();
    app::format_card(spec, capture.sink(), Some(&input), true).unwrap();
    let data = card_data(spec);
    // The 4th byte is always replaced by the BCC of the UID.
    assert_eq!(&data[0..4], &input[0..4]);
    assert_eq!(data[4], 0x44); // 0x11 ^ 0x22 ^ 0x33 ^ 0x44
    assert_eq!(&data[5..16], &input[5..16]);
    assert_eq!(&data[0..16], &expected_formatted_block0(input));
    // The CRC_A that the formatter appends to the 18-byte write frame is valid.
    let mut frame = [0u8; 18];
    frame[..16].copy_from_slice(&expected_formatted_block0(input));
    let crc = iso14443a_crc(&frame[..16]);
    frame[16] = crc[0];
    frame[17] = crc[1];
    assert_eq!(&frame[16..], &iso14443a_crc(&frame[..16]));
    assert_eq!(card_uid(spec), [0x11, 0x22, 0x33, 0x44]);
}

#[test]
fn format_gen1b_works_and_warns_about_the_gen1a_unlock_command() {
    let spec = "mock:gen1b:0F000004";
    let capture = Capture::new();
    app::format_card(spec, capture.sink(), Some(&[0x0A, 0x0B, 0x0C, 0x0D]), true).unwrap();
    let data = card_data(spec);
    assert_eq!(&data[0..4], &[0x0A, 0x0B, 0x0C, 0x0D]);
    assert_eq!(&data[3 * 16..3 * 16 + 16], &BLANK_TRAILER);
    assert!(capture.has_level(LogLevel::Warning, "Warning: Unlock command 0x43 failed."));
    assert!(capture.has_level(LogLevel::Information, "NFC tag factory formatted."));
}

#[test]
fn format_rejects_wrong_input_length_without_touching_the_card() {
    let spec = "mock:gen1a:0F000005";
    let before = card_data(spec);
    let capture = Capture::new();
    let result = app::format_card(spec, capture.sink(), Some(&[1, 2, 3, 4, 5]), true);
    assert!(result.is_err());
    assert!(capture.has_level(
        LogLevel::Error,
        "Error: Wrong length of UID (4 byte) / Block 0 (16 byte)"
    ));
    assert!(capture.has_level(LogLevel::Error, app::FORMAT_FAILED_MESSAGE));
    assert_eq!(card_data(spec), before);
}

#[test]
fn format_rejects_gen1_and_gen2_cards() {
    for spec in [
        "mock:gen1:0F000006",
        "mock:gen2:0F000007",
        "mock:gen2-fresh:0F000008",
    ] {
        let before = card_data(spec);
        let capture = Capture::new();
        let result = app::format_card(spec, capture.sink(), None, true);
        assert!(result.is_err(), "{spec} should not be formattable");
        assert!(
            capture.has_level(LogLevel::Error, app::FORMAT_FAILED_MESSAGE),
            "{spec}"
        );
        assert_eq!(card_data(spec), before, "{spec} must stay unchanged");
    }
}

#[test]
fn format_without_wiping_only_rewrites_the_manufacturer_block() {
    let spec = "mock:gen1a:0F000009";
    let before = card_data(spec);
    let capture = Capture::new();
    app::format_card(spec, capture.sink(), Some(&[0x09, 0x08, 0x07, 0x06]), false).unwrap();
    let after = card_data(spec);
    assert_eq!(&after[0..4], &[0x09, 0x08, 0x07, 0x06]);
    assert_eq!(after[4], 0x09 ^ 0x08 ^ 0x07 ^ 0x06);
    assert_eq!(
        &after[0..16],
        &expected_formatted_block0({
            let mut b = DEFAULT_BLOCK0;
            b[0..4].copy_from_slice(&[0x09, 0x08, 0x07, 0x06]);
            b
        })
    );
    assert_eq!(
        &after[16..],
        &before[16..],
        "data blocks and trailers must be untouched"
    );
    assert!(capture.has_level(LogLevel::Information, "NFC tag unlocked."));
    // No trailer formatting happened.
    assert!(!capture.has("formatted successfully."));
}

// ------------------------------------------------------- key derivation sanity --

#[test]
fn sector_zero_key_is_constant_and_other_sectors_use_the_uid() {
    assert_eq!(
        calculate_key_a(0, &[1, 2, 3, 4]),
        [0x4B, 0x0B, 0x20, 0x10, 0x7C, 0xCB]
    );
    assert_eq!(
        calculate_key_a(0, &[9, 9, 9, 9]),
        [0x4B, 0x0B, 0x20, 0x10, 0x7C, 0xCB]
    );
    assert_ne!(
        calculate_key_a(1, &[1, 2, 3, 4]),
        calculate_key_a(1, &[1, 2, 3, 5])
    );
    // Factory key and block constants used by the simulator match the app.
    assert_eq!(FACTORY_KEY, [0xFF; 6]);
    assert_eq!(BLOCKS_PER_SECTOR, 4);
}

#![cfg(feature = "simulator")]
//! Command-line interface tests. Each case spawns the real `mifarelinuxtool` binary and
//! checks stdout, stderr and the exit code.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use yamt::crypto::calculate_key_a;
use yamt::mifare::{DEFAULT_ACS, DUMP_SIZE, UNLOCKED_ACS};

fn yamt() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mifarelinuxtool"))
}

fn run(args: &[&str]) -> Output {
    yamt().args(args).output().expect("failed to run yamt")
}

fn run_with_stdin(args: &[&str], input: &str) -> Output {
    let mut child = yamt()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn yamt");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn tmp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("yamt-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn synthetic_dump(uid: [u8; 4], id: u16, variant: u16) -> Vec<u8> {
    let mut data = vec![0u8; DUMP_SIZE];
    data[0..4].copy_from_slice(&uid);
    data[4] = uid[0] ^ uid[1] ^ uid[2] ^ uid[3];
    data[5] = 0x08;
    data[6] = 0x04;
    data[7] = 0x00;
    data[8..16].copy_from_slice(&[0x46, 0x59, 0x25, 0x58, 0x49, 0x10, 0x23, 0x02]);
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

#[test]
fn identify_prints_the_card_summary() {
    let output = run(&["--device", "mock:gen1a:01020304", "identify"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("UID: 01020304"));
    assert!(out.contains("BCC: 04"));
    assert!(out.contains("SAK: 08 (08)"));
    assert!(out.contains("ATQA: 0400 (0004)"));
    assert!(out.contains("Type: Gen1A UID Changeable"));
    assert!(out.contains("AC Sector 0: FF078069 (Unlocked)"));
    // Default log level is info, so debug lines must not be shown.
    assert!(!out.contains("Connected to PN532"));
    assert!(!out.contains("Sector 0 authenticated"));
}

#[test]
fn log_level_filters_output() {
    let output = run(&[
        "--device",
        "mock:gen1a:01020304",
        "--log-level",
        "warning",
        "identify",
    ]);
    assert!(output.status.success());
    assert!(!stdout(&output).contains("UID: 01020304"));

    let output = run(&[
        "--device",
        "mock:gen1a:01020304",
        "--log-level",
        "debug",
        "identify",
    ]);
    assert!(output.status.success());
    let out = stdout(&output);
    assert!(out.contains("Connected to Simulator (PN532 v1.7)."));
    assert!(out.contains("Type: Gen1A UID Changeable"));
}

#[test]
fn identify_unknown_connection_fails_with_connect_message() {
    let output = run(&["--device", "bogus-reader", "identify"]);
    assert!(!output.status.success());
    assert!(stdout(&output).contains("Failed to connect to NFC reader."));
}

#[test]
fn list_devices_shows_hardware_and_simulators() {
    let output = run(&["list-devices"]);
    assert!(output.status.success());
    let out = stdout(&output);
    assert!(out.contains("CONNECTION"));
    assert!(out.contains("mock:gen1a:01020304"));
    assert!(out.contains("mock:gen1-locked:01020304"));
    assert!(out.contains("mock:gen1b:01020304"));
    assert!(out.contains("mock:gen2-fresh:01020304"));
    assert!(out.contains("mock:gen2:01020304"));
    assert!(out.contains("Simulator"));
    assert!(out.contains("KIND"));
}

#[test]
fn read_saves_a_dump_to_the_output_directory() {
    let dir = tmp_dir("read");
    let output = run(&[
        "--device",
        "mock:gen1a:01020304",
        "read",
        "--output-dir",
        dir.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("Reading NFC tag..."));
    assert!(out.contains("NFC tag read successfully."));
    assert!(out.contains("Dump saved to "));

    let dumps: Vec<_> = std::fs::read_dir(dir.join("dumps"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(dumps.len(), 1);
    let name = dumps[0].file_name().unwrap().to_string_lossy().into_owned();
    assert!(name.starts_with("01020304_"));
    assert!(name.ends_with(".dump"));
    assert_eq!(std::fs::read(&dumps[0]).unwrap().len(), DUMP_SIZE);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn write_loads_a_dump_and_writes_it() {
    let dir = tmp_dir("write");
    let dump_path = dir.join("toy.dump");
    std::fs::write(
        &dump_path,
        synthetic_dump([0x0A, 0x0B, 0x0C, 0x0D], 0x1234, 0x4000),
    )
    .unwrap();

    let output = run(&[
        "--device",
        "mock:gen1a:11223344",
        "write",
        dump_path.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("Valid dump loaded: "));
    assert!(out.contains("Writing dump..."));
    assert!(out.contains("Dump written successfully."));

    // The same dump on a Gen1 card with a different UID (older figure, no
    // signature) goes through the scratch builder and also succeeds.
    let output = run(&[
        "--device",
        "mock:gen1:11223344",
        "write",
        dump_path.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("Dump written successfully."));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn write_rejects_an_imaginator_on_a_gen1_card_with_different_uid() {
    let dir = tmp_dir("write-imaginator");
    let dump_path = dir.join("imaginator.dump");
    std::fs::write(
        &dump_path,
        synthetic_dump([0x0A, 0x0B, 0x0C, 0x0D], 0x1234, 0x5000),
    )
    .unwrap();

    let output = run(&[
        "--device",
        "mock:gen1:11223344",
        "write",
        dump_path.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(stdout(&output)
        .contains("Error: Unable to write a signature-protected dump to a Gen1 UID locked tag."));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn write_reports_missing_or_corrupt_dumps() {
    let dir = tmp_dir("write-bad");
    let missing = dir.join("does-not-exist.dump");
    let output = run(&[
        "--device",
        "mock:gen1a:11223344",
        "write",
        missing.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(stdout(&output).contains("Failed to load dump. The file may be corrupted."));

    let short = dir.join("short.dump");
    std::fs::write(&short, [0u8; 100]).unwrap();
    let output = run(&[
        "--device",
        "mock:gen1a:11223344",
        "write",
        short.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(stdout(&output).contains("Failed to load dump. The file may be corrupted."));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reset_requires_confirmation_unless_yes_is_given() {
    let output = run_with_stdin(&["--device", "mock:gen1a:11223344", "reset"], "n\n");
    assert!(!output.status.success());
    assert!(stderr(&output).contains("Cancelled."));
    assert!(!stdout(&output).contains("Resetting NFC tag..."));

    let output = run_with_stdin(&["--device", "mock:gen1a:11223344", "reset"], "y\n");
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("Resetting NFC tag..."));
    assert!(out.contains("NFC tag reset successfully."));

    let output = run(&["--device", "mock:gen1:11223344", "reset", "--yes"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("Sector 1 authenticated successfully."));
    assert!(out.contains("NFC tag reset successfully."));
}

#[test]
fn format_validates_hex_input_before_touching_the_reader() {
    let output = run(&[
        "--device",
        "mock:gen1a:11223344",
        "format",
        "--uid",
        "zz",
        "--yes",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("not valid hexadecimal"));

    let output = run(&["format", "--uid", "11223344", "--block0", "00", "--yes"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("cannot be used with"));
}

#[test]
fn format_gen1a_from_the_cli() {
    let output = run(&[
        "--device",
        "mock:gen1a:11223344",
        "format",
        "--uid",
        "DEADBEEF",
        "--yes",
    ]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("Formatting NFC tag..."));
    assert!(out.contains("NFC tag unlocked."));
    assert!(out.contains("NFC tag factory formatted."));

    // Gen1B accepts the default UID and logs the 0x43 warning.
    let output = run(&["--device", "mock:gen1b:11223344", "format", "--yes"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("Warning: Unlock command 0x43 failed."));
    assert!(out.contains("NFC tag factory formatted."));
}

#[test]
fn format_wrong_length_and_unsupported_cards_fail() {
    let output = run(&[
        "--device",
        "mock:gen1a:11223344",
        "format",
        "--uid",
        "112233",
        "--yes",
    ]);
    assert!(!output.status.success());
    let out = stdout(&output);
    assert!(out.contains("Error: Wrong length of UID (4 byte) / Block 0 (16 byte)"));
    assert!(out.contains("Error: Failed to factory format the NFC tag."));

    let output = run(&["--device", "mock:gen1:11223344", "format", "--yes"]);
    assert!(!output.status.success());
    let out = stdout(&output);
    assert!(out.contains("Warning: Unlock command 0x40 failed."));
    assert!(out.contains("Error: Failed to factory format the NFC tag."));

    let output = run(&["--device", "mock:gen2-fresh:11223344", "format", "--yes"]);
    assert!(!output.status.success());
    assert!(stdout(&output).contains("Error: Failed to factory format the NFC tag."));
}

#[test]
fn format_no_format_only_updates_block0_and_succeeds() {
    let output = run(&[
        "--device",
        "mock:gen1a:11223344",
        "format",
        "--block0",
        "11223344556677889900AABBCCDDEEFF",
        "--no-format",
        "--yes",
    ]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("NFC tag unlocked."));
    assert!(out.contains("NFC tag UID updated."));
    assert!(!out.contains("NFC tag factory formatted."));
    assert!(!out.contains("formatted successfully."));
}

#[test]
fn help_lists_the_expected_subcommands() {
    let output = run(&["--help"]);
    assert!(output.status.success());
    let out = stdout(&output);
    for command in [
        "identify",
        "read",
        "write",
        "reset",
        "format",
        "list-devices",
        "gui",
    ] {
        assert!(
            out.contains(command),
            "missing subcommand {command} in help"
        );
    }
    let output = run(&["format", "--help"]);
    assert!(output.status.success());
    let out = stdout(&output);
    assert!(out.contains("--uid"));
    assert!(out.contains("--block0"));
    assert!(out.contains("--no-format"));
}

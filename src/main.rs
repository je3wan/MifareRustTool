use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use chrono::Local;
use clap::{Parser, Subcommand, ValueEnum};

use yamt::crypto::parse_hex;
use yamt::log::{LogEntry, LogLevel, LogSink};
use yamt::mifare::DumpFile;
use yamt::{app, nfc};

const RESET_CONFIRM: &str =
    "Resetting the NFC tag will erase all stored data.\nDo you wish to continue?";
const FORMAT_CONFIRM: &str =
    "Factory format the tag and erase everything.\nDo you wish to continue?";

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliLogLevel {
    Trace,
    Debug,
    Info,
    Warning,
    Error,
    Critical,
}

impl CliLogLevel {
    fn to_level(self) -> LogLevel {
        match self {
            CliLogLevel::Trace => LogLevel::Trace,
            CliLogLevel::Debug => LogLevel::Debug,
            CliLogLevel::Info => LogLevel::Information,
            CliLogLevel::Warning => LogLevel::Warning,
            CliLogLevel::Error => LogLevel::Error,
            CliLogLevel::Critical => LogLevel::Critical,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "mifarerusttool",
    version,
    about = "MifareRustTool - native cross-platform MIFARE Classic S50 1K utility",
    long_about = "MifareRustTool supports ACR122U and PN532 V2.0 NFC devices.\n\
You can read, write, reset and format MIFARE S50 1K Gen1 UID Unlocked, Gen1 UID Locked, Gen1A, Gen1B and Gen2 CUID tags.\n\n\
The connected reader is detected automatically. Run without a subcommand to open the native graphical interface.\n\n\
Author: Jeewan\n\
Based on Yet Another Mifare Tool (YAMT) by skylandersNFC.\n\
Developed with the assistance of AI."
)]
struct Cli {
    /// Reader override, e.g. `acr122`, `pcsc`, or `pn532:/dev/ttyUSB0` (default: auto-detect the connected reader)
    #[arg(long, global = true, value_name = "CONNECTION", default_value = "auto")]
    device: String,

    /// Minimum log level printed by CLI commands
    #[arg(
        long,
        global = true,
        value_name = "LEVEL",
        value_enum,
        default_value = "info"
    )]
    log_level: CliLogLevel,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Open the graphical interface (default when no command is given)
    Gui,

    /// Identify the tag in the field and print its details
    Identify,

    /// Read the tag and save it as dumps/<UID>_<timestamp>.dump
    Read {
        /// Directory that receives the dumps/ folder (default: current directory or $YAMT_HOME)
        #[arg(short, long, value_name = "DIR")]
        output_dir: Option<PathBuf>,
    },

    /// Write a dump to the tag
    Write {
        /// Path to a 1024-byte .dump file
        #[arg(value_name = "DUMP")]
        dump: PathBuf,
    },

    /// Reset the data on the tag
    Reset {
        /// Skip the confirmation prompt
        #[arg(long)]
        yes: bool,
    },

    /// Factory format a Gen1A/Gen1B tag and optionally set a new UID or block 0
    Format {
        /// New 4-byte UID as 8 hex digits
        #[arg(long, value_name = "HEX", conflicts_with = "block0")]
        uid: Option<String>,

        /// New 16-byte manufacturer block as 32 hex digits
        #[arg(long, value_name = "HEX", conflicts_with = "uid")]
        block0: Option<String>,

        /// Only rewrite the manufacturer block; do not wipe the card or blank the trailers
        #[arg(long)]
        no_format: bool,

        /// Skip the confirmation prompt
        #[arg(long)]
        yes: bool,
    },

    /// List detected USB/UART readers
    ListDevices,
}

fn cli_sink(min_level: LogLevel) -> LogSink {
    Arc::new(move |entry: LogEntry| {
        if entry.level.rank() < min_level.rank() {
            return;
        }
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S");
        if let Some(rest) = entry.message.strip_prefix("\n\n") {
            println!("\n{timestamp} - {rest}");
        } else {
            println!("{timestamp} - {}", entry.message);
        }
    })
}

fn confirm(prompt: &str) -> bool {
    print!("{prompt}\n[y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(0) | Err(_) => false,
        Ok(_) => matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"),
    }
}

fn print_readers() {
    #[cfg(feature = "simulator")]
    let heading = "Detected readers and test simulators:";
    #[cfg(not(feature = "simulator"))]
    let heading = "Detected readers:";

    let readers = nfc::list_readers();
    println!("{heading}");
    println!();
    if readers.is_empty() {
        println!(
            "  No supported reader detected. Connect an ACR122U (USB) or PN532 V2.0 (UART) reader."
        );
    } else {
        println!("  {:<36} {:<12} DESCRIPTION", "CONNECTION", "KIND");
        for reader in &readers {
            println!(
                "  {:<36} {:<12} {} - {}",
                reader.connection,
                reader.kind.label(),
                reader.name,
                reader.detail
            );
        }
    }
    println!();
    println!(
        "The connected reader is detected automatically; `--device` is only needed to override it."
    );
    println!("UART devices can also be given directly, e.g. `--device /dev/ttyUSB0` or `--device pn532:/dev/ttyUSB0@115200`.");
    println!("On Linux and macOS, ACR122U access automatically falls back to PC/SC when the system PC/SC stack owns the USB interface; `--device pcsc` forces that transport.");
}

/// Launches the native GUI binary (`mifarerusttool-gui`) shipped next to this CLI.
fn launch_gui() -> ExitCode {
    let exe_name = if cfg!(windows) {
        "MifareRustTool.exe"
    } else {
        "mifarerusttool-gui"
    };
    let sibling = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(exe_name)));
    let mut command = match sibling {
        Some(path) if path.exists() => std::process::Command::new(path),
        _ => std::process::Command::new(exe_name),
    };
    match command.spawn() {
        Ok(mut child) => match child.wait() {
            Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
            Err(err) => {
                eprintln!("Failed to wait for the graphical interface: {err}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!(
                "Failed to start the graphical interface ({exe_name}): {err}\nBuild it with the platform build script (see README.md)."
            );
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let level = cli.log_level.to_level();
    let device = cli.device.clone();

    match cli.command.unwrap_or(Command::Gui) {
        Command::Gui => launch_gui(),
        Command::ListDevices => {
            print_readers();
            ExitCode::SUCCESS
        }
        Command::Identify => {
            let sink = cli_sink(level);
            if app::identify(&device, sink).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Command::Read { output_dir } => {
            let sink = cli_sink(level);
            match app::read_card(&device, sink, output_dir.as_deref()) {
                Ok(_) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            }
        }
        Command::Write { dump } => {
            let sink = cli_sink(level);
            let dump = match DumpFile::load(&dump) {
                Ok(dump) => {
                    sink(LogEntry::new(
                        LogLevel::Information,
                        format!("Valid dump loaded: {}", dump.file_path.display()),
                    ));
                    dump
                }
                Err(_) => {
                    sink(LogEntry::new(
                        LogLevel::Error,
                        "Failed to load dump. The file may be corrupted.",
                    ));
                    return ExitCode::FAILURE;
                }
            };
            if app::write_dump(&device, sink, &dump).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Command::Reset { yes } => {
            if !yes && !confirm(RESET_CONFIRM) {
                eprintln!("Cancelled.");
                return ExitCode::FAILURE;
            }
            let sink = cli_sink(level);
            if app::reset_card(&device, sink).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Command::Format {
            uid,
            block0,
            no_format,
            yes,
        } => {
            let input: Option<Vec<u8>> = if let Some(uid) = uid {
                match parse_hex(&uid) {
                    Some(bytes) => Some(bytes),
                    None => {
                        eprintln!("error: --uid is not valid hexadecimal: {uid}");
                        return ExitCode::from(2);
                    }
                }
            } else if let Some(block0) = block0 {
                match parse_hex(&block0) {
                    Some(bytes) => Some(bytes),
                    None => {
                        eprintln!("error: --block0 is not valid hexadecimal: {block0}");
                        return ExitCode::from(2);
                    }
                }
            } else {
                None
            };

            if !yes && !confirm(FORMAT_CONFIRM) {
                eprintln!("Cancelled.");
                return ExitCode::FAILURE;
            }
            let sink = cli_sink(level);
            if app::format_card(&device, sink, input.as_deref(), !no_format).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

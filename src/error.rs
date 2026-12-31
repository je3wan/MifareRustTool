use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

/// Unified error type for the reader, the MIFARE layer and the dump tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// No supported reader could be found or opened.
    NoDevice(String),
    /// No card answered the RF field.
    NoTag,
    /// A USB, serial or transport level failure.
    Transport(String),
    /// The operation timed out.
    Timeout,
    /// The PN532 returned a non-zero status byte.
    ChipStatus { status: u8, message: String },
    /// MIFARE authentication was rejected by the card.
    AuthFailed,
    /// A dump file is unreadable or not exactly 1024 bytes.
    InvalidDump(String),
    /// Invalid command line or device argument.
    InvalidArgument(String),
    /// The card/reader returned something unexpected.
    Protocol(String),
    /// The user declined a confirmation prompt.
    #[allow(dead_code)]
    Cancelled,
    /// A user-facing operation failure whose message has already been logged.
    Failed(String),
}

impl Error {
    pub fn chip_status(status: u8) -> Self {
        Self::ChipStatus {
            status,
            message: pn532_status_message(status).to_string(),
        }
    }

    pub fn transport(err: impl fmt::Display) -> Self {
        Self::Transport(err.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoDevice(msg) => write!(f, "{msg}"),
            Self::NoTag => write!(f, "No tag detected on the NFC reader."),
            Self::Transport(msg) => write!(f, "NFC transport error: {msg}"),
            Self::Timeout => write!(f, "The NFC reader timed out waiting for a response."),
            Self::ChipStatus { status, message } => {
                write!(f, "PN532 error 0x{status:02X}: {message}")
            }
            Self::AuthFailed => write!(f, "MIFARE authentication failed."),
            Self::InvalidDump(msg) => write!(f, "Invalid dump: {msg}"),
            Self::InvalidArgument(msg) => write!(f, "{msg}"),
            Self::Protocol(msg) => write!(f, "NFC protocol error: {msg}"),
            Self::Cancelled => write!(f, "Operation cancelled."),
            Self::Failed(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        if value.kind() == std::io::ErrorKind::TimedOut {
            Self::Timeout
        } else {
            Self::Transport(value.to_string())
        }
    }
}

impl From<serialport::Error> for Error {
    fn from(value: serialport::Error) -> Self {
        Self::Transport(value.to_string())
    }
}

impl From<rusb::Error> for Error {
    fn from(value: rusb::Error) -> Self {
        match value {
            rusb::Error::Timeout => Self::Timeout,
            other => Self::Transport(other.to_string()),
        }
    }
}

/// Human readable description of the PN532 status nibble returned after
/// InDataExchange / InCommunicateThru / InRelease.
pub fn pn532_status_message(status: u8) -> &'static str {
    match status {
        0x00 => "Success",
        0x01 => "Timeout",
        0x02 => "CRC Error",
        0x03 => "Parity Error",
        0x04 => "Erroneous Bit Count",
        0x05 => "Framing Error",
        0x06 => "Bit-collision",
        0x07 => "Communication Buffer Too Small",
        0x09 => "Buffer Overflow",
        0x0A => "RF Timeout",
        0x0B => "RF Protocol Error",
        0x0D => "Chip Overheating",
        0x0E => "Internal Buffer Overflow",
        0x10 => "Invalid Parameter",
        0x12 => "Unknown DEP Command",
        0x13 => "Invalid Received Frame",
        0x14 => "MIFARE Authentication Error",
        0x18 => "NFC Secure not supported",
        0x23 => "Wrong UID Check Byte (BCC)",
        0x25 => "Invalid DEP State",
        0x26 => "Operation Not Allowed",
        0x27 => "Command Not Acceptable",
        0x29 => "Target Released",
        0x2A => "Card ID Mismatch",
        0x2B => "Card Discarded",
        0x2C => "NFCID3 Mismatch",
        0x2D => "Over Current",
        0x2E => "NAD Missing in DEP Frame",
        _ => "Unknown PN532 error",
    }
}

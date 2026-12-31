pub mod classic;
pub mod dump;

pub use classic::MifareClassic;
pub use dump::{DumpFile, DUMP_SIZE};

pub const UID_SIZE: usize = 4;
pub const ACS_SIZE: usize = 4;
pub const ACS_OFFSET: usize = 6;
pub const KEY_SIZE: usize = 6;
pub const BLOCK_SIZE: usize = 16;
pub const SECTOR_COUNT: usize = 16;
pub const BLOCKS_PER_SECTOR: usize = 4;
pub const BLOCKS_TOTAL_COUNT: usize = BLOCKS_PER_SECTOR * SECTOR_COUNT;

pub const FACTORY_KEY: [u8; KEY_SIZE] = [0xFF; KEY_SIZE];
pub const DEFAULT_ACS: [u8; ACS_SIZE] = [0x7F, 0x0F, 0x08, 0x69];
#[allow(dead_code)]
pub const LOCKED_ACS: [u8; ACS_SIZE] = [0x0F, 0x0F, 0x0F, 0x69];
pub const UNLOCKED_ACS: [u8; ACS_SIZE] = [0xFF, 0x07, 0x80, 0x69];
pub const EMPTY_BLOCK: [u8; BLOCK_SIZE] = [0u8; BLOCK_SIZE];

/// Blocks cleared by the Reset action. Kept identical to the original
/// block list so reset behavior stays compatible.
pub const RESET_BLOCK_IDXS: [u8; 42] = [
    0x05, 0x06, 0x08, 0x09, 0x0A, 0x0C, 0x0D, 0x0E, 0x10, 0x11, 0x12, 0x14, 0x15, 0x16, 0x18, 0x19,
    0x1A, 0x1C, 0x1D, 0x1E, 0x20, 0x21, 0x24, 0x25, 0x26, 0x28, 0x29, 0x2A, 0x2C, 0x2D, 0x2E, 0x30,
    0x31, 0x32, 0x34, 0x35, 0x36, 0x38, 0x39, 0x3A, 0x3C, 0x3D,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MagicCardType {
    /// Gen1 UID Locked (regular MIFARE Classic behavior, UID cannot change).
    Gen1,
    /// Gen1A UID Changeable (backdoor 0x40 + 0x43).
    Gen1A,
    /// Gen1B UID Changeable (backdoor 0x40 only).
    Gen1B,
    /// Gen2 CUID (MIFARE Classic with a writable block 0).
    Gen2,
}

impl MagicCardType {
    pub fn description(self) -> &'static str {
        match self {
            Self::Gen1 => "Gen1 UID Locked",
            Self::Gen1A => "Gen1A UID Changeable",
            Self::Gen1B => "Gen1B UID Changeable",
            Self::Gen2 => "Gen2 CUID",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManufacturerInfo {
    pub uid: [u8; UID_SIZE],
    pub bcc: u8,
    pub sak: u8,
    /// ATQA in manufacturer-block byte order (reversed compared to the RF bytes).
    pub atqa: [u8; 2],
    pub manufacturer_data: [u8; 10],
    pub raw_data: [u8; BLOCK_SIZE],
}

impl ManufacturerInfo {
    pub fn from_block(block: &[u8; BLOCK_SIZE]) -> Self {
        let mut uid = [0u8; 4];
        uid.copy_from_slice(&block[0..4]);
        let mut manufacturer_data = [0u8; 10];
        manufacturer_data.copy_from_slice(&block[6..16]);
        Self {
            uid,
            bcc: block[4],
            sak: block[5],
            atqa: [block[7], block[6]],
            manufacturer_data,
            raw_data: *block,
        }
    }
}

/// Formats the standard card summary block used by Identify, Read, Write and Reset.
pub fn card_summary(
    uid: &[u8],
    sak: u8,
    atqa: &[u8],
    info: &ManufacturerInfo,
    card_type: MagicCardType,
    ac0: &[u8],
    sector0_unlocked: bool,
) -> String {
    use crate::crypto::hex_upper;
    let mut atqa_display = [0u8; 2];
    for (dst, src) in atqa_display.iter_mut().zip(atqa.iter()) {
        *dst = *src;
    }
    let state = if sector0_unlocked {
        "Unlocked"
    } else {
        "Locked"
    };
    format!(
        "\n\nUID: {}\nBCC: {:02X}\nSAK: {:02X} ({:02X})\nATQA: {} ({})\nType: {}\nAC Sector 0: {} ({})",
        hex_upper(uid),
        info.bcc,
        sak,
        info.sak,
        hex_upper(&atqa_display),
        hex_upper(&info.atqa),
        card_type.description(),
        hex_upper(ac0),
        state,
    )
}

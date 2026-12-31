use std::path::{Path, PathBuf};

use crate::crypto::{calculate_key_a, compute_crc16};
use crate::error::{Error, Result};

use super::{
    BLOCKS_PER_SECTOR, BLOCKS_TOTAL_COUNT, BLOCK_SIZE, DEFAULT_ACS, EMPTY_BLOCK, SECTOR_COUNT,
    UNLOCKED_ACS,
};

pub const DUMP_SIZE: usize = BLOCK_SIZE * BLOCKS_TOTAL_COUNT; // 1024

const ID_SIZE: usize = 2;
const ID_OFFSET: usize = 0x10;
const VARIANT_SIZE: usize = 2;
const VARIANT_OFFSET: usize = 0x1C;

/// Returns true for dumps that carry a signature. The same rule is used by
/// the original `Toy.HasSignature`.
pub fn has_signature(id: u16, variant: u16) -> bool {
    id != 699 && (variant >> 12) == 5
}

fn read_u16_le(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

#[derive(Clone, Debug)]
pub struct DumpFile {
    pub file_path: PathBuf,
    pub name: String,
    pub data: Vec<u8>,
    pub manufacturer_block: [u8; BLOCK_SIZE],
    pub id: u16,
    pub variant: u16,
}

impl DumpFile {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let bytes = std::fs::read(path)
            .map_err(|e| Error::InvalidDump(format!("cannot read {}: {e}", path.display())))?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        Self::from_bytes(bytes, name, Some(path.to_path_buf()))
    }

    pub fn from_bytes(
        data: Vec<u8>,
        name: impl Into<String>,
        path: Option<PathBuf>,
    ) -> Result<Self> {
        if data.len() != DUMP_SIZE {
            return Err(Error::InvalidDump(format!(
                "expected {DUMP_SIZE} bytes, got {}",
                data.len()
            )));
        }
        let mut manufacturer_block = [0u8; BLOCK_SIZE];
        manufacturer_block.copy_from_slice(&data[..BLOCK_SIZE]);
        let id = read_u16_le(&data[ID_OFFSET..ID_OFFSET + ID_SIZE], 0);
        let variant = read_u16_le(&data[VARIANT_OFFSET..VARIANT_OFFSET + VARIANT_SIZE], 0);
        Ok(Self {
            file_path: path.unwrap_or_default(),
            name: name.into(),
            data,
            manufacturer_block,
            id,
            variant,
        })
    }

    pub fn is_valid(&self) -> bool {
        self.data.len() == DUMP_SIZE
    }

    pub fn has_signature(&self) -> bool {
        has_signature(self.id, self.variant)
    }

    #[allow(dead_code)]
    pub fn uid(&self) -> [u8; 4] {
        let mut uid = [0u8; 4];
        uid.copy_from_slice(&self.data[0..4]);
        uid
    }
}

#[derive(Clone, Debug)]
#[allow(dead_code)] // Full toy metadata is kept for parity with the original Toy type.
pub struct Toy {
    pub manufacturer_block: [u8; BLOCK_SIZE],
    pub id: u16,
    pub variant: u16,
    pub name: String,
    pub data: Vec<u8>,
}

impl Toy {
    #[allow(dead_code)]
    pub fn has_signature(&self) -> bool {
        has_signature(self.id, self.variant)
    }
}

/// Builder that reproduces the original `ToyBuilder`: either patch a dump for
/// the card that is currently in the field, or construct a fresh dump image
/// around the card's locked manufacturer block.
#[derive(Clone, Debug, Default)]
pub struct ToyBuilder {
    manufacturer_block: Option<[u8; BLOCK_SIZE]>,
    id: u16,
    variant: u16,
    recalculated_keys: bool,
    unlocked_access_conditions: bool,
}

impl ToyBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_manufacturer_block(mut self, block: [u8; BLOCK_SIZE]) -> Self {
        self.manufacturer_block = Some(block);
        self
    }

    pub fn with_id(mut self, id: u16) -> Self {
        self.id = id;
        self
    }

    pub fn with_variant(mut self, variant: u16) -> Self {
        self.variant = variant;
        self
    }

    pub fn with_recalculated_keys(mut self) -> Self {
        self.recalculated_keys = true;
        self
    }

    pub fn with_unlocked_access_conditions(mut self) -> Self {
        self.unlocked_access_conditions = true;
        self
    }

    pub fn build_from_scratch(self) -> Result<Toy> {
        let block = self
            .manufacturer_block
            .ok_or_else(|| Error::InvalidArgument("manufacturer block is required".into()))?;
        let mut data = vec![0u8; DUMP_SIZE];
        data[..BLOCK_SIZE].copy_from_slice(&block);

        let id = self.id.to_le_bytes();
        let variant = self.variant.to_le_bytes();
        data[17] = id[1];
        data[16] = id[0];
        data[29] = variant[1];
        data[28] = variant[0];
        let crc = compute_crc16(&data[..30]).to_le_bytes();
        data[30] = crc[0];
        data[31] = crc[1];

        let uid = &block[0..4];
        if self.recalculated_keys {
            recalculate_keys(&mut data, uid);
        }
        if self.unlocked_access_conditions {
            unlock_access_conditions(&mut data);
        }

        Ok(Toy {
            manufacturer_block: block,
            id: self.id,
            variant: self.variant,
            name: String::new(),
            data,
        })
    }

    pub fn build_from_dump_file(self, dump: &DumpFile) -> Result<Toy> {
        if !dump.is_valid() {
            return Err(Error::InvalidDump("dump must be exactly 1024 bytes".into()));
        }
        let mut data = dump.data[..DUMP_SIZE].to_vec();
        let manufacturer_block = dump.manufacturer_block;
        if self.recalculated_keys {
            recalculate_keys(&mut data, &manufacturer_block[0..4]);
        }
        if self.unlocked_access_conditions {
            unlock_access_conditions(&mut data);
        }
        Ok(Toy {
            manufacturer_block,
            id: dump.id,
            variant: dump.variant,
            name: dump.name.clone(),
            data,
        })
    }
}

/// Replaces Key A in every sector trailer with the key derived from `uid`.
pub fn recalculate_keys(data: &mut [u8], uid: &[u8]) {
    let mut sector: u8 = 0;
    let mut i = 48usize;
    while i < data.len() && (sector as usize) < SECTOR_COUNT {
        let key = calculate_key_a(sector, uid);
        data[i..i + 6].copy_from_slice(&key);
        sector = sector.wrapping_add(1);
        i += BLOCK_SIZE * BLOCKS_PER_SECTOR;
    }
}

/// Sector 0 gets full read/write access (`FF 07 80 69`); every other sector
/// gets the standard transport configuration (`7F 0F 08 69`).
pub fn unlock_access_conditions(data: &mut [u8]) {
    let mut sector: u8 = 0;
    let mut i = 48usize;
    while i + 10 <= data.len() && (sector as usize) < SECTOR_COUNT {
        let acs = if sector == 0 {
            &UNLOCKED_ACS
        } else {
            &DEFAULT_ACS
        };
        data[i + 6..i + 10].copy_from_slice(acs);
        sector = sector.wrapping_add(1);
        i += BLOCK_SIZE * BLOCKS_PER_SECTOR;
    }
}

/// Clears the blocks listed in `RESET_BLOCK_IDXS` in place (helper used by tests).
#[allow(dead_code)]
pub fn reset_blocks(data: &mut [u8]) {
    for &block in &super::RESET_BLOCK_IDXS {
        let start = block as usize * BLOCK_SIZE;
        data[start..start + BLOCK_SIZE].copy_from_slice(&EMPTY_BLOCK);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mifare::{RESET_BLOCK_IDXS, SECTOR_COUNT};

    fn sample_dump() -> DumpFile {
        let mut data = vec![0u8; DUMP_SIZE];
        // UID 01 02 03 04, BCC 04, SAK 08, ATQA 04 00
        data[..8].copy_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x04, 0x08, 0x04, 0x00]);
        data[16..18].copy_from_slice(&0x1234u16.to_le_bytes());
        data[28..30].copy_from_slice(&0x5123u16.to_le_bytes());
        DumpFile::from_bytes(data, "sample.dump", None).unwrap()
    }

    #[test]
    fn rejects_wrong_dump_size() {
        assert!(DumpFile::from_bytes(vec![0; 1023], "bad.dump", None).is_err());
        assert!(DumpFile::from_bytes(vec![0; 1025], "bad.dump", None).is_err());
        assert!(DumpFile::from_bytes(vec![0; 1024], "ok.dump", None).is_ok());
    }

    #[test]
    fn parses_id_variant_and_signature() {
        let dump = sample_dump();
        assert_eq!(dump.id, 0x1234);
        assert_eq!(dump.variant, 0x5123);
        assert!(dump.has_signature());
        assert!(!has_signature(699, 0x5000));
        assert!(!has_signature(1, 0x4000));
        assert!(has_signature(1, 0x5000));
    }

    #[test]
    fn builder_patches_dump_keys_and_access_conditions() {
        let dump = sample_dump();
        let toy = ToyBuilder::new()
            .with_recalculated_keys()
            .with_unlocked_access_conditions()
            .build_from_dump_file(&dump)
            .unwrap();
        assert_eq!(toy.data.len(), 1024);
        assert_eq!(&toy.data[48..54], &[0x4B, 0x0B, 0x20, 0x10, 0x7C, 0xCB]);
        assert_eq!(&toy.data[48 + 6..48 + 10], &UNLOCKED_ACS);
        // Sector 1 trailer starts at block 7 (offset 112).
        assert_eq!(&toy.data[112..118], &calculate_key_a(1, &[1, 2, 3, 4]));
        assert_eq!(&toy.data[112 + 6..112 + 10], &DEFAULT_ACS);
        // Sector 15 trailer starts at block 63 (offset 1008).
        assert_eq!(&toy.data[1008..1014], &calculate_key_a(15, &[1, 2, 3, 4]));
    }

    #[test]
    fn builder_from_scratch_uses_card_manufacturer_block() {
        let card_block = [
            0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x08, 0x04, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        let toy = ToyBuilder::new()
            .with_manufacturer_block(card_block)
            .with_id(0x4321)
            .with_variant(0x4001)
            .with_recalculated_keys()
            .with_unlocked_access_conditions()
            .build_from_scratch()
            .unwrap();
        assert_eq!(&toy.data[..16], &card_block);
        assert_eq!(toy.id, 0x4321);
        assert_eq!(toy.variant, 0x4001);
        assert_eq!(&toy.data[16..18], &[0x21, 0x43]);
        assert_eq!(&toy.data[28..30], &[0x01, 0x40]);
        let crc = compute_crc16(&toy.data[..30]).to_le_bytes();
        assert_eq!(&toy.data[30..32], &crc);
        assert_eq!(&toy.data[48..54], &[0x4B, 0x0B, 0x20, 0x10, 0x7C, 0xCB]);
        // Key derivation follows the card UID, not the dump UID.
        assert_eq!(
            &toy.data[112..118],
            &calculate_key_a(1, &[0xAA, 0xBB, 0xCC, 0xDD])
        );
    }

    #[test]
    fn reset_list_matches_original() {
        assert_eq!(RESET_BLOCK_IDXS.len(), 42);
        let mut data = vec![0xAAu8; DUMP_SIZE];
        reset_blocks(&mut data);
        for &block in &RESET_BLOCK_IDXS {
            let start = block as usize * BLOCK_SIZE;
            assert_eq!(&data[start..start + BLOCK_SIZE], &[0u8; 16]);
        }
        // Sector trailer blocks are never erased by reset.
        for sector in 0..SECTOR_COUNT {
            let trailer = (sector * 4 + 3) * BLOCK_SIZE;
            assert_eq!(&data[trailer..trailer + BLOCK_SIZE], &[0xAAu8; 16]);
        }
    }
}

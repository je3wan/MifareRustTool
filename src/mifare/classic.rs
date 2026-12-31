//! MIFARE Classic S50 1K operations used by MifareLinuxTool.
//!
//! This is a native Rust port of `LibnfcSharp.Mifare.MifareClassic` plus the
//! original `MifareClassic_Read/Write/Reset/SetUid` partial classes. It talks to
//! the card through the `Pn532` command layer, so it works identically on an
//! ACR122U (USB) and a bare PN532 (UART).

use std::thread;
use std::time::Duration;

use crate::crypto::{calculate_key_a, iso14443a_crc, iso14443a_crc_append};
use crate::error::{Error, Result};
use crate::log::Logger;
use crate::nfc::{Pn532, TargetInfo};

use super::{
    MagicCardType, ManufacturerInfo, ACS_OFFSET, ACS_SIZE, BLOCKS_PER_SECTOR, BLOCKS_TOTAL_COUNT,
    BLOCK_SIZE, DUMP_SIZE, FACTORY_KEY, SECTOR_COUNT, UNLOCKED_ACS,
};

const AUTH_A: u8 = 0x60;
const AUTH_B: u8 = 0x61;
const READ: u8 = 0x30;
const WRITE: u8 = 0xA0;
const HALT: u8 = 0x50;
const BACKDOOR_1: u8 = 0x40;
const BACKDOOR_2: u8 = 0x43;
const BACKDOOR_WIPE: u8 = 0x41;

/// The default block 0 written by the factory-format action (UID 01 23 45 67).
const DEFAULT_BLOCK0: [u8; 18] = [
    0x01, 0x23, 0x45, 0x67, 0x00, 0x08, 0x04, 0x00, 0x46, 0x59, 0x25, 0x58, 0x49, 0x10, 0x23, 0x02,
    0x23, 0xEB,
];

/// Blank sector trailer used by the factory-format action.
const BLANK_TRAILER: [u8; 18] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x07, 0x80, 0x69, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x36, 0xCC,
];

/// ATS prefix reported by some Gen2 CUID tags.
const GEN2_ATS_PREFIX: [u8; 9] = [0x09, 0x78, 0x00, 0x91, 0x02, 0xDA, 0xBC, 0x19, 0x10];

const AUTH_TIMEOUT_MS: u32 = 1000;
const TRANSCEIVE_TIMEOUT_MS: u32 = 1000;

type KeyAProvider = fn(u8, &[u8]) -> [u8; 6];

pub struct MifareClassic {
    pn532: Pn532,
    logger: Logger,
    card_type: MagicCardType,
    target: TargetInfo,
    key_provider: KeyAProvider,
    rx: Vec<u8>,
    rx_bits: usize,
}

impl MifareClassic {
    pub fn new(pn532: Pn532, logger: Logger) -> Self {
        Self {
            pn532,
            logger,
            card_type: MagicCardType::Gen1,
            target: TargetInfo {
                atqa: [0; 2],
                sak: 0,
                uid: Vec::new(),
                ats: Vec::new(),
            },
            key_provider: calculate_key_a,
            rx: Vec::new(),
            rx_bits: 0,
        }
    }

    pub fn uid(&self) -> &[u8] {
        &self.target.uid
    }

    pub fn sak(&self) -> u8 {
        self.target.sak
    }

    pub fn atqa(&self) -> [u8; 2] {
        self.target.atqa
    }

    pub fn card_type(&self) -> MagicCardType {
        self.card_type
    }

    /// Initializes the reader as an initiator with the RF field cycled and
    /// automatic ISO14443-4 switching disabled.
    pub fn initial_device(&mut self) -> Result<()> {
        self.pn532.initial_device()
    }

    /// Selects a single passive ISO14443-A 106 kbps target.
    pub fn select_card(&mut self) -> bool {
        if self.pn532.select_card() {
            if let Some(target) = self.pn532.target() {
                self.target = target.clone();
                return true;
            }
        }
        false
    }

    /// Retries passive selection a bounded number of times.
    pub fn wait_for_card(&mut self) -> bool {
        for attempt in 0..20 {
            if self.select_card() {
                return true;
            }
            if attempt + 1 < 20 {
                thread::sleep(Duration::from_millis(50));
            }
        }
        false
    }

    fn transmit_bytes(&mut self, tx: &[u8], timeout_ms: u32) -> Result<()> {
        match self.pn532.transceive_bytes(tx, timeout_ms) {
            Ok(data) => {
                self.rx = data;
                self.rx_bits = self.rx.len() * 8;
                Ok(())
            }
            Err(err) => {
                self.rx.clear();
                self.rx_bits = 0;
                Err(err)
            }
        }
    }

    fn transmit_bits(&mut self, tx: &[u8], bits: usize) -> Result<()> {
        match self.pn532.transceive_bits(tx, bits, TRANSCEIVE_TIMEOUT_MS) {
            Ok(response) => {
                self.rx = response.bytes;
                self.rx_bits = response.bits;
                Ok(())
            }
            Err(err) => {
                self.rx.clear();
                self.rx_bits = 0;
                Err(err)
            }
        }
    }

    /// Probes for the Gen1A/Gen1B backdoor. Returns true when a magic card was
    /// detected and writes its type to `magic_card_type`.
    pub fn unlock_card(&mut self, magic_card_type: &mut MagicCardType) -> bool {
        let mut detected = MagicCardType::Gen1;

        let halt = halt_frame();

        if self.pn532.set_handle_crc(false).is_err() {
            *magic_card_type = detected;
            return false;
        }
        self.pn532.set_easy_framing(false);

        // HALT first so the card ignores normal traffic and accepts the backdoor.
        let _ = self.transmit_bytes(&halt, TRANSCEIVE_TIMEOUT_MS);

        // 0x40 (7 bits) -> Gen1B, followed by 0x43 -> Gen1A.
        if self.transmit_bits(&[BACKDOOR_1], 7).is_ok() && self.rx.first() == Some(&0x0A) {
            detected = MagicCardType::Gen1B;
            if self
                .transmit_bytes(&[BACKDOOR_2], TRANSCEIVE_TIMEOUT_MS)
                .is_ok()
                && self.rx.first() == Some(&0x0A)
            {
                detected = MagicCardType::Gen1A;
            }
        }

        let _ = self.pn532.set_handle_crc(true);
        self.pn532.set_easy_framing(true);

        *magic_card_type = detected;
        detected != MagicCardType::Gen1
    }

    /// Determines whether the currently selected tag is Gen1 (locked UID),
    /// Gen1A, Gen1B or Gen2 (CUID).
    pub fn identify_magic_card_type(&mut self) {
        self.card_type = MagicCardType::Gen1;

        let mut detected = MagicCardType::Gen1;
        if self.unlock_card(&mut detected) {
            self.card_type = detected;
            return;
        }

        // Not Gen1A/Gen1B: reselect the card (field cycle) and probe for Gen2.
        let _ = self.initial_device();
        self.wait_for_card();

        self.card_type = if self.is_magic_gen2() {
            MagicCardType::Gen2
        } else {
            MagicCardType::Gen1
        };
    }

    /// Gen2 CUID detection: a known ATS prefix, or block 0 can be rewritten.
    fn is_magic_gen2(&mut self) -> bool {
        if self.target.ats.len() >= GEN2_ATS_PREFIX.len()
            && self.target.ats[..GEN2_ATS_PREFIX.len()] == GEN2_ATS_PREFIX
        {
            return true;
        }

        let uid = self.target.uid.clone();
        let derived = (self.key_provider)(0, &uid);
        if self.authenticate(0, false, &FACTORY_KEY) || self.authenticate(0, false, &derived) {
            if let Some(block) = self.read_block(0) {
                // Writing the same content back is a no-op for the card data but
                // proves that the manufacturer block is writable.
                if self.write_block(0, &block) {
                    return true;
                }
            }
        }
        false
    }

    /// Authenticates a sector with Key A (or Key B). On failure the card is
    /// reselected, matching the original behavior (MIFARE halts a card after a
    /// failed authentication).
    pub fn authenticate(&mut self, sector: u8, key_b: bool, key: &[u8; 6]) -> bool {
        if sector as usize >= SECTOR_COUNT || self.target.uid.len() != 4 {
            return false;
        }

        let mut cmd = [0u8; 12];
        cmd[0] = if key_b { AUTH_B } else { AUTH_A };
        cmd[1] = sector * BLOCKS_PER_SECTOR as u8;
        cmd[2..8].copy_from_slice(key);
        cmd[8..12].copy_from_slice(&self.target.uid);

        if self.transmit_bytes(&cmd, AUTH_TIMEOUT_MS).is_ok() {
            true
        } else {
            self.select_card();
            false
        }
    }

    pub fn read_block(&mut self, block: u8) -> Option<[u8; BLOCK_SIZE]> {
        if block as usize >= BLOCKS_TOTAL_COUNT {
            return None;
        }
        let cmd = [READ, block];
        if self.transmit_bytes(&cmd, TRANSCEIVE_TIMEOUT_MS).is_ok() && self.rx.len() == BLOCK_SIZE {
            let mut out = [0u8; BLOCK_SIZE];
            out.copy_from_slice(&self.rx);
            return Some(out);
        }
        self.select_card();
        None
    }

    pub fn write_block(&mut self, block: u8, data: &[u8; BLOCK_SIZE]) -> bool {
        if block as usize >= BLOCKS_TOTAL_COUNT {
            return false;
        }
        let mut cmd = [0u8; 2 + BLOCK_SIZE];
        cmd[0] = WRITE;
        cmd[1] = block;
        cmd[2..].copy_from_slice(data);
        if self.transmit_bytes(&cmd, TRANSCEIVE_TIMEOUT_MS).is_ok() {
            true
        } else {
            self.select_card();
            false
        }
    }

    /// Reads block 0. Gen1/Gen2 need authentication (factory key, then the
    /// derived key); Gen1A/Gen1B are read directly through the backdoor.
    pub fn read_manufacturer_block(&mut self) -> Option<[u8; BLOCK_SIZE]> {
        if matches!(self.card_type, MagicCardType::Gen1 | MagicCardType::Gen2) {
            let uid = self.target.uid.clone();
            let derived = (self.key_provider)(0, &uid);
            if !self.authenticate(0, false, &FACTORY_KEY) && !self.authenticate(0, false, &derived)
            {
                return None;
            }
        }
        self.read_block(0)
    }

    pub fn read_manufacturer_info(&mut self) -> Option<ManufacturerInfo> {
        self.read_manufacturer_block()
            .map(|block| ManufacturerInfo::from_block(&block))
    }

    /// Reads the access-condition bytes of a sector's trailer.
    ///
    /// Unlike the original C# implementation (which accidentally derived every
    /// sector's key with sector number 0), this uses the requested sector.
    pub fn read_access_conditions(
        &mut self,
        sector: u8,
        skip_authentication: bool,
    ) -> Option<[u8; ACS_SIZE]> {
        if sector as usize >= SECTOR_COUNT {
            return None;
        }
        let trailer_block = sector * BLOCKS_PER_SECTOR as u8 + 3;

        if !skip_authentication
            && matches!(self.card_type, MagicCardType::Gen1 | MagicCardType::Gen2)
        {
            let uid = self.target.uid.clone();
            let derived = (self.key_provider)(sector, &uid);
            if !self.authenticate(sector, false, &FACTORY_KEY)
                && !self.authenticate(sector, false, &derived)
            {
                return None;
            }
        }

        let block = self.read_block(trailer_block)?;
        let mut acs = [0u8; ACS_SIZE];
        acs.copy_from_slice(&block[ACS_OFFSET..ACS_OFFSET + ACS_SIZE]);
        Some(acs)
    }

    pub fn has_unlocked_access_conditions(
        &mut self,
        sector: u8,
        skip_authentication: bool,
    ) -> bool {
        self.read_access_conditions(sector, skip_authentication)
            .map(|acs| acs == UNLOCKED_ACS)
            .unwrap_or(false)
    }

    /// Reads one sector (4 blocks), authenticating with the factory key first
    /// and the UID-derived key second. For Gen1/Gen2 the trailer's Key A bytes
    /// are replaced with the key that was actually used for authentication.
    pub fn read_sector(&mut self, sector: u8) -> Option<[u8; BLOCK_SIZE * BLOCKS_PER_SECTOR]> {
        if sector as usize >= SECTOR_COUNT {
            return None;
        }
        let mut sector_data = [0u8; BLOCK_SIZE * BLOCKS_PER_SECTOR];
        let mut key_a = FACTORY_KEY;

        if matches!(self.card_type, MagicCardType::Gen1 | MagicCardType::Gen2) {
            if self.authenticate(sector, false, &FACTORY_KEY) {
                self.logger
                    .debug(format!("Sector {sector} authenticated successfully."));
            } else {
                let uid = self.target.uid.clone();
                key_a = (self.key_provider)(sector, &uid);
                if self.authenticate(sector, false, &key_a) {
                    self.logger
                        .debug(format!("Sector {sector} authenticated successfully."));
                } else {
                    self.logger
                        .error(format!("Error: Authenticating sector {sector} failed!"));
                    return None;
                }
            }
        }

        for block in 0..BLOCKS_PER_SECTOR as u8 {
            let global_block = sector * BLOCKS_PER_SECTOR as u8 + block;
            if let Some(block_data) = self.read_block(global_block) {
                let start = block as usize * BLOCK_SIZE;
                sector_data[start..start + BLOCK_SIZE].copy_from_slice(&block_data);

                if block == 3 && matches!(self.card_type, MagicCardType::Gen1 | MagicCardType::Gen2)
                {
                    sector_data[start..start + 6].copy_from_slice(&key_a);
                }

                self.logger
                    .debug(format!("Block {global_block} read successfully."));
            } else {
                self.logger
                    .error(format!("Error: Reading block {global_block} failed!"));
                return None;
            }
        }

        self.logger
            .info(format!("Sector {sector} read successfully."));
        Some(sector_data)
    }

    /// Reads all 16 sectors (1024 bytes).
    pub fn read_card(&mut self) -> Result<Vec<u8>> {
        self.logger.info("Reading NFC tag...");
        let mut card_data = vec![0u8; DUMP_SIZE];

        for sector in 0..SECTOR_COUNT as u8 {
            let Some(sector_data) = self.read_sector(sector) else {
                return Err(Error::Protocol(format!("reading sector {sector} failed")));
            };
            let start = sector as usize * BLOCK_SIZE * BLOCKS_PER_SECTOR;
            card_data[start..start + sector_data.len()].copy_from_slice(&sector_data);
        }

        self.logger.info("NFC tag read successfully.");
        Ok(card_data)
    }

    /// Writes block 0. Gen1/Gen2 need authentication first; Gen1A/Gen1B and
    /// Gen2 write through the unlocked backdoor / writable block 0.
    fn write_manufacturer_block(&mut self, block: &[u8; BLOCK_SIZE]) -> bool {
        if matches!(self.card_type, MagicCardType::Gen1 | MagicCardType::Gen2) {
            let uid = self.target.uid.clone();
            let derived = (self.key_provider)(0, &uid);
            if !self.authenticate(0, false, &FACTORY_KEY) && !self.authenticate(0, false, &derived)
            {
                return false;
            }
        }
        self.write_block(0, block)
    }

    /// Writes one sector. Sector 0's block 0 is skipped (it is written
    /// separately at the end). A locked sector-0 or a locked trailer is skipped
    /// with a debug message instead of failing the whole write.
    pub fn write_sector(
        &mut self,
        sector: u8,
        sector_data: &[u8; BLOCK_SIZE * BLOCKS_PER_SECTOR],
    ) -> bool {
        let mut has_unlocked_access_conditions = true;

        if matches!(self.card_type, MagicCardType::Gen1 | MagicCardType::Gen2) {
            let uid = self.target.uid.clone();
            let derived = (self.key_provider)(sector, &uid);
            if self.authenticate(sector, false, &FACTORY_KEY)
                || self.authenticate(sector, false, &derived)
            {
                self.logger
                    .debug(format!("Sector {sector} authenticated successfully."));
            } else {
                self.logger
                    .error(format!("Error: Authenticating sector {sector} failed!"));
                return false;
            }

            has_unlocked_access_conditions = self.has_unlocked_access_conditions(sector, true);
        }

        let mut skipping_sector_zero = false;
        let start_block: u8 = if sector == 0 { 1 } else { 0 };

        for block in start_block..BLOCKS_PER_SECTOR as u8 {
            let start = block as usize * BLOCK_SIZE;
            let mut buffer = [0u8; BLOCK_SIZE];
            buffer.copy_from_slice(&sector_data[start..start + BLOCK_SIZE]);
            let global_block = sector * BLOCKS_PER_SECTOR as u8 + block;

            if self.write_block(global_block, &buffer) {
                self.logger
                    .debug(format!("Block {global_block} written successfully."));
                skipping_sector_zero = false;
            } else if sector == 0 && !has_unlocked_access_conditions {
                self.logger
                    .debug(format!("Skipping block {global_block} (Sector 0)."));
                skipping_sector_zero = true;
            } else if block == 3 && !has_unlocked_access_conditions {
                self.logger
                    .debug(format!("Skipping block {global_block} (Trailer block)."));
            } else {
                self.logger
                    .error(format!("Error: Writing block {global_block} failed!"));
                return false;
            }
        }

        if skipping_sector_zero {
            self.logger.info(format!("Sector {sector} skipped."));
        } else {
            self.logger
                .info(format!("Sector {sector} written successfully."));
        }
        true
    }

    /// Writes a complete 1024-byte dump. For Gen1A/Gen1B/Gen2 the
    /// manufacturer block is written last, after re-authenticating sector 0.
    pub fn write_dump(&mut self, dump_data: &[u8]) -> Result<()> {
        if dump_data.len() != DUMP_SIZE {
            return Err(Error::InvalidDump(format!(
                "expected {DUMP_SIZE} bytes, got {}",
                dump_data.len()
            )));
        }
        self.logger.info("Writing dump...");

        let mut success = true;
        for sector in 0..SECTOR_COUNT as u8 {
            let start = sector as usize * BLOCK_SIZE * BLOCKS_PER_SECTOR;
            let mut buffer = [0u8; BLOCK_SIZE * BLOCKS_PER_SECTOR];
            let buffer_len = buffer.len();
            buffer.copy_from_slice(&dump_data[start..start + buffer_len]);
            success = self.write_sector(sector, &buffer);
            if !success {
                break;
            }
        }

        if success
            && matches!(
                self.card_type,
                MagicCardType::Gen1A | MagicCardType::Gen1B | MagicCardType::Gen2
            )
        {
            let mut block = [0u8; BLOCK_SIZE];
            block.copy_from_slice(&dump_data[..BLOCK_SIZE]);
            success = self.write_manufacturer_block(&block);
            if success {
                self.logger
                    .debug("Manufacturer block written successfully.");
            } else {
                self.logger
                    .error("Error: Writing manufacturer block failed!");
            }
        }

        if success {
            self.logger.info("Dump written successfully.");
            Ok(())
        } else {
            Err(Error::Protocol("writing dump failed".into()))
        }
    }

    /// Clears the given blocks (the reset block list), authenticating
    /// each newly entered sector on Gen1/Gen2 cards.
    pub fn reset_card(
        &mut self,
        blocks_to_reset: &[u8],
        block_data: &[u8; BLOCK_SIZE],
    ) -> Result<()> {
        self.logger.info("Resetting NFC tag...");

        let mut blocks = blocks_to_reset.to_vec();
        blocks.sort_unstable();
        let mut last_authenticated_sector: Option<u8> = None;

        for block in blocks {
            if block as usize >= BLOCKS_TOTAL_COUNT {
                continue;
            }
            let current_sector = block / BLOCKS_PER_SECTOR as u8;
            if last_authenticated_sector != Some(current_sector)
                && matches!(self.card_type, MagicCardType::Gen1 | MagicCardType::Gen2)
            {
                let uid = self.target.uid.clone();
                let derived = (self.key_provider)(current_sector, &uid);
                if self.authenticate(current_sector, false, &FACTORY_KEY)
                    || self.authenticate(current_sector, false, &derived)
                {
                    self.logger.info(format!(
                        "Sector {current_sector} authenticated successfully."
                    ));
                    last_authenticated_sector = Some(current_sector);
                } else {
                    self.logger.error(format!(
                        "Error: Authenticating sector {current_sector} failed!"
                    ));
                    return Err(Error::AuthFailed);
                }
            }

            if self.write_block(block, block_data) {
                self.logger
                    .debug(format!("Block {block} reset successfully."));
            } else {
                self.logger
                    .error(format!("Error: Writing block {block} failed!"));
                return Err(Error::Protocol(format!("writing block {block} failed")));
            }
        }

        self.logger.info("NFC tag reset successfully.");
        Ok(())
    }

    /// Factory-formats a Gen1A/Gen1B tag through the raw backdoor protocol and
    /// optionally sets a new 4-byte UID or 16-byte block 0.
    ///
    /// Mirrors the original `MifareClassic.SetUid`. Returns `true` when the
    /// block-0 write succeeded (individual trailer failures only warn, exactly
    /// like the original).
    pub fn set_uid(&mut self, uid_or_block0: Option<&[u8]>, format: bool) -> bool {
        let mut data = DEFAULT_BLOCK0;
        if let Some(input) = uid_or_block0 {
            if input.len() != 4 && input.len() != 16 {
                self.logger
                    .error("Error: Wrong length of UID (4 byte) / Block 0 (16 byte)");
                return false;
            }
            data[..input.len()].copy_from_slice(input);
            data[4] = data[0] ^ data[1] ^ data[2] ^ data[3];
            iso14443a_crc_append(&mut data, 16);
        }

        // InitiatorInit: this cycles the RF field, so the card returns to IDLE
        // and can be woken by the manual REQA below.
        if self.initial_device().is_err() {
            self.logger.error("Error: Failed to initialize NFC reader.");
            return false;
        }
        if self.pn532.set_handle_crc(false).is_err() {
            return false;
        }
        self.pn532.set_easy_framing(false);

        // 7-bit REQA (0x26).
        if self.transmit_bits(&[0x26], 7).is_err() {
            self.logger.error("Error: No NFC tag available");
            self.finish_raw_session();
            return false;
        }
        let mut atqa = [0u8; 2];
        for (dst, src) in atqa.iter_mut().zip(self.rx.iter()) {
            *dst = *src;
        }

        // Anti-collision + select, cascade levels 1..3.
        const CASCADE_BIT: u8 = 0x04;
        let mut raw_uid = [0u8; 12];
        let mut cascade_level = 1u8;

        // CL1: SELECT ALL (93 20) -> UID CL1 + BCC.
        if self
            .transmit_bytes(&[0x93, 0x20], TRANSCEIVE_TIMEOUT_MS)
            .is_err()
            || self.rx.len() < 5
        {
            self.logger.error("Error: No NFC tag available");
            self.finish_raw_session();
            return false;
        }
        self.check_bcc();
        raw_uid[0..4].copy_from_slice(&self.rx[..4]);

        // CL1: SELECT (93 70 <5 bytes> CRC) -> SAK.
        let mut select_tag = Vec::with_capacity(9);
        select_tag.extend_from_slice(&[0x93, 0x70]);
        select_tag.extend_from_slice(&self.rx[..5]);
        let crc = iso14443a_crc(&select_tag);
        select_tag.extend_from_slice(&crc);
        let _ = self.transmit_bytes(&select_tag, TRANSCEIVE_TIMEOUT_MS);
        let mut sak = self.rx.first().copied().unwrap_or(0);

        if sak & CASCADE_BIT != 0 {
            cascade_level = 2;
            if raw_uid[0] != 0x88 {
                self.logger
                    .warning("Warning: Cascade bit set but CT != 0x88!");
            }
        }

        if cascade_level == 2 {
            if self
                .transmit_bytes(&[0x95, 0x20], TRANSCEIVE_TIMEOUT_MS)
                .is_err()
                || self.rx.len() < 5
            {
                self.logger.error("Error: No NFC tag available");
                self.finish_raw_session();
                return false;
            }
            self.check_bcc();
            raw_uid[4..8].copy_from_slice(&self.rx[..4]);

            let mut select_tag = Vec::with_capacity(9);
            select_tag.extend_from_slice(&[0x95, 0x70]);
            select_tag.extend_from_slice(&self.rx[..5]);
            let crc = iso14443a_crc(&select_tag);
            select_tag.extend_from_slice(&crc);
            let _ = self.transmit_bytes(&select_tag, TRANSCEIVE_TIMEOUT_MS);
            sak = self.rx.first().copied().unwrap_or(0);

            if sak & CASCADE_BIT != 0 {
                cascade_level = 3;
                if raw_uid[4] != 0x88 {
                    self.logger
                        .warning("Warning: Cascade bit set but CT != 0x88!");
                }
            }

            if cascade_level == 3 {
                if self
                    .transmit_bytes(&[0x97, 0x20], TRANSCEIVE_TIMEOUT_MS)
                    .is_err()
                    || self.rx.len() < 5
                {
                    self.logger.error("Error: No NFC tag available");
                    self.finish_raw_session();
                    return false;
                }
                self.check_bcc();
                raw_uid[8..12].copy_from_slice(&self.rx[..4]);

                let mut select_tag = Vec::with_capacity(9);
                select_tag.extend_from_slice(&[0x97, 0x70]);
                select_tag.extend_from_slice(&self.rx[..5]);
                let crc = iso14443a_crc(&select_tag);
                select_tag.extend_from_slice(&crc);
                let _ = self.transmit_bytes(&select_tag, TRANSCEIVE_TIMEOUT_MS);
                sak = self.rx.first().copied().unwrap_or(0);
            }
        }

        self.logger.info("Formatting NFC tag...");
        match cascade_level {
            1 => self.logger.debug(format!(
                "UID: {:02X}{:02X}{:02X}{:02X}",
                raw_uid[0], raw_uid[1], raw_uid[2], raw_uid[3]
            )),
            2 => self.logger.debug(format!(
                "UID: {:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                raw_uid[1], raw_uid[2], raw_uid[3], raw_uid[4], raw_uid[5], raw_uid[6], raw_uid[7]
            )),
            _ => self.logger.debug(format!(
                "UID: {:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                raw_uid[1],
                raw_uid[2],
                raw_uid[3],
                raw_uid[5],
                raw_uid[6],
                raw_uid[7],
                raw_uid[8],
                raw_uid[9],
                raw_uid[10],
                raw_uid[11]
            )),
        }
        self.logger.debug(format!("SAK: {sak:02X}"));
        self.logger
            .debug(format!("ATQA: {:02X}{:02X}", atqa[1], atqa[0]));

        // HALT, then the backdoor unlock sequence.
        let halt = halt_frame();
        let _ = self.transmit_bytes(&halt, TRANSCEIVE_TIMEOUT_MS);

        if self.transmit_bits(&[BACKDOOR_1], 7).is_err() {
            self.logger.warning("Warning: Unlock command 0x40 failed.");
        } else {
            if format {
                let _ = self.transmit_bytes(&[BACKDOOR_WIPE], TRANSCEIVE_TIMEOUT_MS);
                let _ = self.transmit_bytes(&halt, TRANSCEIVE_TIMEOUT_MS);
                let _ = self.transmit_bits(&[BACKDOOR_1], 7);
            }

            if self
                .transmit_bytes(&[BACKDOOR_2], TRANSCEIVE_TIMEOUT_MS)
                .is_ok()
            {
                self.logger.info("NFC tag unlocked.");
            } else {
                self.logger.warning("Warning: Unlock command 0x43 failed.");
            }
        }

        // Raw WRITE of block 0: A0 00 + CRC_A, then 18 bytes of block 0 + CRC_A.
        let mut write_cmd = [0xA0u8, 0x00, 0x5F, 0xB1];
        let ok = self
            .transmit_bytes(&write_cmd, TRANSCEIVE_TIMEOUT_MS)
            .is_ok()
            && self.transmit_bytes(&data, TRANSCEIVE_TIMEOUT_MS).is_ok();

        if ok && format {
            for block in (3..BLOCKS_TOTAL_COUNT as u8).step_by(BLOCKS_PER_SECTOR) {
                write_cmd[1] = block;
                let crc = iso14443a_crc(&write_cmd[..2]);
                write_cmd[2] = crc[0];
                write_cmd[3] = crc[1];
                if self
                    .transmit_bytes(&write_cmd, TRANSCEIVE_TIMEOUT_MS)
                    .is_err()
                    || self
                        .transmit_bytes(&BLANK_TRAILER, TRANSCEIVE_TIMEOUT_MS)
                        .is_err()
                {
                    self.logger
                        .warning(format!("Warning: Formatting block {block} failed."));
                } else {
                    self.logger
                        .debug(format!("Block {block} formatted successfully."));
                }
            }
        }

        self.finish_raw_session();
        ok
    }

    fn check_bcc(&self) {
        let xor = self.rx[..5].iter().fold(0u8, |acc, b| acc ^ b);
        if xor != 0 {
            self.logger.warning("Warning: BCC check failed!");
        }
    }

    /// Restores framed mode and reselects the card after a raw session.
    fn finish_raw_session(&mut self) {
        let _ = self.pn532.set_handle_crc(true);
        self.pn532.set_easy_framing(true);
        let _ = self.initial_device();
        self.wait_for_card();
    }
}

impl Drop for MifareClassic {
    fn drop(&mut self) {
        self.pn532.close();
    }
}

/// ISO14443-A HALT frame (`50 00` + CRC_A).
fn halt_frame() -> [u8; 4] {
    let mut frame = [HALT, 0x00, 0x00, 0x00];
    let crc = iso14443a_crc(&frame[..2]);
    frame[2] = crc[0];
    frame[3] = crc[1];
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn halt_frame_has_crc() {
        assert_eq!(halt_frame(), [0x50, 0x00, 0x57, 0xCD]);
    }

    #[test]
    fn default_block0_has_valid_crc() {
        assert_eq!(iso14443a_crc(&DEFAULT_BLOCK0[..16]), [0x23, 0xEB]);
        assert_eq!(&DEFAULT_BLOCK0[16..], &[0x23, 0xEB]);
    }

    #[test]
    fn blank_trailer_has_valid_crc() {
        assert_eq!(iso14443a_crc(&BLANK_TRAILER[..16]), [0x36, 0xCC]);
        assert_eq!(&BLANK_TRAILER[16..], &[0x36, 0xCC]);
    }
}

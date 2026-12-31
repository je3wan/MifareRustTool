//! Software PN532 + MIFARE Classic S50 simulator.
//!
//! The simulator sits below `Pn532` and implements the PN532 host protocol, so
//! the real command layer, the MIFARE layer and the dump logic run
//! unchanged against it. It models:
//!
//! - PN532 registers, `InListPassiveTarget`, `InDataExchange`, `InCommunicateThru`
//! - ISO14443-A activation / HALT / REQA and the raw `0x40`/`0x43`/`0x41`
//!   Gen1A/Gen1B backdoor
//! - MIFARE Classic authentication, READ, WRITE and per-block access-condition
//!   enforcement (including read-only sectors and locked sector trailers)
//! - Gen1 (fixed UID), Gen1A, Gen1B and Gen2 (writable block 0 / CUID) behavior
//!
//! Cards created through `open_mock` are cached per connection string for the
//! lifetime of the process, so a GUI session can write to the simulator and
//! then read the result back.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use crate::crypto::calculate_key_a;
use crate::error::{Error, Result};
use crate::mifare::{MagicCardType, BLOCKS_TOTAL_COUNT, BLOCK_SIZE, DEFAULT_ACS, UNLOCKED_ACS};

use super::pn532::Pn532Io;

const SECTOR_COUNT: u8 = 16;
const BLOCKS_PER_SECTOR: u8 = 4;
const DUMP_SIZE: usize = BLOCK_SIZE * BLOCKS_TOTAL_COUNT;

const REG_CIU_TX_MODE: u16 = 0x6302;
const REG_CIU_RX_MODE: u16 = 0x6303;
const REG_CIU_CONTROL: u16 = 0x633C;
const REG_CIU_BIT_FRAMING: u16 = 0x633D;

const CMD_GET_FIRMWARE_VERSION: u8 = 0x02;
const CMD_READ_REGISTER: u8 = 0x06;
const CMD_WRITE_REGISTER: u8 = 0x08;
const CMD_SET_PARAMETERS: u8 = 0x12;
const CMD_SAM_CONFIGURATION: u8 = 0x14;
const CMD_RF_CONFIGURATION: u8 = 0x32;
const CMD_IN_DATA_EXCHANGE: u8 = 0x40;
const CMD_IN_COMMUNICATE_THRU: u8 = 0x42;
const CMD_IN_LIST_PASSIVE_TARGET: u8 = 0x4A;

const FACTORY_TRAILER: [u8; 16] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x07, 0x80, 0x69, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

const AUTH_A: u8 = 0x60;
const AUTH_B: u8 = 0x61;
const READ: u8 = 0x30;
const WRITE: u8 = 0xA0;
const HALT: u8 = 0x50;
const REQA: u8 = 0x26;
const SELECT_CL1: u8 = 0x93;
const SELECT_CL2: u8 = 0x95;
const SELECT_CL3: u8 = 0x97;
const ANTICOLLISION: u8 = 0x20;
const SELECT: u8 = 0x70;
const BACKDOOR_1: u8 = 0x40;
const BACKDOOR_2: u8 = 0x43;
const BACKDOOR_WIPE: u8 = 0x41;

const ACK_NIBBLE: u8 = 0x0A;

/// Decodes the access-condition bytes (trailer bytes 6, 7, 8) into the
/// `C1 C2 C3` code of each of the four blocks in the sector.
pub fn decode_access_bits(ac: [u8; 4]) -> [u8; 4] {
    let (b7, b8) = (ac[1], ac[2]);
    let mut codes = [0u8; 4];
    for (i, code) in codes.iter_mut().enumerate() {
        let c1 = (b7 >> (4 + i)) & 1;
        let c2 = (b8 >> i) & 1;
        let c3 = (b8 >> (4 + i)) & 1;
        *code = (c1 << 2) | (c2 << 1) | c3;
    }
    codes
}

fn trailer_offset(sector: u8) -> usize {
    sector as usize * BLOCK_SIZE * BLOCKS_PER_SECTOR as usize + 48
}

fn bcc_of(uid: &[u8; 4]) -> u8 {
    uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
}

/// A simulated MIFARE Classic S50 1K card plus its transient RF state.
#[derive(Clone, Debug)]
pub struct MockCard {
    pub kind: MagicCardType,
    /// Current RF UID (mirrors block 0 for writable-UID card types).
    pub uid: [u8; 4],
    pub data: Vec<u8>,
    pub atqa: [u8; 2],
    pub sak: u8,
    pub ats: Vec<u8>,
    pub present: bool,

    halted: bool,
    unlocked: bool,
    backdoor_stage: u8,
    auth: Option<(u8, bool)>,
    pending_raw_write: Option<u8>,
}

impl MockCard {
    /// Factory-fresh card: factory keys and transport access conditions
    /// (`FF 07 80 69`) in every sector.
    pub fn blank(kind: MagicCardType, uid: [u8; 4]) -> Self {
        let mut card = Self {
            kind,
            uid,
            data: vec![0u8; DUMP_SIZE],
            atqa: [0x04, 0x00],
            sak: 0x08,
            ats: Vec::new(),
            present: true,
            halted: false,
            unlocked: false,
            backdoor_stage: 0,
            auth: None,
            pending_raw_write: None,
        };
        card.write_manufacturer_default();
        for sector in 0..SECTOR_COUNT {
            let off = trailer_offset(sector);
            card.data[off..off + 16].copy_from_slice(&FACTORY_TRAILER);
        }
        card
    }

    /// A card laid out like a standard dump: derived Key A in every
    /// sector, sector 0 unlocked (`FF 07 80 69`), sectors 1..15 at the
    /// default (`7F 0F 08 69`), and a small payload (ID 0x1234,
    /// variant 0x4000).
    pub fn skylanders(kind: MagicCardType, uid: [u8; 4]) -> Self {
        let mut card = Self::blank(kind, uid);
        for sector in 0..SECTOR_COUNT {
            let off = trailer_offset(sector);
            let key = calculate_key_a(sector, &uid);
            card.data[off..off + 6].copy_from_slice(&key);
            let ac = if sector == 0 {
                UNLOCKED_ACS
            } else {
                DEFAULT_ACS
            };
            card.data[off + 6..off + 10].copy_from_slice(&ac);
            card.data[off + 10..off + 16].copy_from_slice(&[0xFF; 6]);
        }
        card.write_toy(0x1234, 0x4000);
        card
    }

    /// Same as `skylanders`, but sector 0 uses the default access conditions,
    /// which makes sector 0 read-only with the derived key (a "locked" card).
    pub fn skylanders_locked_sector0(kind: MagicCardType, uid: [u8; 4]) -> Self {
        let mut card = Self::skylanders(kind, uid);
        let off = trailer_offset(0);
        card.data[off + 6..off + 10].copy_from_slice(&DEFAULT_ACS);
        card
    }

    fn write_manufacturer_default(&mut self) {
        let mut block = [0u8; 16];
        block[0..4].copy_from_slice(&self.uid);
        block[4] = bcc_of(&self.uid);
        block[5] = self.sak;
        block[6] = self.atqa[0];
        block[7] = self.atqa[1];
        block[8..16].copy_from_slice(&[0x46, 0x59, 0x25, 0x58, 0x49, 0x10, 0x23, 0x02]);
        self.data[..16].copy_from_slice(&block);
    }

    /// Writes an ID/variant and its CRC-16 into block 1.
    pub fn write_toy(&mut self, id: u16, variant: u16) {
        self.data[16..18].copy_from_slice(&id.to_le_bytes());
        self.data[28..30].copy_from_slice(&variant.to_le_bytes());
        let crc = crate::crypto::compute_crc16(&self.data[..30]).to_le_bytes();
        self.data[30..32].copy_from_slice(&crc);
    }

    #[allow(dead_code)]
    pub fn block0(&self) -> [u8; 16] {
        let mut block = [0u8; 16];
        block.copy_from_slice(&self.data[..16]);
        block
    }

    fn access(&self, sector: u8) -> [u8; 4] {
        let off = trailer_offset(sector);
        decode_access_bits([
            self.data[off + 6],
            self.data[off + 7],
            self.data[off + 8],
            self.data[off + 9],
        ])
    }

    fn can_read(&self, block: u8, key_b: bool) -> bool {
        if self.unlocked {
            return true;
        }
        let code = self.access(block / 4)[(block % 4) as usize];
        if block % 4 == 3 {
            // Sector trailer: access bits are readable with Key A or B.
            return true;
        }
        match code {
            0b000 | 0b010 | 0b100 | 0b110 | 0b001 => true,
            0b011 | 0b101 => key_b,
            _ => false,
        }
    }

    fn can_write(&self, block: u8, key_b: bool) -> bool {
        if self.unlocked {
            return true;
        }
        if block == 0 && self.kind == MagicCardType::Gen1 {
            // Gen1 UID Locked cards do not allow writing the manufacturer block.
            return false;
        }
        let code = self.access(block / 4)[(block % 4) as usize];
        if block % 4 == 3 {
            // Sector trailer: Key A is writable with Key A for codes 000/001,
            // and with Key B for codes 100/011/101.
            match code {
                0b000 | 0b001 => !key_b,
                0b011..=0b101 => key_b,
                _ => false,
            }
        } else {
            match code {
                0b000 => true,
                0b100 | 0b110 => key_b,
                _ => false,
            }
        }
    }

    fn write_block_internal(&mut self, block: u8, data: &[u8]) {
        let start = block as usize * BLOCK_SIZE;
        self.data[start..start + BLOCK_SIZE].copy_from_slice(&data[..BLOCK_SIZE]);
        if block == 0 && self.kind != MagicCardType::Gen1 {
            self.uid.copy_from_slice(&data[0..4]);
        }
    }

    /// Simulates the card losing power (RF field dropped).
    fn power_cycle(&mut self) {
        self.halted = false;
        self.unlocked = false;
        self.backdoor_stage = 0;
        self.auth = None;
        self.pending_raw_write = None;
        if self.kind != MagicCardType::Gen1 {
            self.uid.copy_from_slice(&self.data[0..4]);
        }
    }

    /// Simulates a fresh ISO14443-A activation by the reader.
    fn activate(&mut self) {
        self.power_cycle();
    }

    fn reply_ack() -> Reply {
        Reply {
            status: 0x00,
            data: vec![ACK_NIBBLE],
            rx_bits: 4,
        }
    }

    fn reply_data(data: Vec<u8>) -> Reply {
        Reply {
            status: 0x00,
            data,
            rx_bits: 0,
        }
    }

    fn reply_timeout() -> Reply {
        Reply {
            status: 0x01,
            data: Vec::new(),
            rx_bits: 0,
        }
    }

    fn reply_auth_failed() -> Reply {
        Reply {
            status: 0x14,
            data: Vec::new(),
            rx_bits: 0,
        }
    }

    fn handle_auth(&mut self, tx: &[u8]) -> Reply {
        if tx.len() < 12 {
            return Self::reply_timeout();
        }
        let key_b = tx[0] == AUTH_B;
        let sector = tx[1] / 4;
        let key = &tx[2..8];
        let uid = &tx[8..12];
        let off = trailer_offset(sector);
        let expected = if key_b {
            &self.data[off + 10..off + 16]
        } else {
            &self.data[off..off + 6]
        };
        // Gen1A/Gen1B cards in backdoor-unlocked state accept any key.
        let accepted = uid == self.uid && (self.unlocked || key == expected);
        if accepted {
            self.auth = Some((sector, key_b));
            Self::reply_ack()
        } else {
            self.auth = None;
            self.halted = true;
            Self::reply_auth_failed()
        }
    }

    /// Handles a command sent through PN532 `InDataExchange` (CRC and framing
    /// handled by the chip).
    fn handle_framed(&mut self, tx: &[u8]) -> Reply {
        if self.halted {
            return Self::reply_timeout();
        }
        let Some(&cmd) = tx.first() else {
            return Self::reply_timeout();
        };
        match cmd {
            AUTH_A | AUTH_B => self.handle_auth(tx),
            READ => {
                if tx.len() < 2 {
                    return Self::reply_timeout();
                }
                let block = tx[1];
                if block >= BLOCKS_TOTAL_COUNT as u8 {
                    return Self::reply_timeout();
                }
                let sector = block / 4;
                let (key_b, authed) = match self.auth {
                    Some((s, kb)) if s == sector => (kb, true),
                    _ => (false, false),
                };
                if (authed || self.unlocked) && self.can_read(block, key_b) {
                    let start = block as usize * BLOCK_SIZE;
                    Self::reply_data(self.data[start..start + BLOCK_SIZE].to_vec())
                } else {
                    Self::reply_timeout()
                }
            }
            WRITE => {
                if tx.len() < 2 + BLOCK_SIZE {
                    return Self::reply_timeout();
                }
                let block = tx[1];
                if block >= BLOCKS_TOTAL_COUNT as u8 {
                    return Self::reply_timeout();
                }
                let sector = block / 4;
                let (key_b, authed) = match self.auth {
                    Some((s, kb)) if s == sector => (kb, true),
                    _ => (false, false),
                };
                if (authed || self.unlocked) && self.can_write(block, key_b) {
                    self.write_block_internal(block, &tx[2..2 + BLOCK_SIZE]);
                    Self::reply_ack()
                } else {
                    Self::reply_timeout()
                }
            }
            HALT => {
                self.halted = true;
                Self::reply_timeout()
            }
            _ => Self::reply_timeout(),
        }
    }

    /// Handles a raw frame sent through PN532 `InCommunicateThru` with CRC
    /// handling disabled (used by the magic-card backdoor and `SetUid`).
    fn handle_raw(&mut self, tx: &[u8], last_bits: u8) -> Reply {
        if tx.is_empty() {
            return Self::reply_timeout();
        }

        // Bit-oriented frames.
        if last_bits != 0 {
            match tx[0] {
                BACKDOOR_1 if last_bits == 7 => match self.kind {
                    MagicCardType::Gen1A => {
                        self.backdoor_stage = 1;
                        self.halted = false;
                        Self::reply_ack()
                    }
                    MagicCardType::Gen1B => {
                        self.unlocked = true;
                        self.backdoor_stage = 2;
                        self.halted = false;
                        Self::reply_ack()
                    }
                    _ => Self::reply_timeout(),
                },
                REQA if last_bits == 7 => {
                    if self.halted {
                        return Self::reply_timeout();
                    }
                    self.auth = None;
                    Self::reply_data(self.atqa.to_vec())
                }
                _ => Self::reply_timeout(),
            }
        } else {
            self.handle_raw_bytes(tx)
        }
    }

    fn handle_raw_bytes(&mut self, tx: &[u8]) -> Reply {
        // A pending 18-byte data frame for a raw WRITE command.
        if let Some(block) = self.pending_raw_write.take() {
            if tx.len() == BLOCK_SIZE + 2 && (self.unlocked || self.kind == MagicCardType::Gen1) {
                // Only reachable after a successful unlock/write command.
                self.write_block_internal(block, &tx[..BLOCK_SIZE]);
                return Self::reply_ack();
            }
            return Self::reply_timeout();
        }

        match tx[0] {
            BACKDOOR_2 => {
                if self.kind == MagicCardType::Gen1A && self.backdoor_stage == 1 {
                    self.unlocked = true;
                    self.backdoor_stage = 2;
                    Self::reply_ack()
                } else {
                    Self::reply_timeout()
                }
            }
            BACKDOOR_WIPE => {
                // Gen1B is already unlocked after 0x40; Gen1A accepts the wipe
                // between the 7-bit 0x40 and the 0x43 unlock.
                let can_wipe = self.unlocked
                    || (self.kind == MagicCardType::Gen1A && self.backdoor_stage == 1);
                if can_wipe {
                    // The wipe command erases the whole card; the caller then
                    // rewrites block 0 and the sector trailers.
                    self.data.fill(0);
                    self.uid = [0u8; 4];
                    Self::reply_ack()
                } else {
                    Self::reply_timeout()
                }
            }
            HALT if tx.len() >= 2 && tx[1] == 0x00 => {
                self.halted = true;
                self.auth = None;
                Self::reply_timeout()
            }
            WRITE if tx.len() >= 2 => {
                let block = tx[1];
                if block >= BLOCKS_TOTAL_COUNT as u8 {
                    return Self::reply_timeout();
                }
                let allowed = self.unlocked
                    || self
                        .auth
                        .map(|(sector, key_b)| sector == block / 4 && self.can_write(block, key_b))
                        .unwrap_or(false);
                if allowed {
                    self.pending_raw_write = Some(block);
                    Self::reply_ack()
                } else {
                    Self::reply_timeout()
                }
            }
            READ if tx.len() >= 2 => {
                let block = tx[1];
                if block >= BLOCKS_TOTAL_COUNT as u8 {
                    return Self::reply_timeout();
                }
                let allowed = self.unlocked
                    || self
                        .auth
                        .map(|(sector, key_b)| sector == block / 4 && self.can_read(block, key_b))
                        .unwrap_or(false);
                if allowed {
                    let start = block as usize * BLOCK_SIZE;
                    let mut out = self.data[start..start + BLOCK_SIZE].to_vec();
                    let crc = crate::crypto::iso14443a_crc(&out);
                    out.extend_from_slice(&crc);
                    Self::reply_data(out)
                } else {
                    Self::reply_timeout()
                }
            }
            SELECT_CL1 if tx.len() >= 2 && tx[1] == ANTICOLLISION => {
                let mut out = self.uid.to_vec();
                out.push(bcc_of(&self.uid));
                Self::reply_data(out)
            }
            SELECT_CL1 if tx.len() >= 2 && tx[1] == SELECT => {
                // SAK + CRC_A (the caller only inspects the first byte).
                let mut out = vec![self.sak];
                let crc = crate::crypto::iso14443a_crc(&out);
                out.extend_from_slice(&crc);
                Self::reply_data(out)
            }
            SELECT_CL2 | SELECT_CL3 => Self::reply_timeout(),
            _ => Self::reply_timeout(),
        }
    }
}

struct Reply {
    status: u8,
    data: Vec<u8>,
    rx_bits: u8,
}

/// PN532 transport backed by a shared `MockCard`.
pub struct MockTransport {
    card: Arc<Mutex<MockCard>>,
    registers: HashMap<u16, u8>,
    pending_response: Option<Vec<u8>>,
}

impl MockTransport {
    pub fn new(card: Arc<Mutex<MockCard>>) -> Self {
        let mut registers = HashMap::new();
        // CRC handling is enabled by default (TX/RX CRC bits set).
        registers.insert(REG_CIU_TX_MODE, 0x80);
        registers.insert(REG_CIU_RX_MODE, 0x80);
        Self {
            card,
            registers,
            pending_response: None,
        }
    }

    #[allow(dead_code)]
    pub fn from_card(card: MockCard) -> Self {
        Self::new(Arc::new(Mutex::new(card)))
    }

    fn reg(&self, address: u16) -> u8 {
        self.registers.get(&address).copied().unwrap_or(0)
    }

    fn set_reg(&mut self, address: u16, value: u8) {
        self.registers.insert(address, value);
    }

    fn handle_command(&mut self, cmd: &[u8]) -> Vec<u8> {
        if cmd.is_empty() {
            return Vec::new();
        }
        match cmd[0] {
            CMD_GET_FIRMWARE_VERSION => vec![0x32, 0x01, 0x07, 0x32],
            CMD_SAM_CONFIGURATION | CMD_SET_PARAMETERS => Vec::new(),
            CMD_RF_CONFIGURATION => {
                // RF field off resets the card.
                if cmd.len() >= 3 && cmd[1] == 0x01 && cmd[2] == 0x00 {
                    if let Ok(mut card) = self.card.lock() {
                        card.power_cycle();
                    }
                }
                Vec::new()
            }
            CMD_READ_REGISTER => {
                if cmd.len() >= 3 {
                    let addr = u16::from_be_bytes([cmd[1], cmd[2]]);
                    vec![self.reg(addr)]
                } else {
                    Vec::new()
                }
            }
            CMD_WRITE_REGISTER => {
                if cmd.len() >= 4 {
                    let addr = u16::from_be_bytes([cmd[1], cmd[2]]);
                    self.set_reg(addr, cmd[3]);
                }
                Vec::new()
            }
            CMD_IN_LIST_PASSIVE_TARGET => {
                let mut card = self.card.lock().expect("mock card mutex poisoned");
                if !card.present {
                    return vec![0x00];
                }
                card.activate();
                let mut response = vec![0x01, 0x01, card.atqa[0], card.atqa[1], card.sak, 4];
                response.extend_from_slice(&card.uid);
                if !card.ats.is_empty() {
                    response.push((card.ats.len() + 1) as u8);
                    response.extend_from_slice(&card.ats);
                }
                response
            }
            CMD_IN_DATA_EXCHANGE => {
                if cmd.len() < 3 {
                    return vec![0x01];
                }
                let mut card = self.card.lock().expect("mock card mutex poisoned");
                if !card.present {
                    return vec![0x01];
                }
                let reply = card.handle_framed(&cmd[2..]);
                let mut response = vec![reply.status];
                response.extend_from_slice(&reply.data);
                response
            }
            CMD_IN_COMMUNICATE_THRU => {
                let last_bits = self.reg(REG_CIU_BIT_FRAMING) & 0x07;
                let reply = {
                    let mut card = self.card.lock().expect("mock card mutex poisoned");
                    if !card.present {
                        return vec![0x01];
                    }
                    card.handle_raw(&cmd[1..], last_bits)
                };
                // Store the number of valid bits in the last received byte in
                // CIU_Control[2:0], exactly like the real PN532.
                let control = (self.reg(REG_CIU_CONTROL) & !0x07) | (reply.rx_bits & 0x07);
                self.set_reg(REG_CIU_CONTROL, control);
                let mut response = vec![reply.status];
                response.extend_from_slice(&reply.data);
                response
            }
            _ => Vec::new(),
        }
    }
}

impl Pn532Io for MockTransport {
    fn reader_kind(&self) -> super::ReaderKind {
        super::ReaderKind::Simulator
    }

    fn send_command(&mut self, cmd: &[u8], _timeout_ms: u32) -> Result<()> {
        self.pending_response = Some(self.handle_command(cmd));
        Ok(())
    }

    fn receive_response(&mut self, _expected_cmd: u8, _timeout_ms: u32) -> Result<Vec<u8>> {
        self.pending_response
            .take()
            .ok_or_else(|| Error::Protocol("mock transport has no pending response".into()))
    }
}

/// Parses a simulator connection string into a fresh card.
///
/// Forms:
/// - `mock` / `sim` — Gen1A, UID `01020304`, standard dump layout
/// - `mock:<kind>` — kind is `gen1`, `gen1-locked`, `gen1a`, `gen1b`, `gen2`
///   (used/factory-written layout) or `gen2-fresh` (blank factory card)
/// - `mock:<kind>:<8 hex digits>` — explicit UID
pub fn parse_mock_spec(spec: &str) -> Result<MockCard> {
    let spec = spec.trim();
    let mut parts = spec.split(':');
    let prefix = parts.next().unwrap_or("");
    if prefix != "mock" && prefix != "sim" {
        return Err(Error::InvalidArgument(format!(
            "not a simulator connection string: '{spec}'"
        )));
    }
    let kind_token = parts.next().filter(|s| !s.is_empty()).unwrap_or("gen1a");
    let uid_token = parts.next().filter(|s| !s.is_empty()).unwrap_or("01020304");
    if parts.next().is_some() {
        return Err(Error::InvalidArgument(format!(
            "invalid simulator connection string: '{spec}'"
        )));
    }

    let uid_bytes = crate::crypto::parse_hex(uid_token)
        .ok_or_else(|| Error::InvalidArgument(format!("invalid simulator UID '{uid_token}'")))?;
    if uid_bytes.len() != 4 {
        return Err(Error::InvalidArgument(format!(
            "simulator UID must be 4 bytes, got {}",
            uid_bytes.len()
        )));
    }
    let mut uid = [0u8; 4];
    uid.copy_from_slice(&uid_bytes);

    let card = match kind_token {
        "gen1" => MockCard::skylanders(MagicCardType::Gen1, uid),
        "gen1-locked" => MockCard::skylanders_locked_sector0(MagicCardType::Gen1, uid),
        "gen1a" => MockCard::skylanders(MagicCardType::Gen1A, uid),
        "gen1b" => MockCard::skylanders(MagicCardType::Gen1B, uid),
        "gen2" => MockCard::skylanders(MagicCardType::Gen2, uid),
        "gen2-fresh" => MockCard::blank(MagicCardType::Gen2, uid),
        other => {
            return Err(Error::InvalidArgument(format!(
                "unknown simulator card type '{other}' (expected gen1, gen1-locked, gen1a, gen1b, gen2, gen2-fresh)"
            )))
        }
    };
    Ok(card)
}

type CardRegistry = Mutex<HashMap<String, Arc<Mutex<MockCard>>>>;

fn registry() -> &'static CardRegistry {
    static REGISTRY: OnceLock<CardRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Opens a simulator card, reusing the same card state for repeated opens of
/// the same connection string within this process.
pub fn open_mock(spec: &str) -> Result<Arc<Mutex<MockCard>>> {
    let mut map = registry().lock().expect("mock registry poisoned");
    if let Some(card) = map.get(spec) {
        return Ok(card.clone());
    }
    let card = Arc::new(Mutex::new(parse_mock_spec(spec)?));
    map.insert(spec.to_string(), card.clone());
    Ok(card)
}

/// Registers a pre-built card under `spec` so `open_reader(spec)` uses it.
/// Useful for tests and for scripted scenarios that need a custom layout.
#[allow(dead_code)]
pub fn register_mock(spec: &str, card: MockCard) -> Arc<Mutex<MockCard>> {
    let mut map = registry().lock().expect("mock registry poisoned");
    let card = Arc::new(Mutex::new(card));
    map.insert(spec.to_string(), card.clone());
    card
}

/// Drops all cached simulator cards (used by tests).
#[allow(dead_code)]
pub fn reset_registry() {
    if let Ok(mut map) = registry().lock() {
        map.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_known_access_condition_bytes() {
        // FF 07 80 69: data blocks 000, trailer 001.
        let codes = decode_access_bits([0xFF, 0x07, 0x80, 0x69]);
        assert_eq!(codes, [0b000, 0b000, 0b000, 0b001]);
        // 7F 0F 08 69: data blocks 000, trailer 010.
        let codes = decode_access_bits([0x7F, 0x0F, 0x08, 0x69]);
        assert_eq!(codes, [0b000, 0b000, 0b000, 0b010]);
        // 0F 0F 0F 69: every block read-only 010.
        let codes = decode_access_bits([0x0F, 0x0F, 0x0F, 0x69]);
        assert_eq!(codes, [0b010, 0b010, 0b010, 0b010]);
    }

    #[test]
    fn factory_blank_card_has_expected_layout() {
        let card = MockCard::blank(MagicCardType::Gen2, [0x11, 0x22, 0x33, 0x44]);
        assert_eq!(&card.data[0..4], &[0x11, 0x22, 0x33, 0x44]);
        assert_eq!(card.data[4], 0x44); // 0x11 ^ 0x22 ^ 0x33 ^ 0x44
        assert_eq!(card.data[5], 0x08);
        assert_eq!(&card.data[6..8], &[0x04, 0x00]);
        assert_eq!(&card.data[48..64], &FACTORY_TRAILER);
        assert_eq!(&card.data[1008..1024], &FACTORY_TRAILER);
    }

    #[test]
    fn skylanders_card_uses_derived_keys() {
        let uid = [0x01, 0x02, 0x03, 0x04];
        let card = MockCard::skylanders(MagicCardType::Gen1, uid);
        assert_eq!(&card.data[48..54], &calculate_key_a(0, &uid));
        assert_eq!(&card.data[112..118], &calculate_key_a(1, &uid));
        assert_eq!(&card.data[48 + 6..48 + 10], &UNLOCKED_ACS);
        assert_eq!(&card.data[112 + 6..112 + 10], &DEFAULT_ACS);
        assert_eq!(card.data[16..18], 0x1234u16.to_le_bytes());
        assert_eq!(card.data[28..30], 0x4000u16.to_le_bytes());
    }

    #[test]
    fn parses_simulator_specs() {
        let card = parse_mock_spec("mock").unwrap();
        assert_eq!(card.kind, MagicCardType::Gen1A);
        assert_eq!(card.uid, [1, 2, 3, 4]);

        let card = parse_mock_spec("mock:gen2:DEADBEEF").unwrap();
        assert_eq!(card.kind, MagicCardType::Gen2);
        assert_eq!(card.uid, [0xDE, 0xAD, 0xBE, 0xEF]);

        let card = parse_mock_spec("mock:gen2-fresh:aabbccdd").unwrap();
        assert_eq!(card.kind, MagicCardType::Gen2);
        assert_eq!(&card.data[48..64], &FACTORY_TRAILER);

        assert!(parse_mock_spec("mock:gen9").is_err());
        assert!(parse_mock_spec("mock:gen1:0102").is_err());
        assert!(parse_mock_spec("acr122").is_err());
    }

    #[test]
    fn access_rules_match_mifare_semantics() {
        let card = MockCard::skylanders(MagicCardType::Gen1, [1, 2, 3, 4]);
        // Sector 1 uses default ACs: data writable, trailer not writable with Key A.
        assert!(card.can_write(4, false));
        assert!(!card.can_write(7, false));
        // Sector 0 unlocked: trailer writable with Key A.
        assert!(card.can_write(3, false));
        // Locked sector 0 (default ACs): data blocks keep transport access
        // (000, writable), the trailer is not writable with Key A (010) and
        // block 0 is never writable on a Gen1 card.
        let locked = MockCard::skylanders_locked_sector0(MagicCardType::Gen1, [1, 2, 3, 4]);
        assert!(locked.can_write(1, false));
        assert!(locked.can_write(2, false));
        assert!(!locked.can_write(3, false));
        assert!(!locked.can_write(0, false));
        assert!(locked.can_read(1, false));
        // UID locked Gen1 never allows block 0 writes.
        assert_eq!(card.kind, MagicCardType::Gen1);
        assert!(!card.can_write(0, false));
        // A Gen2 card with sector 0 unlocked can have its manufacturer block written.
        let gen2 = MockCard::skylanders(MagicCardType::Gen2, [1, 2, 3, 4]);
        assert!(gen2.can_write(0, false));
    }
}

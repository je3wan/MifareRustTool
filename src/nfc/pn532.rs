//! PN532 host protocol shared by the USB ACR122U and UART PN532 transports.
//!
//! Both readers expose the same PN532 command set. The transport modules only
//! deal with framing (CCID pseudo-APDUs for ACR122U, HSU packets for UART);
//! everything above that lives here.

use super::ReaderKind;
use crate::error::{Error, Result};

pub const PN532_DEFAULT_TIMEOUT_MS: u32 = 1000;
pub const PN532_SELECT_TIMEOUT_MS: u32 = 1500;

// PN532 commands
const CMD_GET_FIRMWARE_VERSION: u8 = 0x02;
const CMD_READ_REGISTER: u8 = 0x06;
const CMD_WRITE_REGISTER: u8 = 0x08;
const CMD_SET_PARAMETERS: u8 = 0x12;
pub(crate) const CMD_SAM_CONFIGURATION: u8 = 0x14;
const CMD_RF_CONFIGURATION: u8 = 0x32;
const CMD_IN_DATA_EXCHANGE: u8 = 0x40;
const CMD_IN_COMMUNICATE_THRU: u8 = 0x42;
const CMD_IN_LIST_PASSIVE_TARGET: u8 = 0x4A;

// PN532 registers
const REG_CIU_TX_MODE: u16 = 0x6302;
const REG_CIU_RX_MODE: u16 = 0x6303;
const REG_CIU_MANUAL_RCV: u16 = 0x630D;
const REG_CIU_STATUS2: u16 = 0x6338;
const REG_CIU_CONTROL: u16 = 0x633C;
const REG_CIU_BIT_FRAMING: u16 = 0x633D;

// Register bit masks
const SYMBOL_TX_CRC_ENABLE: u8 = 0x80;
const SYMBOL_RX_CRC_ENABLE: u8 = 0x80;
const SYMBOL_PARITY_DISABLE: u8 = 0x10;
const SYMBOL_MF_CRYPTO1_ON: u8 = 0x08;
const SYMBOL_INITIATOR: u8 = 0x10;
const SYMBOL_TX_LAST_BITS: u8 = 0x07;
const SYMBOL_RX_LAST_BITS: u8 = 0x07;

// Internal parameters
const PARAM_AUTO_ATR_RES: u8 = 0x04;
const PARAM_AUTO_RATS: u8 = 0x10;

// RF configuration items
const RFCI_FIELD: u8 = 0x01;
const RFCI_RETRY_SELECT: u8 = 0x05;

/// Byte/bits transport underneath the PN532 command layer.
///
/// `send_command` transmits one PN532 command payload (starting with the
/// command code, without TFI `0xD4`). For UART this also waits for the PN532
/// ACK frame; for ACR122U the CCID bridge handles the ACK internally.
pub trait Pn532Io: Send {
    /// Bring the chip out of low-power/UART wakeup if necessary and leave it in
    /// normal SAM mode. Implementations that do not need a wakeup sequence can
    /// keep the default no-op.
    fn wakeup(&mut self) -> Result<()> {
        Ok(())
    }

    fn send_command(&mut self, cmd: &[u8], timeout_ms: u32) -> Result<()>;

    /// Returns the response payload after `D5 <cmd+1>`.
    fn receive_response(&mut self, expected_cmd: u8, timeout_ms: u32) -> Result<Vec<u8>>;

    /// Physical transport behind this link. Used for accurate connection logs
    /// (an ACR122U carries a PN532 chip, but it is still an ACR122U reader).
    fn reader_kind(&self) -> ReaderKind;

    fn close(&mut self) {}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirmwareInfo {
    pub ic: u8,
    pub major: u8,
    pub minor: u8,
    pub support: u8,
}

impl FirmwareInfo {
    pub fn chip_name(&self) -> &'static str {
        match self.ic {
            0x32 => "PN532",
            0x33 => "PN533",
            _ => "PN53x",
        }
    }

    pub fn display(&self) -> String {
        format!("{} v{}.{}", self.chip_name(), self.major, self.minor)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetInfo {
    /// ATQA bytes in RF order.
    pub atqa: [u8; 2],
    pub sak: u8,
    pub uid: Vec<u8>,
    /// ATS bytes without the leading TL length byte (libnfc layout).
    pub ats: Vec<u8>,
}

impl TargetInfo {
    #[allow(dead_code)]
    pub fn ats_with_length(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.ats.len() + 1);
        out.push(self.ats.len() as u8);
        out.extend_from_slice(&self.ats);
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitResponse {
    pub bytes: Vec<u8>,
    pub bits: usize,
}

/// High-level PN532 device.
pub struct Pn532 {
    io: Box<dyn Pn532Io>,
    easy_framing: bool,
    handle_crc: bool,
    handle_parity: bool,
    auto_iso14443_4: bool,
    params: u8,
    tx_bits: u8,
    is_pn533: bool,
    firmware: FirmwareInfo,
    target: Option<TargetInfo>,
    reader_kind: ReaderKind,
}

impl Pn532 {
    /// Initializes a freshly opened transport as a PN532 initiator.
    pub fn init(mut io: Box<dyn Pn532Io>) -> Result<Self> {
        // UART transports send the wakeup preamble and the SAMConfiguration
        // command here; USB ACR122U readers are already awake.
        io.wakeup()?;

        let reader_kind = io.reader_kind();
        let fw_response = raw_command_io(&mut *io, &[CMD_GET_FIRMWARE_VERSION], 1000)?;
        let firmware = parse_firmware(&fw_response)?;
        let is_pn533 = firmware.ic == 0x33;

        // Auto ATR_RES + Auto RATS, matching libnfc's pn53x_init().
        let _ = raw_command_io(
            &mut *io,
            &[CMD_SET_PARAMETERS, PARAM_AUTO_ATR_RES | PARAM_AUTO_RATS],
            1000,
        )?;

        let mut chip = Self {
            io,
            easy_framing: true,
            handle_crc: true,
            handle_parity: true,
            auto_iso14443_4: true,
            params: PARAM_AUTO_ATR_RES | PARAM_AUTO_RATS,
            tx_bits: 0,
            is_pn533,
            firmware,
            target: None,
            reader_kind,
        };
        chip.reset_settings()?;
        Ok(chip)
    }

    /// Creates a PN532 device around an arbitrary transport. Used by the
    /// simulator and the test-suite; the transport must already be initialized.
    #[allow(dead_code)]
    pub fn from_io(io: Box<dyn Pn532Io>) -> Self {
        let reader_kind = io.reader_kind();
        Self {
            io,
            easy_framing: true,
            handle_crc: true,
            handle_parity: true,
            auto_iso14443_4: true,
            params: PARAM_AUTO_ATR_RES | PARAM_AUTO_RATS,
            tx_bits: 0,
            is_pn533: false,
            firmware: FirmwareInfo {
                ic: 0x32,
                major: 1,
                minor: 7,
                support: 0x32,
            },
            target: None,
            reader_kind,
        }
    }

    pub fn firmware(&self) -> &FirmwareInfo {
        &self.firmware
    }

    /// Transport that owns this PN532 link (ACR122U USB, PN532 UART, ...).
    pub fn reader_kind(&self) -> ReaderKind {
        self.reader_kind
    }

    pub fn target(&self) -> Option<&TargetInfo> {
        self.target.as_ref()
    }

    pub fn close(&mut self) {
        self.io.close();
    }

    fn raw_command(&mut self, cmd: &[u8], timeout_ms: u32) -> Result<Vec<u8>> {
        raw_command_io(&mut *self.io, cmd, timeout_ms)
    }

    fn reset_settings(&mut self) -> Result<()> {
        // Force the BitFraming register back to a known state, like libnfc.
        self.write_register(REG_CIU_BIT_FRAMING, SYMBOL_TX_LAST_BITS, 0x00)?;
        self.tx_bits = 0;
        self.set_handle_crc(true)?;
        self.set_handle_parity(true)?;
        self.easy_framing = true;
        // Make sure CRYPTO1 is off; a previous session may have left it active.
        self.write_register(REG_CIU_STATUS2, SYMBOL_MF_CRYPTO1_ON, 0x00)?;
        Ok(())
    }

    /// Mirrors `MifareClassic.InitialDevice()` / libnfc's `nfc_initiator_init`:
    /// drop and re-enable the RF field (which returns any card in the field to
    /// IDLE), configure the CIU as initiator, limit passive selection retries
    /// and disable automatic ISO14443-4 switching.
    pub fn initial_device(&mut self) -> Result<()> {
        self.rf_field(false)?;
        std::thread::sleep(std::time::Duration::from_millis(5));
        self.rf_field(true)?;
        self.reset_settings()?;
        // Configure the CIU as initiator (bit 4 of CIU_Control).
        self.write_register(REG_CIU_CONTROL, SYMBOL_INITIATOR, SYMBOL_INITIATOR)?;
        // Let passive target selection try a finite number of times.
        self.rf_max_retries(0x00, 0x01, 0x02)?;
        // Do not auto-switch to ISO14443-4 after selection.
        self.set_auto_iso14443_4(false)?;
        Ok(())
    }

    fn rf_field(&mut self, enable: bool) -> Result<()> {
        self.raw_command(
            &[
                CMD_RF_CONFIGURATION,
                RFCI_FIELD,
                if enable { 0x01 } else { 0x00 },
            ],
            PN532_DEFAULT_TIMEOUT_MS,
        )?;
        Ok(())
    }

    fn rf_max_retries(&mut self, atr: u8, psl: u8, passive: u8) -> Result<()> {
        self.raw_command(
            &[CMD_RF_CONFIGURATION, RFCI_RETRY_SELECT, atr, psl, passive],
            PN532_DEFAULT_TIMEOUT_MS,
        )?;
        Ok(())
    }

    fn set_parameters(&mut self, value: u8) -> Result<()> {
        self.raw_command(&[CMD_SET_PARAMETERS, value], PN532_DEFAULT_TIMEOUT_MS)?;
        self.params = value;
        Ok(())
    }

    fn set_auto_iso14443_4(&mut self, enable: bool) -> Result<()> {
        if enable == self.auto_iso14443_4 {
            return Ok(());
        }
        let new_value = if enable {
            self.params | PARAM_AUTO_RATS
        } else {
            self.params & !PARAM_AUTO_RATS
        };
        if new_value != self.params {
            self.set_parameters(new_value)?;
        }
        self.auto_iso14443_4 = enable;
        Ok(())
    }

    pub fn set_handle_crc(&mut self, enable: bool) -> Result<()> {
        if enable == self.handle_crc {
            return Ok(());
        }
        let value = if enable { SYMBOL_TX_CRC_ENABLE } else { 0x00 };
        self.write_register(REG_CIU_TX_MODE, SYMBOL_TX_CRC_ENABLE, value)?;
        let value = if enable { SYMBOL_RX_CRC_ENABLE } else { 0x00 };
        self.write_register(REG_CIU_RX_MODE, SYMBOL_RX_CRC_ENABLE, value)?;
        self.handle_crc = enable;
        Ok(())
    }

    pub fn set_handle_parity(&mut self, enable: bool) -> Result<()> {
        if enable == self.handle_parity {
            return Ok(());
        }
        let value = if enable { 0x00 } else { SYMBOL_PARITY_DISABLE };
        self.write_register(REG_CIU_MANUAL_RCV, SYMBOL_PARITY_DISABLE, value)?;
        self.handle_parity = enable;
        Ok(())
    }

    pub fn set_easy_framing(&mut self, enable: bool) {
        self.easy_framing = enable;
    }

    fn set_tx_bits(&mut self, bits: u8) -> Result<()> {
        if bits == self.tx_bits {
            return Ok(());
        }
        self.write_register(REG_CIU_BIT_FRAMING, SYMBOL_TX_LAST_BITS, bits)?;
        self.tx_bits = bits;
        Ok(())
    }

    fn read_register(&mut self, address: u16) -> Result<u8> {
        let cmd = [
            CMD_READ_REGISTER,
            (address >> 8) as u8,
            (address & 0xFF) as u8,
        ];
        let response = self.raw_command(&cmd, PN532_DEFAULT_TIMEOUT_MS)?;
        if response.is_empty() {
            return Err(Error::Protocol("empty ReadRegister response".into()));
        }
        let index = if self.is_pn533 && response.len() >= 2 {
            1
        } else {
            0
        };
        Ok(response[index])
    }

    fn write_register_raw(&mut self, address: u16, value: u8) -> Result<()> {
        let cmd = [
            CMD_WRITE_REGISTER,
            (address >> 8) as u8,
            (address & 0xFF) as u8,
            value,
        ];
        self.raw_command(&cmd, PN532_DEFAULT_TIMEOUT_MS)?;
        Ok(())
    }

    fn write_register(&mut self, address: u16, mask: u8, value: u8) -> Result<()> {
        if mask == 0xFF {
            return self.write_register_raw(address, value);
        }
        let current = self.read_register(address)?;
        let new_value = (value & mask) | (current & !mask);
        if new_value != current {
            self.write_register_raw(address, new_value)?;
        }
        Ok(())
    }

    /// Sends a command that returns a PN532 status byte followed by card data
    /// (`InDataExchange`, `InCommunicateThru`). Handles `InDataExchange` MI
    /// chaining and maps non-zero status bytes to errors.
    fn exchange(&mut self, cmd: &[u8], timeout_ms: u32) -> Result<Vec<u8>> {
        let mut response = self.raw_command(cmd, timeout_ms)?;
        if response.is_empty() {
            return Err(Error::Protocol("empty PN532 exchange response".into()));
        }

        let mut status = response[0] & 0x3F;
        let mut mi = response[0] & 0x40 != 0;
        let mut data = response[1..].to_vec();

        if cmd[0] == CMD_IN_DATA_EXCHANGE {
            let target = cmd.get(1).copied().unwrap_or(1);
            let mut guard = 0;
            while mi {
                guard += 1;
                if guard > 32 {
                    return Err(Error::Protocol("PN532 response chaining loop".into()));
                }
                response = self.raw_command(&[CMD_IN_DATA_EXCHANGE, target], timeout_ms)?;
                if response.is_empty() {
                    return Err(Error::Protocol("empty chained PN532 response".into()));
                }
                status = response[0] & 0x3F;
                mi = response[0] & 0x40 != 0;
                data.extend_from_slice(&response[1..]);
            }
        } else if mi {
            return Err(Error::Protocol(
                "unexpected chaining bit in PN532 response".into(),
            ));
        }

        if status != 0 {
            return Err(Error::chip_status(status));
        }
        Ok(data)
    }

    /// Transceives a full-byte frame with the selected card.
    ///
    /// With easy framing enabled this uses `InDataExchange` (normal MIFARE
    /// commands such as READ/WRITE/AUTH); otherwise raw `InCommunicateThru`.
    pub fn transceive_bytes(&mut self, tx: &[u8], timeout_ms: u32) -> Result<Vec<u8>> {
        self.set_tx_bits(0)?;
        let mut cmd = Vec::with_capacity(tx.len() + 2);
        if self.easy_framing {
            cmd.push(CMD_IN_DATA_EXCHANGE);
            cmd.push(0x01); // target number
        } else {
            cmd.push(CMD_IN_COMMUNICATE_THRU);
        }
        cmd.extend_from_slice(tx);
        self.exchange(&cmd, timeout_ms)
    }

    /// Transceives a bit-oriented frame (`InCommunicateThru`), used for the
    /// 7-bit REQA and Gen1 backdoor unlock commands.
    pub fn transceive_bits(
        &mut self,
        tx: &[u8],
        tx_bits: usize,
        timeout_ms: u32,
    ) -> Result<BitResponse> {
        if tx.is_empty() || tx_bits == 0 {
            return Err(Error::InvalidArgument(
                "bit-oriented frame cannot be empty".into(),
            ));
        }
        let last_bits = (tx_bits % 8) as u8;
        self.set_tx_bits(last_bits)?;

        let mut cmd = Vec::with_capacity(tx.len() + 1);
        cmd.push(CMD_IN_COMMUNICATE_THRU);
        cmd.extend_from_slice(tx);
        let data = self.exchange(&cmd, timeout_ms)?;

        // The PN532 stores the number of valid bits in the last received byte
        // in CIU_Control[2:0]. For full bytes this is zero.
        let rx_last_bits = self.read_register(REG_CIU_CONTROL)? & SYMBOL_RX_LAST_BITS;
        let full_bytes = if rx_last_bits != 0 && !data.is_empty() {
            data.len() - 1
        } else {
            data.len()
        };
        let bits = full_bytes * 8 + rx_last_bits as usize;
        Ok(BitResponse { bytes: data, bits })
    }

    /// Sends ISO14443-A `InListPassiveTarget` for one 106 kbps Type A card.
    pub fn select_card(&mut self) -> bool {
        let response = match self.raw_command(
            &[CMD_IN_LIST_PASSIVE_TARGET, 0x01, 0x00],
            PN532_SELECT_TIMEOUT_MS,
        ) {
            Ok(r) => r,
            Err(_) => {
                self.target = None;
                return false;
            }
        };

        // Response payload (after D5 4B): NbTg, Tg, ATQA0, ATQA1, SAK, UIDLen,
        // UID..., [TL, ATS...] — matching libnfc's pn53x_decode_target_data().
        if response.len() < 7 || response[0] == 0 || response[1] == 0 {
            self.target = None;
            return false;
        }
        let atqa = [response[2], response[3]];
        let sak = response[4];
        let uid_len = response[5] as usize;
        let uid_start = 6;
        let uid_end = uid_start + uid_len;
        if uid_len == 0 || uid_len > 10 || response.len() < uid_end {
            self.target = None;
            return false;
        }
        let uid = response[uid_start..uid_end].to_vec();

        let mut ats = Vec::new();
        if response.len() > uid_end + 1 {
            let tl = response[uid_end] as usize;
            if tl > 1 && response.len() >= uid_end + tl {
                ats.extend_from_slice(&response[uid_end + 1..uid_end + tl]);
            }
        }

        self.target = Some(TargetInfo {
            atqa,
            sak,
            uid,
            ats,
        });
        true
    }

    /// Retries passive selection a bounded number of times. The original code
    /// looped forever; a finite wait keeps the GUI responsive when a card is
    /// pulled away mid-operation.
    #[allow(dead_code)]
    pub fn wait_for_card(&mut self) -> bool {
        for attempt in 0..20 {
            if self.select_card() {
                return true;
            }
            if attempt + 1 < 20 {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
        false
    }
}

fn raw_command_io(io: &mut dyn Pn532Io, cmd: &[u8], timeout_ms: u32) -> Result<Vec<u8>> {
    io.send_command(cmd, timeout_ms)?;
    io.receive_response(cmd[0], timeout_ms)
}

fn parse_firmware(response: &[u8]) -> Result<FirmwareInfo> {
    match response.len() {
        2 => Ok(FirmwareInfo {
            ic: 0x31,
            major: response[0],
            minor: response[1],
            support: 0x01 | 0x04,
        }),
        n if n >= 4 => {
            let ic = response[0];
            if ic != 0x32 && ic != 0x33 {
                return Err(Error::Protocol(format!(
                    "unsupported PN53x chip id 0x{ic:02X}"
                )));
            }
            Ok(FirmwareInfo {
                ic,
                major: response[1],
                minor: response[2],
                support: response[3],
            })
        }
        _ => Err(Error::Protocol(
            "truncated GetFirmwareVersion response".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pn532_firmware() {
        let fw = parse_firmware(&[0x32, 0x01, 0x07, 0x32]).unwrap();
        assert_eq!(fw.chip_name(), "PN532");
        assert_eq!(fw.display(), "PN532 v1.7");
        let fw = parse_firmware(&[0x31, 0x02]).unwrap();
        assert_eq!(fw.chip_name(), "PN53x");
        assert!(parse_firmware(&[0x99, 1, 2, 3]).is_err());
        assert!(parse_firmware(&[0x32]).is_err());
    }
}

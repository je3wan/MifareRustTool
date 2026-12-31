//! Cryptographic primitives used by MIFARE Classic cards and 1024-byte dumps.

/// CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF), as used by the dump
/// metadata at bytes 30..32 of sector 0.
pub fn compute_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// CRC-48 with the MIFARE dump polynomial and initial register value.
pub fn compute_crc48(data: &[u8]) -> u64 {
    const POLYNOMIAL: u64 = 0x42F0_E1EB_A9EA_3693;
    const INITIAL: u64 = 2 * 2 * 3 * 1103 * 12_868_356_821;
    const MASK48: u64 = 0x0000_FFFF_FFFF_FFFF;

    let mut crc = INITIAL;
    for &byte in data {
        crc ^= (byte as u64) << 40;
        for _ in 0..8 {
            if crc & 0x8000_0000_0000 != 0 {
                crc = (crc << 1) ^ POLYNOMIAL;
            } else {
                crc <<= 1;
            }
            crc &= MASK48;
        }
    }
    crc
}

/// Sector 0 always uses this fixed Key A for the dump key layout.
pub const SECTOR_ZERO_KEY_A: [u8; 6] = [0x4B, 0x0B, 0x20, 0x10, 0x7C, 0xCB];

/// Derives the MIFARE Classic Key A for a dump sector from the card UID.
///
/// Sector 0 uses a constant key. Sectors 1..15 use the low 48 bits of a
/// CRC-48 over `UID || sector`, emitted least-significant byte first.
pub fn calculate_key_a(sector: u8, uid: &[u8]) -> [u8; 6] {
    if sector == 0 {
        return SECTOR_ZERO_KEY_A;
    }
    if uid.len() != 4 {
        return [0u8; 6];
    }

    let mut input = [0u8; 5];
    input[..4].copy_from_slice(uid);
    input[4] = sector;
    let crc = compute_crc48(&input);

    let mut key = [0u8; 6];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = ((crc >> (i * 8)) & 0xFF) as u8;
    }
    key
}

/// ISO/IEC 14443-A CRC_A, returned in transmission order (LSB first).
pub fn iso14443a_crc(data: &[u8]) -> [u8; 2] {
    let mut w_crc: u32 = 0x6363;
    for &byte in data {
        let mut bt = byte ^ (w_crc as u8);
        bt ^= bt << 4;
        w_crc = (w_crc >> 8) ^ ((bt as u32) << 8) ^ ((bt as u32) << 3) ^ ((bt as u32) >> 4);
    }
    [(w_crc & 0xFF) as u8, ((w_crc >> 8) & 0xFF) as u8]
}

/// Appends the CRC_A of `data[..len]` in place. The vector must already have
/// room for two more bytes (or call `to_vec` style helper below).
pub fn iso14443a_crc_append(buf: &mut [u8], len: usize) -> [u8; 2] {
    let crc = iso14443a_crc(&buf[..len]);
    if buf.len() >= len + 2 {
        buf[len] = crc[0];
        buf[len + 1] = crc[1];
    }
    crc
}

pub fn hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02X}");
    }
    out
}

pub fn parse_hex(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-' && *c != '_')
        .collect();
    if !cleaned.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.as_bytes().chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc16_matches_skylanders_reference() {
        // Reference vector generated from the original C# Crypto.ComputeCRC16.
        let data: Vec<u8> = (0u8..30).collect();
        assert_eq!(compute_crc16(&data), 0x3554);
        // The CRC16 of the empty input is the initial value.
        assert_eq!(compute_crc16(&[]), 0xFFFF);
    }

    #[test]
    fn crc48_matches_original_algorithm() {
        assert_eq!(
            compute_crc48(&[0x01, 0x02, 0x03, 0x04, 0x01]),
            0xA7BD_C87C_5AE2
        );
        assert_eq!(
            compute_crc48(&[0x11, 0x22, 0x33, 0x44, 0x02]),
            0x1E8C_5271_FAE1
        );
    }

    #[test]
    fn sector_zero_key_is_constant() {
        let expected = [0x4B, 0x0B, 0x20, 0x10, 0x7C, 0xCB];
        assert_eq!(calculate_key_a(0, &[1, 2, 3, 4]), expected);
        assert_eq!(calculate_key_a(0, &[0xDE, 0xAD, 0xBE, 0xEF]), expected);
        let value: u64 = 73 * 2017 * 560_381_651;
        let bytes = value.to_be_bytes();
        assert_eq!(&bytes[2..], expected);
    }

    #[test]
    fn derived_keys_match_original_algorithm() {
        assert_eq!(
            calculate_key_a(1, &[0x01, 0x02, 0x03, 0x04]),
            [0xE2, 0x5A, 0x7C, 0xC8, 0xBD, 0xA7]
        );
        assert_eq!(
            calculate_key_a(2, &[0x01, 0x02, 0x03, 0x04]),
            [0xC4, 0x37, 0xA8, 0x9B, 0x6A, 0x64]
        );
        assert_eq!(calculate_key_a(1, &[0, 1, 2]), [0; 6]);
    }

    #[test]
    fn iso14443a_crc_vectors() {
        assert_eq!(iso14443a_crc(&[0x50, 0x00]), [0x57, 0xCD]);
        assert_eq!(iso14443a_crc(&[0xA0, 0x00]), [0x5F, 0xB1]);
        let block0 = [
            0x01, 0x23, 0x45, 0x67, 0x00, 0x08, 0x04, 0x00, 0x46, 0x59, 0x25, 0x58, 0x49, 0x10,
            0x23, 0x02,
        ];
        assert_eq!(iso14443a_crc(&block0), [0x23, 0xEB]);
        let blank = [
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x07, 0x80, 0x69, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF,
        ];
        assert_eq!(iso14443a_crc(&blank), [0x36, 0xCC]);
    }

    #[test]
    fn hex_roundtrip() {
        assert_eq!(hex_upper(&[0xDE, 0xAD, 0xBE, 0xEF]), "DEADBEEF");
        assert_eq!(parse_hex("de:ad be-ef"), Some(vec![0xDE, 0xAD, 0xBE, 0xEF]));
        assert_eq!(parse_hex("abc"), None);
    }
}

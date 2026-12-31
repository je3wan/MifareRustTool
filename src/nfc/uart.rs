//! PN532 High Speed UART (HSU) transport.
//!
//! Implements the PN532 serial framing protocol used by bare PN532 V2.0
//! breakout boards (and clones) connected through a USB-to-serial adapter:
//!
//! ```text
//! host -> chip: 00 00 FF LEN LCS D4 <cmd...> DCS 00
//! chip -> host: 00 00 FF LEN LCS D5 <rsp...> DCS 00
//! ACK frame   : 00 00 FF 00 FF 00
//! ```

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use serialport::{ClearBuffer, SerialPort};

use crate::error::{Error, Result};

use super::pn532::{Pn532Io, CMD_SAM_CONFIGURATION};

const ACK_FRAME: [u8; 6] = [0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00];
/// Two `0x55` bytes followed by fourteen `0x00` bytes, matching libnfc's
/// `pn532_wakeup_preamble`.
const WAKEUP_PREAMBLE: [u8; 16] = [
    0x55, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const TFI_HOST_TO_PN532: u8 = 0xD4;
const TFI_PN532_TO_HOST: u8 = 0xD5;
const NORMAL_FRAME_MAX_DATA: usize = 254;

/// Builds a complete PN532 frame (including preamble, checksums and postamble)
/// for a command payload starting with the command code.
pub fn build_frame(data: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(data.len() + 11);
    frame.extend_from_slice(&[0x00, 0x00, 0xFF]);

    if data.len() <= NORMAL_FRAME_MAX_DATA {
        let len = data.len() + 1;
        frame.push(len as u8);
        frame.push(0u8.wrapping_sub(len as u8));
    } else {
        frame.push(0xFF);
        frame.push(0xFF);
        let len = data.len() + 1;
        let hi = (len >> 8) as u8;
        let lo = (len & 0xFF) as u8;
        frame.push(hi);
        frame.push(lo);
        frame.push(0u8.wrapping_sub(hi.wrapping_add(lo)));
    }

    frame.push(TFI_HOST_TO_PN532);
    let mut dcs = TFI_HOST_TO_PN532;
    for &byte in data {
        frame.push(byte);
        dcs = dcs.wrapping_add(byte);
    }
    frame.push(0u8.wrapping_sub(dcs));
    frame.push(0x00);
    frame
}

/// Parses a response frame body (starting at LEN) into its payload, verifying
/// checksums and the expected command code.
fn parse_response(header: &[u8], body: &[u8], expected_cmd: u8) -> Result<Vec<u8>> {
    // `body` is everything after the 5-byte header: TFI, cmd+1, data..., DCS, 00.
    if body.len() < 4 {
        return Err(Error::Protocol("truncated PN532 response frame".into()));
    }
    if header[0] != 0x00 || header[1] != 0x00 || header[2] != 0xFF {
        return Err(Error::Protocol("PN532 response preamble mismatch".into()));
    }
    if body[0] != TFI_PN532_TO_HOST {
        return Err(Error::Protocol(format!(
            "PN532 response TFI mismatch: 0x{:02X}",
            body[0]
        )));
    }
    if body[1] != expected_cmd.wrapping_add(1) {
        return Err(Error::Protocol(format!(
            "PN532 response command mismatch: expected 0x{:02X}, got 0x{:02X}",
            expected_cmd.wrapping_add(1),
            body[1]
        )));
    }
    let data = &body[2..body.len() - 2];
    let mut dcs = TFI_PN532_TO_HOST.wrapping_add(body[1]);
    for &byte in data {
        dcs = dcs.wrapping_add(byte);
    }
    let expected_dcs = 0u8.wrapping_sub(dcs);
    if body[body.len() - 2] != expected_dcs {
        return Err(Error::Protocol("PN532 response checksum mismatch".into()));
    }
    if body[body.len() - 1] != 0x00 {
        return Err(Error::Protocol("PN532 response postamble mismatch".into()));
    }
    Ok(data.to_vec())
}

/// Decodes the LEN/LCS header bytes (after `00 00 FF`) into the expected body
/// length. Returns `Err` for error frames.
fn decode_length(header: &[u8], extended: &mut bool) -> Result<usize> {
    let len = header[3];
    let lcs = header[4];
    if len == 0x01 && lcs == 0xFF {
        return Err(Error::Transport(
            "PN532 reported an application-level error frame".into(),
        ));
    }
    if len == 0xFF && lcs == 0xFF {
        *extended = true;
        return Ok(0); // caller reads the 3 extra length bytes
    }
    if len.wrapping_add(lcs) != 0 {
        return Err(Error::Protocol(
            "PN532 frame length checksum mismatch".into(),
        ));
    }
    Ok(len as usize)
}

pub struct UartTransport {
    port: Box<dyn SerialPort>,
}

impl UartTransport {
    pub fn open(path: &str, baud: u32) -> Result<Self> {
        let port = serialport::new(path, baud)
            .data_bits(serialport::DataBits::Eight)
            .parity(serialport::Parity::None)
            .stop_bits(serialport::StopBits::One)
            .flow_control(serialport::FlowControl::None)
            .timeout(Duration::from_millis(1000))
            .open()
            .map_err(|e| Error::NoDevice(format!("cannot open PN532 serial port {path}: {e}")))?;
        Ok(Self { port })
    }

    fn read_exact_deadline(&mut self, count: usize, deadline: Instant) -> Result<Vec<u8>> {
        let mut out = vec![0u8; count];
        let mut filled = 0;
        while filled < count {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout);
            }
            let slice = remaining
                .min(Duration::from_millis(200))
                .max(Duration::from_millis(1));
            self.port.set_timeout(slice).map_err(Error::transport)?;
            match self.port.read(&mut out[filled..]) {
                Ok(0) => std::thread::sleep(Duration::from_millis(1)),
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(Error::from(e)),
            }
        }
        Ok(out)
    }

    fn write_frame(&mut self, frame: &[u8], deadline: Instant) -> Result<()> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Timeout);
        }
        self.port
            .set_timeout(
                remaining
                    .min(Duration::from_millis(1000))
                    .max(Duration::from_millis(1)),
            )
            .map_err(Error::transport)?;
        self.port.write_all(frame)?;
        self.port.flush()?;
        Ok(())
    }

    fn flush_input(&mut self) {
        let _ = self.port.clear(ClearBuffer::Input);
    }
}

impl Pn532Io for UartTransport {
    fn wakeup(&mut self) -> Result<()> {
        self.flush_input();
        // Send the wakeup preamble and give the PN532 time to leave low-power
        // mode before the first command arrives.
        self.write_frame(
            &WAKEUP_PREAMBLE,
            Instant::now() + Duration::from_millis(500),
        )?;
        std::thread::sleep(Duration::from_millis(60));
        self.flush_input();

        // Per the PN532 C106 application note, SAMConfiguration must follow the
        // wakeup sequence to put the chip in normal mode.
        self.send_command(&[CMD_SAM_CONFIGURATION, 0x01], 1000)?;
        let _ = self.receive_response(CMD_SAM_CONFIGURATION, 1000)?;
        Ok(())
    }

    fn send_command(&mut self, cmd: &[u8], timeout_ms: u32) -> Result<()> {
        self.flush_input();
        let frame = build_frame(cmd);
        let timeout = Duration::from_millis(timeout_ms.max(50) as u64);
        let deadline = Instant::now() + timeout;
        self.write_frame(&frame, deadline)?;

        let ack = self.read_exact_deadline(ACK_FRAME.len(), deadline)?;
        if ack != ACK_FRAME {
            return Err(Error::Transport(format!(
                "PN532 did not acknowledge the command (got {})",
                crate::crypto::hex_upper(&ack)
            )));
        }
        Ok(())
    }

    fn reader_kind(&self) -> super::ReaderKind {
        super::ReaderKind::Pn532Uart
    }

    fn receive_response(&mut self, expected_cmd: u8, timeout_ms: u32) -> Result<Vec<u8>> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(50) as u64);
        let header = self.read_exact_deadline(5, deadline)?;
        if header[0] != 0x00 || header[1] != 0x00 || header[2] != 0xFF {
            return Err(Error::Protocol(format!(
                "PN532 frame preamble mismatch: {}",
                crate::crypto::hex_upper(&header)
            )));
        }

        let mut extended = false;
        let len = decode_length(&header, &mut extended)?;
        let frame_len = if extended {
            // Extended frame: LENm LENl LCS follow the first five bytes.
            let ext = self.read_exact_deadline(3, deadline)?;
            if ext[0].wrapping_add(ext[1]).wrapping_add(ext[2]) != 0 {
                return Err(Error::Protocol(
                    "PN532 extended frame length checksum mismatch".into(),
                ));
            }
            ((ext[0] as usize) << 8) | ext[1] as usize
        } else {
            len
        };
        if frame_len < 2 {
            return Err(Error::Protocol("PN532 frame too short".into()));
        }

        // LEN counts TFI + CC+1 + response data. DCS and the postamble follow,
        // so the body after the header is LEN + 2 bytes long.
        let body = self.read_exact_deadline(frame_len + 2, deadline)?;
        parse_response(&header, &body, expected_cmd)
    }

    fn close(&mut self) {
        self.flush_input();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_standard_command_frame() {
        let frame = build_frame(&[0x02]);
        assert_eq!(
            frame,
            vec![0x00, 0x00, 0xFF, 0x02, 0xFE, 0xD4, 0x02, 0x2A, 0x00]
        );

        let frame = build_frame(&[0x4A, 0x01, 0x00]);
        // LEN = 4, LCS = 0xFC, DCS = -(0xD4 + 0x4A + 0x01) = 0xE1
        assert_eq!(
            frame,
            vec![0x00, 0x00, 0xFF, 0x04, 0xFC, 0xD4, 0x4A, 0x01, 0x00, 0xE1, 0x00]
        );
    }

    #[test]
    fn builds_extended_command_frame() {
        let data = vec![0x42; 260];
        let frame = build_frame(&data);
        assert_eq!(&frame[0..3], &[0x00, 0x00, 0xFF]);
        assert_eq!(&frame[3..5], &[0xFF, 0xFF]);
        let len = 261u16;
        assert_eq!(&frame[5..7], &[(len >> 8) as u8, (len & 0xFF) as u8]);
        assert_eq!(
            frame[7],
            0u8.wrapping_sub((len >> 8) as u8 + (len & 0xFF) as u8)
        );
        assert_eq!(frame[8], 0xD4);
        assert_eq!(frame.len(), data.len() + 11);
        assert_eq!(*frame.last().unwrap(), 0x00);
    }

    #[test]
    fn parses_response_payload() {
        // Response to GetFirmwareVersion: D5 03 32 01 07 32 DCS 00
        let payload = [0x32, 0x01, 0x07, 0x32];
        let mut body = vec![0xD5, 0x03];
        body.extend_from_slice(&payload);
        let mut sum = 0xD5u8.wrapping_add(0x03);
        for b in payload {
            sum = sum.wrapping_add(b);
        }
        body.push(0u8.wrapping_sub(sum));
        body.push(0x00);
        let header = [0x00, 0x00, 0xFF, 0x06, 0xFA];
        assert_eq!(parse_response(&header, &body, 0x02).unwrap(), payload);

        // Wrong command code is rejected.
        assert!(parse_response(&header, &body, 0x03).is_err());
        // Corrupted checksum is rejected.
        let mut bad = body.clone();
        let checksum_index = bad.len() - 2;
        bad[checksum_index] ^= 0xFF;
        assert!(parse_response(&header, &bad, 0x02).is_err());
    }

    #[test]
    fn detects_error_frame() {
        let mut extended = false;
        assert!(decode_length(&[0, 0, 0xFF, 0x01, 0xFF], &mut extended).is_err());
        assert!(decode_length(&[0, 0, 0xFF, 0xFF, 0xFF], &mut extended).is_ok());
        assert!(extended);
        assert_eq!(
            decode_length(&[0, 0, 0xFF, 0x04, 0xFC], &mut extended).unwrap(),
            4
        );
        assert!(decode_length(&[0, 0, 0xFF, 0x04, 0xFB], &mut extended).is_err());
    }
}

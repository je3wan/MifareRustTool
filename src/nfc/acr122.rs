//! ACS ACR122U USB transport.
//!
//! The ACR122U is a USB CCID smart-card reader with a PN532 behind it. PN532
//! commands are tunnelled through CCID `PC_to_RDR_XfrBlock` messages carrying
//! the ACR122 pseudo-APDU `FF 00 00 00 Lc D4 ...`.
//!
//! This is a direct libusb (`rusb`) implementation: no PC/SC daemon and no
//! libnfc required. Discovery walks every USB bus, so readers behind hubs and
//! docking stations are found exactly like directly attached ones; transient
//! hub/port-settle failures, CCID slot-change notifications and power-on
//! responses are handled explicitly.

use std::thread;
use std::time::{Duration, Instant};

use rusb::{Context, Device, DeviceHandle, Direction, TransferType, UsbContext};

use crate::error::{Error, Result};

use super::pn532::Pn532Io;
use super::{ReaderInfo, ReaderKind};

/// USB identifiers of the readers supported by the original ACR122 driver.
pub const SUPPORTED_DEVICES: &[(u16, u16, &str)] = &[
    (0x072F, 0x2200, "ACS ACR122U"),
    (0x072F, 0x90CC, "Touchatag (ACR122)"),
    (0x072F, 0x2214, "ACS ACR1222"),
];

const PC_TO_RDR_ICCPOWERON: u8 = 0x62;
const PC_TO_RDR_XFRBLOCK: u8 = 0x6F;

const RDR_TO_PC_NOTIFYSLOTCHANGE: u8 = 0x50;
const RDR_TO_PC_DATABLOCK: u8 = 0x80;
const RDR_TO_PC_SLOTSTATUS: u8 = 0x81;
const RDR_TO_PC_PARAMETERS: u8 = 0x82;
const RDR_TO_PC_ESCAPE: u8 = 0x83;
const RDR_TO_PC_RDR2PC: u8 = 0x84;

const CCID_ICC_MUTE: u8 = 0xFE;

const SW1_MORE_DATA: u8 = 0x61;
const SW1_WARNING: u8 = 0x63;
const SW2_NV_CHANGED: u8 = 0x00;
const SW2_APP_ERROR: u8 = 0x7F;
const APDU_GET_RESPONSE: u8 = 0xC0;

const CCID_TIMEOUT_MS: u64 = 2000;

fn is_supported(vid: u16, pid: u16) -> Option<&'static str> {
    SUPPORTED_DEVICES
        .iter()
        .find(|(v, p, _)| *v == vid && *p == pid)
        .map(|(_, _, name)| *name)
}

fn device_name(device: &Device<Context>, desc: &rusb::DeviceDescriptor, fallback: &str) -> String {
    // Reading the product string is purely cosmetic; never let it block or
    // fail discovery (the device may still be settling on a hub).
    if let Ok(handle) = device.open() {
        if let Ok(languages) = handle.read_languages(Duration::from_millis(200)) {
            if let Some(language) = languages.first() {
                if let Ok(product) =
                    handle.read_product_string(*language, desc, Duration::from_millis(200))
                {
                    if !product.trim().is_empty() {
                        return product;
                    }
                }
            }
        }
    }
    fallback.to_string()
}

fn describe_device(device: &Device<Context>) -> Option<ReaderInfo> {
    let desc = device.device_descriptor().ok()?;
    let name = is_supported(desc.vendor_id(), desc.product_id())?;
    let bus = device.bus_number();
    let addr = device.address();
    let display = device_name(device, &desc, name);
    Some(ReaderInfo {
        connection: format!("acr122:usb:{bus}:{addr}"),
        kind: ReaderKind::Acr122Usb,
        name: display,
        detail: format!(
            "USB {:04X}:{:04X} - bus {} addr {}",
            desc.vendor_id(),
            desc.product_id(),
            bus,
            addr
        ),
        short: format!("ACR122U - bus {bus} addr {addr}"),
    })
}

/// Lists all supported USB readers currently attached, on every bus and
/// behind any number of hubs.
pub fn list_devices() -> Vec<ReaderInfo> {
    let mut found = Vec::new();
    let Ok(context) = Context::new() else {
        return found;
    };
    let Ok(devices) = context.devices() else {
        return found;
    };
    for device in devices.iter() {
        if let Some(info) = describe_device(&device) {
            found.push(info);
        }
    }
    found
}

/// Parses the part after `acr122` (or `acr122:`) and returns the selected USB
/// device.
///
/// Accepted forms:
/// - `acr122` / `acr122:0` / `acr122:N` — N-th supported device
/// - `acr122:usb:BUS:ADDR` — exact USB bus/address
/// - `acr122:VID:PID` — first device with this hexadecimal VID/PID
fn select_device(spec: &str) -> Result<(Device<Context>, &'static str)> {
    let context = Context::new()?;
    let devices = context.devices()?;
    let mut candidates: Vec<(Device<Context>, &'static str)> = Vec::new();
    for device in devices.iter() {
        let Ok(desc) = device.device_descriptor() else {
            continue;
        };
        if let Some(name) = is_supported(desc.vendor_id(), desc.product_id()) {
            candidates.push((device, name));
        }
    }
    if candidates.is_empty() {
        return Err(Error::NoDevice(
            "No ACR122U-compatible USB reader found. Check the connection and udev permissions."
                .into(),
        ));
    }

    let spec = spec.trim();
    if spec.is_empty() {
        return Ok(candidates.swap_remove(0));
    }

    if let Some(rest) = spec.strip_prefix("usb:") {
        let mut parts = rest.split(':');
        let bus = parts
            .next()
            .and_then(|s| s.parse::<u8>().ok())
            .ok_or_else(|| Error::InvalidArgument(format!("invalid USB selector '{spec}'")))?;
        let addr = parts
            .next()
            .and_then(|s| s.parse::<u8>().ok())
            .ok_or_else(|| Error::InvalidArgument(format!("invalid USB selector '{spec}'")))?;
        return candidates
            .into_iter()
            .find(|(d, _)| d.bus_number() == bus && d.address() == addr)
            .ok_or_else(|| {
                Error::NoDevice(format!("no supported USB reader at bus {bus} addr {addr}"))
            });
    }

    if let Some((vid, pid)) = spec.split_once(':') {
        if let (Ok(vid), Ok(pid)) = (u16::from_str_radix(vid, 16), u16::from_str_radix(pid, 16)) {
            return candidates
                .into_iter()
                .find(|(d, _)| {
                    d.device_descriptor()
                        .map(|desc| desc.vendor_id() == vid && desc.product_id() == pid)
                        .unwrap_or(false)
                })
                .ok_or_else(|| {
                    Error::NoDevice(format!(
                        "no supported USB reader with ID {vid:04X}:{pid:04X}"
                    ))
                });
        }
    }

    let index: usize = spec
        .parse()
        .map_err(|_| Error::InvalidArgument(format!("invalid ACR122U selector '{spec}'")))?;
    if index >= candidates.len() {
        return Err(Error::NoDevice(format!(
            "ACR122U index {index} out of range ({} reader(s) found)",
            candidates.len()
        )));
    }
    Ok(candidates.swap_remove(index))
}

struct Endpoints {
    ep_in: u8,
    ep_out: u8,
    max_packet: usize,
}

fn find_endpoints(device: &Device<Context>) -> Result<Endpoints> {
    let config = device
        .active_config_descriptor()
        .or_else(|_| device.config_descriptor(0))
        .map_err(|e| Error::Transport(format!("cannot read USB configuration: {e}")))?;
    let mut ep_in = None;
    let mut ep_out = None;
    let mut max_packet = 64usize;

    for interface in config.interfaces() {
        if interface.number() != 0 {
            continue;
        }
        for setting in interface.descriptors() {
            for endpoint in setting.endpoint_descriptors() {
                if endpoint.transfer_type() != TransferType::Bulk {
                    continue;
                }
                match endpoint.direction() {
                    Direction::In => {
                        ep_in = Some(endpoint.address());
                        max_packet = endpoint.max_packet_size() as usize;
                    }
                    Direction::Out => ep_out = Some(endpoint.address()),
                }
            }
        }
    }

    match (ep_in, ep_out) {
        (Some(ep_in), Some(ep_out)) => Ok(Endpoints {
            ep_in,
            ep_out,
            max_packet,
        }),
        _ => Err(Error::NoDevice(
            "The USB reader does not expose bulk IN/OUT endpoints".into(),
        )),
    }
}

fn is_retryable(err: &Error) -> bool {
    match err {
        Error::Transport(_) | Error::Timeout | Error::Protocol(_) => true,
        Error::NoDevice(msg) => msg.starts_with("cannot claim") || msg.starts_with("cannot open"),
        _ => false,
    }
}

/// Why direct libusb access did not succeed.
enum OpenFailure {
    /// The interface is owned by another driver (typically the system PC/SC
    /// stack) or the process lacks permission. PC/SC may still reach the
    /// reader without elevated privileges.
    PcscFallback(Error),
    /// A transport/hardware failure that PC/SC cannot fix.
    Other(Error),
}

/// Opens an ACR122U and returns the low-level transport. The caller is expected
/// to wrap it with `Pn532::init`.
///
/// Retail hubs and docking stations often take a moment to settle after the
/// reader is plugged in, so transport-level failures during open/claim/power
/// on are retried a few times with a fresh device lookup.
///
/// If the USB interface is already claimed by the system PC/SC stack (or
/// direct access is denied), Linux and macOS fall back to the PC/SC transport
/// in `super::pcsc`, which talks to the same reader through the running PC/SC
/// service/framework. That avoids stopping `pcscd` with root privileges on
/// Linux, or disabling macOS security/CCID drivers, and keeps the tool working
/// out of the box on systems where PC/SC owns the reader.
pub fn open(spec: &str) -> Result<Box<dyn Pn532Io>> {
    match open_direct(spec) {
        Ok(transport) => Ok(Box::new(transport)),
        Err(OpenFailure::Other(err)) => Err(err),
        Err(OpenFailure::PcscFallback(direct_err)) => open_pcsc_fallback(spec, direct_err),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_pcsc_fallback(spec: &str, direct_err: Error) -> Result<Box<dyn Pn532Io>> {
    match super::pcsc::PcscAcr122::open(spec) {
        Ok(transport) => Ok(Box::new(transport)),
        Err(pcsc_err) => Err(Error::NoDevice(format!(
            "{direct_err}; PC/SC fallback failed: {pcsc_err}"
        ))),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn open_pcsc_fallback(_spec: &str, direct_err: Error) -> Result<Box<dyn Pn532Io>> {
    Err(direct_err)
}

fn open_direct(spec: &str) -> std::result::Result<Acr122Usb, OpenFailure> {
    let mut last_err: Option<Error> = None;
    for attempt in 0..3 {
        match open_once(spec) {
            Ok(transport) => return Ok(transport),
            Err(OpenFailure::PcscFallback(err)) => return Err(OpenFailure::PcscFallback(err)),
            Err(OpenFailure::Other(err)) => {
                if !is_retryable(&err) {
                    return Err(OpenFailure::Other(err));
                }
                last_err = Some(err);
                if attempt < 2 {
                    thread::sleep(Duration::from_millis(200));
                }
            }
        }
    }
    Err(OpenFailure::Other(last_err.unwrap_or_else(|| {
        Error::NoDevice("cannot open the ACR122U".into())
    })))
}

fn is_interface_owner_error(err: &rusb::Error) -> bool {
    matches!(err, rusb::Error::Busy | rusb::Error::Access)
}

fn open_once(spec: &str) -> std::result::Result<Acr122Usb, OpenFailure> {
    let (device, _name) = select_device(spec).map_err(OpenFailure::Other)?;
    let endpoints = find_endpoints(&device).map_err(OpenFailure::Other)?;

    let handle = device.open().map_err(|e| {
        let err = Error::NoDevice(format!(
            "cannot open the USB reader: {e} (check system permissions)"
        ));
        if is_interface_owner_error(&e) {
            OpenFailure::PcscFallback(err)
        } else {
            OpenFailure::Other(err)
        }
    })?;
    // Best effort: detach any kernel driver (e.g. pn533_usb or cdc_acm) that
    // grabbed the CCID interface.
    let _ = handle.set_auto_detach_kernel_driver(true);
    if handle.kernel_driver_active(0).unwrap_or(false) {
        let _ = handle.detach_kernel_driver(0);
    }
    let mut claimed = false;
    let mut claim_error = None;
    for attempt in 0..3 {
        match handle.claim_interface(0) {
            Ok(()) => {
                claimed = true;
                break;
            }
            Err(err) => {
                if is_interface_owner_error(&err) {
                    return Err(OpenFailure::PcscFallback(Error::NoDevice(format!(
                        "cannot claim the reader's USB interface: {err} (held by the system PC/SC stack or another driver, or missing permissions)"
                    ))));
                }
                claim_error = Some(err);
                if attempt == 0 {
                    let _ = handle.set_active_configuration(1);
                }
                if attempt < 2 {
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }
    if !claimed {
        return Err(OpenFailure::Other(Error::NoDevice(format!(
            "cannot claim the reader's USB interface: {} (check permissions or close any program using the reader)",
            claim_error
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".into())
        ))));
    }
    // Clear any stale halt/stall condition left by a previous process or a
    // hub reset.
    let _ = handle.clear_halt(endpoints.ep_in);
    let _ = handle.clear_halt(endpoints.ep_out);

    let mut transport = Acr122Usb {
        handle,
        ep_in: endpoints.ep_in,
        ep_out: endpoints.ep_out,
        max_packet: endpoints.max_packet.max(1),
        seq: 0,
    };
    transport.initialize().map_err(OpenFailure::Other)?;
    Ok(transport)
}

pub struct Acr122Usb {
    handle: DeviceHandle<Context>,
    ep_in: u8,
    ep_out: u8,
    max_packet: usize,
    /// CCID command sequence number (`bSeq`), incremented per command. Some
    /// ACR122U firmware revisions behind hubs are stricter about this than
    /// the root-port case.
    seq: u8,
}

impl Acr122Usb {
    fn next_seq(&mut self) -> u8 {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        seq
    }

    fn write_raw(&self, data: &[u8], timeout_ms: u32) -> Result<()> {
        let timeout = Duration::from_millis(timeout_ms.max(1) as u64);
        let written = self.handle.write_bulk(self.ep_out, data, timeout)?;
        if written != data.len() {
            return Err(Error::Transport(format!(
                "short USB write ({written}/{} bytes)",
                data.len()
            )));
        }
        // libusb quirk: if a transfer is an exact multiple of the endpoint
        // packet size, a zero-length packet is needed to terminate it.
        if !data.is_empty() && data.len().is_multiple_of(self.max_packet) {
            let _ = self.handle.write_bulk(self.ep_out, &[], timeout);
        }
        Ok(())
    }

    fn read_raw(&self, timeout: Duration) -> Result<Vec<u8>> {
        let mut buf = [0u8; 512];
        let n = self.handle.read_bulk(self.ep_in, &mut buf, timeout)?;
        Ok(buf[..n].to_vec())
    }

    /// Discards stale bulk-IN packets left over from a timed-out command.
    fn drain_input(&self) {
        for _ in 0..16 {
            match self.read_raw(Duration::from_millis(1)) {
                Ok(_) => continue,
                Err(_) => break,
            }
        }
    }

    /// Sends a CCID `PC_to_RDR_XfrBlock` carrying the pseudo-APDU
    /// `FF 00 ins p1 p2 bLen [data]` (or `... le` when there is no data).
    fn send_apdu(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8], le: u8) -> Result<()> {
        let mut apdu = Vec::with_capacity(5 + data.len());
        apdu.extend_from_slice(&[0xFF, 0x00, ins, p1, p2]);
        if data.is_empty() {
            apdu.push(le);
        } else {
            apdu.push(data.len() as u8);
            apdu.extend_from_slice(data);
        }

        let seq = self.next_seq();
        let mut frame = Vec::with_capacity(10 + apdu.len());
        frame.push(PC_TO_RDR_XFRBLOCK);
        frame.extend_from_slice(&(apdu.len() as u32).to_le_bytes());
        frame.push(0x00); // bSlot
        frame.push(seq); // bSeq
        frame.extend_from_slice(&[0x00, 0x00, 0x00]); // bBwi / wLevelParameter
        frame.extend_from_slice(&apdu);
        self.write_raw(&frame, 1000)
    }

    /// ACR122U bring-up, mirroring libnfc's `acr122_usb_init`:
    /// power on the ICC, then set the PICC operating parameters.
    fn initialize(&mut self) -> Result<()> {
        // PC_to_RDR_IccPowerOn: bSlot=0, bSeq, bPowerSelect=1 (5V), RFU.
        let seq = self.next_seq();
        let power_on = [
            PC_TO_RDR_ICCPOWERON,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            seq,
            0x01,
            0x00,
            0x00,
        ];
        self.write_raw(&power_on, CCID_TIMEOUT_MS as u32)?;
        // The answer can be a SlotStatus, a DataBlock (ATR) or a slot-change
        // notification. Drain one packet; leftovers are cleared before the
        // first TAMA command anyway.
        let _ = self.read_raw(Duration::from_millis(800));

        // Pseudo-APDU: FF 00 51 00 00 00 — PICC operating parameters.
        self.send_apdu(0x51, 0x00, 0x00, &[], 0x00)?;
        let _ = self.read_raw(Duration::from_millis(800));
        Ok(())
    }

    fn send_tama_frame(&mut self, payload: &[u8]) -> Result<()> {
        // payload = D4 <cmd...>; TAMA frame is FF 00 00 00 Lc <payload>.
        let apdu_len = 5 + payload.len();
        let seq = self.next_seq();
        let mut frame = Vec::with_capacity(10 + apdu_len);
        frame.push(PC_TO_RDR_XFRBLOCK);
        frame.extend_from_slice(&(apdu_len as u32).to_le_bytes());
        frame.push(0x00); // bSlot
        frame.push(seq); // bSeq
        frame.extend_from_slice(&[0x00, 0x00, 0x00]);
        frame.extend_from_slice(&[0xFF, 0x00, 0x00, 0x00, payload.len() as u8]);
        frame.extend_from_slice(payload);
        self.write_raw(&frame, 1000)
    }

    /// Reads CCID packets until a `RDR_to_PC_DataBlock` arrives, transparently
    /// skipping slot-change and slot-status notifications that hubs or card
    /// movements can inject between command and response.
    fn read_data_block(&self, timeout: Duration) -> Result<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout);
            }
            let packet = self.read_raw(remaining.min(Duration::from_millis(1000)))?;
            if packet.is_empty() {
                continue;
            }
            match packet[0] {
                RDR_TO_PC_NOTIFYSLOTCHANGE
                | RDR_TO_PC_SLOTSTATUS
                | RDR_TO_PC_PARAMETERS
                | RDR_TO_PC_ESCAPE
                | RDR_TO_PC_RDR2PC => continue,
                RDR_TO_PC_DATABLOCK => {}
                other => {
                    return Err(Error::Protocol(format!(
                        "unexpected CCID message type 0x{other:02X}"
                    )));
                }
            }
            if packet.len() < 10 {
                return Err(Error::Protocol(format!(
                    "invalid RDR_to_PC_DataBlock frame ({} bytes)",
                    packet.len()
                )));
            }
            let dw_length =
                u32::from_le_bytes([packet[1], packet[2], packet[3], packet[4]]) as usize;
            let error = packet[8];
            if error == CCID_ICC_MUTE {
                // ICC_MUTE: the reader timed out waiting for the PN532.
                return Err(Error::Timeout);
            }
            // Standard CCID errors live in 0xE0..=0xEF. Some ACR122U firmware
            // revisions (notably behind hubs) return 0x80/0x81 in this byte on
            // perfectly successful exchanges, so only the standard error range
            // is treated as a failure.
            if (0xE0..=0xEF).contains(&error) {
                return Err(Error::Transport(format!(
                    "ACR122U CCID error 0x{error:02X}"
                )));
            }
            let available = packet.len() - 10;
            if dw_length > available {
                return Err(Error::Protocol(format!(
                    "truncated ACR122 response (CCID length {dw_length}, only {available} bytes received)"
                )));
            }
            return Ok(packet[10..10 + dw_length].to_vec());
        }
    }
}

impl Pn532Io for Acr122Usb {
    fn send_command(&mut self, cmd: &[u8], _timeout_ms: u32) -> Result<()> {
        self.drain_input();
        let mut payload = Vec::with_capacity(cmd.len() + 1);
        payload.push(0xD4);
        payload.extend_from_slice(cmd);
        self.send_tama_frame(&payload)
    }

    fn reader_kind(&self) -> ReaderKind {
        ReaderKind::Acr122Usb
    }

    fn receive_response(&mut self, expected_cmd: u8, timeout_ms: u32) -> Result<Vec<u8>> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(100) as u64);
        let mut body = Vec::new();

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout);
            }
            let payload = match self.read_data_block(remaining) {
                Ok(payload) => payload,
                Err(Error::Timeout) if Instant::now() < deadline => continue,
                Err(e) => return Err(e),
            };
            if payload.len() < 2 {
                return Err(Error::Protocol(format!(
                    "truncated ACR122 APDU response ({} bytes)",
                    payload.len()
                )));
            }

            let sw1 = payload[payload.len() - 2];
            let sw2 = payload[payload.len() - 1];
            body.extend_from_slice(&payload[..payload.len() - 2]);

            if sw1 == SW1_MORE_DATA {
                // More data available: issue GetResponse with Le = SW2.
                self.send_apdu(APDU_GET_RESPONSE, 0x00, 0x00, &[], sw2)?;
                continue;
            }
            if sw1 == SW1_WARNING && sw2 == SW2_NV_CHANGED {
                return Err(Error::Protocol(
                    "PN532 reported that it did not reply (SW 63 00)".into(),
                ));
            }
            if sw1 == SW1_WARNING && sw2 == SW2_APP_ERROR {
                return Err(Error::Protocol(
                    "PN532 reported an application-level error (SW 63 7F)".into(),
                ));
            }
            if sw1 != 0x90 || sw2 != 0x00 {
                return Err(Error::Protocol(format!(
                    "unexpected ACR122 status word {sw1:02X} {sw2:02X}"
                )));
            }
            break;
        }

        if body.len() < 2 {
            return Err(Error::Protocol(format!(
                "truncated PN532 response ({} bytes)",
                body.len()
            )));
        }
        if body[0] != 0xD5 {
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
        Ok(body[2..].to_vec())
    }

    fn close(&mut self) {
        let _ = self.handle.release_interface(0);
    }
}

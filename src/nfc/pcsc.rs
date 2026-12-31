//! Linux PC/SC fallback transport for the ACR122U.
//!
//! On most desktop Linux systems `pcscd` runs in the background and claims
//! every supported smart-card reader through libusb, including the ACR122U.
//! Only one process can claim the USB interface, so a direct libusb transport
//! gets `Resource busy` while `pcscd` is running. Stopping `pcscd` requires
//! root privileges (and temporarily breaks PC/SC for every other reader).
//!
//! Instead this module talks to the same reader through `pcscd` using
//! `libpcsclite`, loaded at runtime with `dlopen` (so libpcsclite is not a
//! build dependency and its absence is handled gracefully). The ACR122U
//! accepts the same `FF 00 00 00 Lc D4 ...` PN532 pseudo-APDUs through
//! `SCardTransmit`, which lets the rest of the protocol stack stay unchanged.
//!
//! The transport is selected automatically by [`super::acr122::open`] when
//! direct USB access fails because the interface is busy or the user lacks
//! permission. No root privileges, init-system scripts or service restarts
//! are involved.

use std::ffi::{c_long, c_ulong, c_void, CString};
use std::ptr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::error::{Error, Result};

use super::pn532::Pn532Io;
use super::ReaderKind;

const SCARD_S_SUCCESS: c_long = 0;
const SCARD_SCOPE_SYSTEM: c_ulong = 2;
const SCARD_SHARE_DIRECT: c_ulong = 3;
const SCARD_LEAVE_CARD: c_ulong = 0;
const SCARD_PROTOCOL_UNDEFINED: c_ulong = 0;

const SCARD_E_INSUFFICIENT_BUFFER: u32 = 0x8010_0008;
const SCARD_E_UNKNOWN_READER: u32 = 0x8010_0009;
const SCARD_E_SHARING_VIOLATION: u32 = 0x8010_000B;
const SCARD_E_NO_SMARTCARD: u32 = 0x8010_000C;
const SCARD_E_PROTO_MISMATCH: u32 = 0x8010_000F;
const SCARD_E_NOT_TRANSACTED: u32 = 0x8010_0016;
const SCARD_E_READER_UNAVAILABLE: u32 = 0x8010_0017;
const SCARD_E_NO_SERVICE: u32 = 0x8010_001D;
const SCARD_E_NO_READERS_AVAILABLE: u32 = 0x8010_002E;
const SCARD_W_REMOVED_CARD: u32 = 0x8010_0069;
const SCARD_W_RESET_CARD: u32 = 0x8010_0068;

const SW1_MORE_DATA: u8 = 0x61;
const SW1_WARNING: u8 = 0x63;
const SW2_NV_CHANGED: u8 = 0x00;
const SW2_APP_ERROR: u8 = 0x7F;

/// `SCARD_IO_REQUEST` from the PC/SC API.
#[repr(C)]
struct ScardIoRequest {
    protocol: c_ulong,
    pci_length: c_ulong,
}

type EstablishContextFn = unsafe extern "C" fn(
    scope: c_ulong,
    reserved1: *const c_void,
    reserved2: *const c_void,
    context: *mut c_long,
) -> c_long;
type ReleaseContextFn = unsafe extern "C" fn(context: c_long) -> c_long;
type ListReadersFn = unsafe extern "C" fn(
    context: c_long,
    groups: *const u8,
    readers: *mut u8,
    readers_len: *mut c_ulong,
) -> c_long;
type ConnectFn = unsafe extern "C" fn(
    context: c_long,
    reader: *const u8,
    share_mode: c_ulong,
    preferred_protocols: c_ulong,
    card: *mut c_long,
    active_protocol: *mut c_ulong,
) -> c_long;
type DisconnectFn = unsafe extern "C" fn(card: c_long, disposition: c_ulong) -> c_long;
type TransmitFn = unsafe extern "C" fn(
    card: c_long,
    send_pci: *const ScardIoRequest,
    send_buffer: *const u8,
    send_length: c_ulong,
    recv_pci: *mut ScardIoRequest,
    recv_buffer: *mut u8,
    recv_length: *mut c_ulong,
) -> c_long;

struct PcscApi {
    // Kept open for the lifetime of the process; function pointers below
    // remain valid as long as the library stays loaded.
    _handle: *mut c_void,
    establish_context: EstablishContextFn,
    release_context: ReleaseContextFn,
    list_readers: ListReadersFn,
    connect: ConnectFn,
    disconnect: DisconnectFn,
    transmit: TransmitFn,
}

// The library handle is immutable after initialization and all function
// pointers are thread-safe PC/SC entry points.
unsafe impl Send for PcscApi {}
unsafe impl Sync for PcscApi {}

fn load_api() -> Option<PcscApi> {
    let names: &[&[u8]] = &[
        b"libpcsclite.so.1\0",
        b"libpcsclite.so\0",
        b"libpcsclite_real.so.1\0",
    ];
    for name in names {
        // SAFETY: `name` is a valid NUL-terminated C string.
        let handle =
            unsafe { libc::dlopen(name.as_ptr().cast(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            continue;
        }
        // SAFETY: the symbols are looked up in the just-opened library and
        // have the exact C signatures declared above.
        unsafe {
            let Some(establish_context) = symbol(handle, b"SCardEstablishContext\0") else {
                libc::dlclose(handle);
                continue;
            };
            let Some(release_context) = symbol(handle, b"SCardReleaseContext\0") else {
                libc::dlclose(handle);
                continue;
            };
            let Some(list_readers) = symbol(handle, b"SCardListReaders\0") else {
                libc::dlclose(handle);
                continue;
            };
            let Some(connect) = symbol(handle, b"SCardConnect\0") else {
                libc::dlclose(handle);
                continue;
            };
            let Some(disconnect) = symbol(handle, b"SCardDisconnect\0") else {
                libc::dlclose(handle);
                continue;
            };
            let Some(transmit) = symbol(handle, b"SCardTransmit\0") else {
                libc::dlclose(handle);
                continue;
            };
            return Some(PcscApi {
                _handle: handle,
                establish_context,
                release_context,
                list_readers,
                connect,
                disconnect,
                transmit,
            });
        }
    }
    None
}

unsafe fn symbol<T: Copy>(handle: *mut c_void, name: &[u8]) -> Option<T> {
    let ptr = libc::dlsym(handle, name.as_ptr().cast());
    if ptr.is_null() {
        return None;
    }
    Some(std::mem::transmute_copy::<*mut c_void, T>(&ptr))
}

fn api() -> Option<&'static PcscApi> {
    static API: OnceLock<Option<PcscApi>> = OnceLock::new();
    API.get_or_init(load_api).as_ref()
}

fn code(rc: c_long) -> u32 {
    rc as u32
}

fn code_description(code: u32) -> &'static str {
    match code {
        SCARD_E_INSUFFICIENT_BUFFER => "buffer too small",
        SCARD_E_UNKNOWN_READER => "unknown reader",
        SCARD_E_SHARING_VIOLATION => "reader is in use exclusively",
        SCARD_E_NO_SMARTCARD => "no card present",
        SCARD_E_PROTO_MISMATCH => "protocol mismatch",
        SCARD_E_NOT_TRANSACTED => "transaction failed",
        SCARD_E_READER_UNAVAILABLE => "reader unavailable",
        SCARD_E_NO_SERVICE => "PC/SC service (pcscd) is not running",
        SCARD_E_NO_READERS_AVAILABLE => "no PC/SC readers available",
        SCARD_W_REMOVED_CARD => "card was removed",
        SCARD_W_RESET_CARD => "card was reset",
        _ => "PC/SC error",
    }
}

fn pcsc_error(operation: &str, rc: c_long) -> Error {
    let code = code(rc);
    Error::Transport(format!(
        "{operation} failed (0x{code:08X}: {})",
        code_description(code)
    ))
}

fn list_pcsc_readers(api: &PcscApi, context: c_long) -> Result<Vec<String>> {
    let mut len: c_ulong = 0;
    // SAFETY: null buffers with a valid length pointer are the documented
    // way to query the multi-string size.
    let rc = unsafe {
        (api.list_readers)(
            context,
            ptr::null(),
            ptr::null_mut(),
            &mut len as *mut c_ulong,
        )
    };
    if rc != SCARD_S_SUCCESS && code(rc) != SCARD_E_INSUFFICIENT_BUFFER {
        return Err(pcsc_error("SCardListReaders", rc));
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; len as usize];
    let rc = unsafe {
        (api.list_readers)(
            context,
            ptr::null(),
            buf.as_mut_ptr(),
            &mut len as *mut c_ulong,
        )
    };
    if rc != SCARD_S_SUCCESS {
        return Err(pcsc_error("SCardListReaders", rc));
    }
    buf.truncate(len as usize);
    Ok(parse_reader_names(&buf))
}

/// Splits the PC/SC multi-string reader list and keeps the ACR122U family.
fn parse_reader_names(buf: &[u8]) -> Vec<String> {
    let mut readers = Vec::new();
    for raw in buf.split(|b| *b == 0) {
        if raw.is_empty() {
            continue;
        }
        let name = String::from_utf8_lossy(raw).trim().to_string();
        let lower = name.to_ascii_lowercase();
        if lower.contains("acr122") || lower.contains("touchatag") {
            readers.push(name);
        }
    }
    readers
}

fn select_reader(api: &PcscApi, context: c_long, spec: &str) -> Result<String> {
    let readers = list_pcsc_readers(api, context)?;
    if readers.is_empty() {
        return Err(Error::NoDevice(
            "PC/SC is running, but no ACR122U reader is exposed through PC/SC".into(),
        ));
    }
    let spec = spec.trim();
    // Numeric selectors index the PC/SC ACR122U readers in the same order as
    // the USB list. USB bus/address selectors cannot be mapped to PC/SC reader
    // names portably, so they fall back to the first ACR122U (which is the
    // right reader whenever a single one is attached, the usual case).
    if let Ok(index) = spec.parse::<usize>() {
        return readers.get(index).cloned().ok_or_else(|| {
            Error::NoDevice(format!(
                "PC/SC ACR122U index {index} out of range ({} reader(s) found)",
                readers.len()
            ))
        });
    }
    Ok(readers.into_iter().next().expect("non-empty readers"))
}

/// ACR122U transport that sends PN532 pseudo-APDUs through `pcscd`.
pub struct PcscAcr122 {
    api: &'static PcscApi,
    context: Option<c_long>,
    card: Option<c_long>,
    protocol: c_ulong,
    /// Payload queued by `send_command` until `receive_response` transmits it.
    pending: Vec<u8>,
}

impl PcscAcr122 {
    /// Opens the PC/SC-visible ACR122U matching `spec` (empty or a numeric
    /// index). Returns an error if libpcsclite is missing, pcscd is not
    /// running, or no ACR122U is registered with PC/SC.
    pub fn open(spec: &str) -> Result<Self> {
        let api = api().ok_or_else(|| {
            Error::NoDevice("PC/SC library libpcsclite is not available on this system".into())
        })?;

        let mut context: c_long = 0;
        // SAFETY: valid out-pointer, no reserved arguments.
        let rc = unsafe {
            (api.establish_context)(
                SCARD_SCOPE_SYSTEM,
                ptr::null(),
                ptr::null(),
                &mut context as *mut c_long,
            )
        };
        if rc != SCARD_S_SUCCESS {
            return Err(pcsc_error("SCardEstablishContext", rc));
        }
        let established = ContextGuard { api, context };

        let reader = match select_reader(api, context, spec) {
            Ok(reader) => reader,
            Err(err) => {
                established.release();
                return Err(err);
            }
        };
        let reader_c = CString::new(reader.as_str())
            .map_err(|_| Error::Protocol("PC/SC reader name contains a NUL byte".into()))?;

        let mut card: c_long = 0;
        let mut protocol: c_ulong = SCARD_PROTOCOL_UNDEFINED;
        // SAFETY: all pointers are valid for the duration of the call.
        let rc = unsafe {
            (api.connect)(
                context,
                reader_c.as_ptr().cast::<u8>(),
                SCARD_SHARE_DIRECT,
                0,
                &mut card as *mut c_long,
                &mut protocol as *mut c_ulong,
            )
        };
        if rc != SCARD_S_SUCCESS {
            established.release();
            return Err(pcsc_error("SCardConnect", rc));
        }

        let mut transport = Self {
            api,
            context: Some(context),
            card: Some(card),
            protocol,
            pending: Vec::new(),
        };
        established.disarm();
        // PICC operating parameters: same bring-up the direct USB transport
        // sends after ICC power-on. Best effort; some CCID drivers already
        // configure the reader and reject the pseudo-APDU harmlessly.
        let _ = transport.transmit_apdu(&[0xFF, 0x00, 0x51, 0x00, 0x00, 0x00]);
        Ok(transport)
    }

    fn transmit_apdu(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        let Some(card) = self.card else {
            return Err(Error::Transport("PC/SC card handle is closed".into()));
        };
        let send_pci = ScardIoRequest {
            protocol: self.protocol,
            pci_length: std::mem::size_of::<ScardIoRequest>() as c_ulong,
        };
        let mut recv_pci = ScardIoRequest {
            protocol: 0,
            pci_length: 0,
        };
        let mut recv_buf = vec![0u8; 4096];
        let mut recv_len = recv_buf.len() as c_ulong;
        // SAFETY: buffers and lengths all refer to live allocations; the
        // PC/SC library only writes into `recv_buf` up to `recv_len`.
        let rc = unsafe {
            (self.api.transmit)(
                card,
                &send_pci as *const ScardIoRequest,
                apdu.as_ptr(),
                apdu.len() as c_ulong,
                &mut recv_pci as *mut ScardIoRequest,
                recv_buf.as_mut_ptr(),
                &mut recv_len as *mut c_ulong,
            )
        };
        if rc != SCARD_S_SUCCESS {
            return Err(pcsc_error("SCardTransmit", rc));
        }
        recv_buf.truncate(recv_len as usize);
        Ok(recv_buf)
    }

    fn transmit_pseudo_apdu(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        if payload.len() > u8::MAX as usize {
            return Err(Error::Protocol(format!(
                "ACR122U pseudo-APDU payload too long ({} bytes)",
                payload.len()
            )));
        }
        let mut apdu = Vec::with_capacity(5 + payload.len());
        apdu.extend_from_slice(&[0xFF, 0x00, 0x00, 0x00, payload.len() as u8]);
        apdu.extend_from_slice(payload);
        self.transmit_apdu(&apdu)
    }

    fn release_handles(&mut self) {
        if let Some(card) = self.card.take() {
            // SAFETY: card handle came from SCardConnect and is disconnected
            // exactly once.
            unsafe {
                (self.api.disconnect)(card, SCARD_LEAVE_CARD);
            }
        }
        if let Some(context) = self.context.take() {
            // SAFETY: context handle came from SCardEstablishContext and is
            // released exactly once.
            unsafe {
                (self.api.release_context)(context);
            }
        }
    }
}

struct ContextGuard<'a> {
    api: &'a PcscApi,
    context: c_long,
}

impl ContextGuard<'_> {
    fn release(self) {
        // SAFETY: the context was established successfully and is released
        // once; `self` is consumed so Drop does not run.
        unsafe {
            (self.api.release_context)(self.context);
        }
        std::mem::forget(self);
    }

    /// Keeps the context alive; ownership moves into `PcscAcr122`.
    fn disarm(self) {
        std::mem::forget(self);
    }
}

impl Drop for ContextGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: only runs when `release` was not called.
        unsafe {
            (self.api.release_context)(self.context);
        }
    }
}

impl Drop for PcscAcr122 {
    fn drop(&mut self) {
        self.release_handles();
    }
}

impl Pn532Io for PcscAcr122 {
    fn send_command(&mut self, cmd: &[u8], _timeout_ms: u32) -> Result<()> {
        let mut payload = Vec::with_capacity(cmd.len() + 1);
        payload.push(0xD4);
        payload.extend_from_slice(cmd);
        self.pending = payload;
        Ok(())
    }

    fn reader_kind(&self) -> ReaderKind {
        ReaderKind::Acr122Usb
    }

    fn receive_response(&mut self, expected_cmd: u8, timeout_ms: u32) -> Result<Vec<u8>> {
        let payload = std::mem::take(&mut self.pending);
        if payload.is_empty() {
            return Err(Error::Protocol("no pending PN532 command".into()));
        }
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(100) as u64);
        let mut chunk = self.transmit_pseudo_apdu(&payload)?;
        let mut body = Vec::new();

        loop {
            if chunk.len() < 2 {
                return Err(Error::Protocol(format!(
                    "truncated ACR122 APDU response ({} bytes)",
                    chunk.len()
                )));
            }
            let sw1 = chunk[chunk.len() - 2];
            let sw2 = chunk[chunk.len() - 1];
            body.extend_from_slice(&chunk[..chunk.len() - 2]);

            match (sw1, sw2) {
                (SW1_MORE_DATA, le) => {
                    if Instant::now() >= deadline {
                        return Err(Error::Timeout);
                    }
                    // ACR122U Get Response pseudo-APDU: FF C0 00 00 Le.
                    chunk = self.transmit_apdu(&[0xFF, 0xC0, 0x00, 0x00, le])?;
                }
                (SW1_WARNING, SW2_NV_CHANGED) => {
                    return Err(Error::Protocol(
                        "PN532 reported that it did not reply (SW 63 00)".into(),
                    ));
                }
                (SW1_WARNING, SW2_APP_ERROR) => {
                    return Err(Error::Protocol(
                        "PN532 reported an application-level error (SW 63 7F)".into(),
                    ));
                }
                (0x90, 0x00) => break,
                _ => {
                    return Err(Error::Protocol(format!(
                        "unexpected ACR122 status word {sw1:02X} {sw2:02X}"
                    )));
                }
            }
        }

        validate_pn532_response(&body, expected_cmd)
    }

    fn close(&mut self) {
        self.release_handles();
    }
}

fn validate_pn532_response(body: &[u8], expected_cmd: u8) -> Result<Vec<u8>> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pcsc_reader_multi_string() {
        let buf = b"ACS ACR122U PICC Interface 00 00\0Other Reader 00 00\0\0";
        assert_eq!(
            parse_reader_names(buf),
            vec!["ACS ACR122U PICC Interface 00 00".to_string()]
        );
        assert!(parse_reader_names(b"\0\0").is_empty());
    }

    #[test]
    fn validates_pn532_response_frames() {
        assert_eq!(
            validate_pn532_response(&[0xD5, 0x03, 0x32, 0x01, 0x06, 0x07], 0x02).unwrap(),
            vec![0x32, 0x01, 0x06, 0x07]
        );
        assert!(validate_pn532_response(&[0xD5, 0x4B, 0x00], 0x02).is_err());
        assert!(validate_pn532_response(&[0x00, 0x03], 0x02).is_err());
        assert!(validate_pn532_response(&[0xD5], 0x02).is_err());
    }
}

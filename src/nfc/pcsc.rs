//! PC/SC fallback transport for the ACR122U (Linux and macOS).
//!
//! On Linux, `pcscd` commonly runs in the background and claims every
//! supported smart-card reader through libusb, including the ACR122U. Only
//! one process can claim the USB interface, so the direct libusb transport
//! gets `Resource busy` while `pcscd` is running.
//! On macOS, the system CCID/PC/SC stack owns the reader interface as well,
//! so direct libusb access typically fails with `Access denied` or
//! `Resource busy`. Stopping the system PC/SC service would require elevated
//! privileges, disrupt other smart-card applications and is unnecessary.
//!
//! Instead this module talks to the same reader through the platform PC/SC
//! stack: `libpcsclite` loaded at runtime with `dlopen` on Linux, and Apple's
//! native `PCSC.framework` linked directly on macOS. The ACR122U accepts the
//! same `FF 00 00 00 Lc D4 ...` PN532 pseudo-APDUs through `SCardTransmit`,
//! which lets the rest of the protocol stack stay unchanged.
//!
//! The transport is selected automatically by [`super::acr122::open`] when
//! direct USB access fails because the interface is busy or the process lacks
//! permission. No root privileges, init-system scripts, security changes,
//! driver changes or service restarts are involved.

use std::ffi::{c_void, CString};
use std::ptr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::error::{Error, Result};

use super::pn532::Pn532Io;
use super::ReaderKind;

// PC/SC uses different scalar widths on Linux (long / unsigned long) and
// macOS (int32_t / uint32_t). Keeping these aliases platform-specific is
// essential: the PCSC.framework ABI on macOS is 32-bit, not LP64.
#[cfg(target_os = "linux")]
type PcscLong = std::ffi::c_long;
#[cfg(target_os = "linux")]
type PcscDword = std::ffi::c_ulong;
#[cfg(target_os = "macos")]
type PcscLong = i32;
#[cfg(target_os = "macos")]
type PcscDword = u32;

const SCARD_S_SUCCESS: PcscLong = 0;
const SCARD_SCOPE_SYSTEM: PcscDword = 2;
const SCARD_LEAVE_CARD: PcscDword = 0;
const SCARD_PROTOCOL_UNDEFINED: PcscDword = 0;
#[cfg(target_os = "linux")]
const SCARD_SHARE_DIRECT: PcscDword = 3;
#[cfg(target_os = "macos")]
const SCARD_SHARE_SHARED: PcscDword = 1;
#[cfg(target_os = "macos")]
const SCARD_PROTOCOL_T0: PcscDword = 1;
#[cfg(target_os = "macos")]
const SCARD_PROTOCOL_T1: PcscDword = 2;

// Linux pcscd supports raw direct mode with protocol 0, which lets the
// ACR122U accept PN532 pseudo-APDUs without a card being connected. Apple's
// PCSC.framework rejects SCARD_SHARE_DIRECT with protocol 0 (INVALID_VALUE)
// and its direct-mode SCardTransmit rejects pseudo-APDUs with PROTO_MISMATCH.
// On macOS use the ACR122U's shared PICC interface instead: it applies the
// same `FF 00 00 00 Lc D4 ...` pseudo-APDUs and returns the normal 90 00
// status word while keeping the reader shareable with other PC/SC clients.
#[cfg(target_os = "linux")]
const SCARD_CONNECT_SHARE: PcscDword = SCARD_SHARE_DIRECT;
#[cfg(target_os = "linux")]
const SCARD_CONNECT_PROTOCOLS: PcscDword = SCARD_PROTOCOL_UNDEFINED;
#[cfg(target_os = "macos")]
const SCARD_CONNECT_SHARE: PcscDword = SCARD_SHARE_SHARED;
#[cfg(target_os = "macos")]
const SCARD_CONNECT_PROTOCOLS: PcscDword = SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1;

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
    protocol: PcscDword,
    pci_length: PcscDword,
}

type EstablishContextFn = unsafe extern "C" fn(
    scope: PcscDword,
    reserved1: *const c_void,
    reserved2: *const c_void,
    context: *mut PcscLong,
) -> PcscLong;
type ReleaseContextFn = unsafe extern "C" fn(context: PcscLong) -> PcscLong;
type ListReadersFn = unsafe extern "C" fn(
    context: PcscLong,
    groups: *const u8,
    readers: *mut u8,
    readers_len: *mut PcscDword,
) -> PcscLong;
type ConnectFn = unsafe extern "C" fn(
    context: PcscLong,
    reader: *const u8,
    share_mode: PcscDword,
    preferred_protocols: PcscDword,
    card: *mut PcscLong,
    active_protocol: *mut PcscDword,
) -> PcscLong;
type DisconnectFn = unsafe extern "C" fn(card: PcscLong, disposition: PcscDword) -> PcscLong;
type TransmitFn = unsafe extern "C" fn(
    card: PcscLong,
    send_pci: *const ScardIoRequest,
    send_buffer: *const u8,
    send_length: PcscDword,
    recv_pci: *mut ScardIoRequest,
    recv_buffer: *mut u8,
    recv_length: *mut PcscDword,
) -> PcscLong;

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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
unsafe fn symbol<T: Copy>(handle: *mut c_void, name: &[u8]) -> Option<T> {
    let ptr = libc::dlsym(handle, name.as_ptr().cast());
    if ptr.is_null() {
        return None;
    }
    Some(std::mem::transmute_copy::<*mut c_void, T>(&ptr))
}

/// Apple's native PC/SC implementation. PCSC.framework is a system framework
/// present on every supported macOS version; linking it directly gives the
/// same ACR122U pseudo-APDU interface as pcsc-lite on Linux.
#[cfg(target_os = "macos")]
mod system {
    use super::*;

    #[link(name = "PCSC", kind = "framework")]
    unsafe extern "C" {
        fn SCardEstablishContext(
            scope: PcscDword,
            reserved1: *const c_void,
            reserved2: *const c_void,
            context: *mut PcscLong,
        ) -> PcscLong;
        fn SCardReleaseContext(context: PcscLong) -> PcscLong;
        fn SCardListReaders(
            context: PcscLong,
            groups: *const u8,
            readers: *mut u8,
            readers_len: *mut PcscDword,
        ) -> PcscLong;
        fn SCardConnect(
            context: PcscLong,
            reader: *const u8,
            share_mode: PcscDword,
            preferred_protocols: PcscDword,
            card: *mut PcscLong,
            active_protocol: *mut PcscDword,
        ) -> PcscLong;
        fn SCardDisconnect(card: PcscLong, disposition: PcscDword) -> PcscLong;
        fn SCardTransmit(
            card: PcscLong,
            send_pci: *const ScardIoRequest,
            send_buffer: *const u8,
            send_length: PcscDword,
            recv_pci: *mut ScardIoRequest,
            recv_buffer: *mut u8,
            recv_length: *mut PcscDword,
        ) -> PcscLong;
    }

    pub(super) fn load() -> Option<PcscApi> {
        Some(PcscApi {
            _handle: ptr::null_mut(),
            establish_context: SCardEstablishContext,
            release_context: SCardReleaseContext,
            list_readers: SCardListReaders,
            connect: SCardConnect,
            disconnect: SCardDisconnect,
            transmit: SCardTransmit,
        })
    }
}

#[cfg(target_os = "macos")]
fn load_api() -> Option<PcscApi> {
    system::load()
}

fn api() -> Option<&'static PcscApi> {
    static API: OnceLock<Option<PcscApi>> = OnceLock::new();
    API.get_or_init(load_api).as_ref()
}

fn code(rc: PcscLong) -> u32 {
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
        SCARD_E_NO_SERVICE => "PC/SC service is not running",
        SCARD_E_NO_READERS_AVAILABLE => "no PC/SC readers available",
        SCARD_W_REMOVED_CARD => "card was removed",
        SCARD_W_RESET_CARD => "card was reset",
        _ => "PC/SC error",
    }
}

fn pcsc_unavailable_error() -> Error {
    #[cfg(target_os = "linux")]
    {
        Error::NoDevice("PC/SC library libpcsclite is not available on this system".into())
    }
    #[cfg(target_os = "macos")]
    {
        Error::NoDevice("Apple PCSC.framework is not available on this system".into())
    }
}

fn pcsc_error(operation: &str, rc: PcscLong) -> Error {
    let code = code(rc);
    Error::Transport(format!(
        "{operation} failed (0x{code:08X}: {})",
        code_description(code)
    ))
}

fn list_pcsc_readers(api: &PcscApi, context: PcscLong) -> Result<Vec<String>> {
    let mut len: PcscDword = 0;
    // SAFETY: null buffers with a valid length pointer are the documented
    // way to query the multi-string size.
    let rc = unsafe {
        (api.list_readers)(
            context,
            ptr::null(),
            ptr::null_mut(),
            &mut len as *mut PcscDword,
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
            &mut len as *mut PcscDword,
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

fn select_reader(api: &PcscApi, context: PcscLong, spec: &str) -> Result<String> {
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

/// ACR122U transport that sends PN532 pseudo-APDUs through the platform PC/SC
/// stack (`pcscd` on Linux, PCSC.framework on macOS).
pub struct PcscAcr122 {
    api: &'static PcscApi,
    context: Option<PcscLong>,
    card: Option<PcscLong>,
    protocol: PcscDword,
    /// Payload queued by `send_command` until `receive_response` transmits it.
    pending: Vec<u8>,
}

impl PcscAcr122 {
    /// Opens the PC/SC-visible ACR122U matching `spec` (empty or a numeric
    /// index). Returns an error if the PC/SC library is missing, the PC/SC
    /// service is not running, or no ACR122U is registered with PC/SC.
    pub fn open(spec: &str) -> Result<Self> {
        let api = api().ok_or_else(pcsc_unavailable_error)?;

        let mut context: PcscLong = 0;
        // SAFETY: valid out-pointer, no reserved arguments.
        let rc = unsafe {
            (api.establish_context)(
                SCARD_SCOPE_SYSTEM,
                ptr::null(),
                ptr::null(),
                &mut context as *mut PcscLong,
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

        let mut card: PcscLong = 0;
        let mut protocol: PcscDword = SCARD_PROTOCOL_UNDEFINED;
        // SAFETY: all pointers are valid for the duration of the call.
        let rc = unsafe {
            (api.connect)(
                context,
                reader_c.as_ptr().cast::<u8>(),
                SCARD_CONNECT_SHARE,
                SCARD_CONNECT_PROTOCOLS,
                &mut card as *mut PcscLong,
                &mut protocol as *mut PcscDword,
            )
        };
        if rc != SCARD_S_SUCCESS {
            established.release();
            return Err(pcsc_error("SCardConnect", rc));
        }

        #[allow(unused_mut)]
        let mut transport = Self {
            api,
            context: Some(context),
            card: Some(card),
            protocol,
            pending: Vec::new(),
        };
        established.disarm();
        // PICC operating parameters: same bring-up the direct USB transport
        // sends after ICC power-on. Only raw direct mode on Linux needs this;
        // Apple's PCSC.framework rejects the pseudo-APDU with
        // SCARD_E_NOT_TRANSACTED and can leave the following transaction in a
        // bad state, so skip it on macOS.
        #[cfg(target_os = "linux")]
        {
            let _ = transport.transmit_apdu(&[0xFF, 0x00, 0x51, 0x00, 0x00, 0x00]);
        }
        Ok(transport)
    }

    fn transmit_apdu(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        let Some(card) = self.card else {
            return Err(Error::Transport("PC/SC card handle is closed".into()));
        };
        let send_pci = ScardIoRequest {
            protocol: self.protocol,
            pci_length: std::mem::size_of::<ScardIoRequest>() as PcscDword,
        };
        let mut recv_buf = vec![0u8; 4096];
        // Apple's USB CCID T=1 driver intermittently returns
        // SCARD_E_NOT_TRANSACTED for an otherwise valid pseudo-APDU. Retrying
        // the same frame on the same card handle recovers it without
        // reconnecting or resetting the reader/card state.
        let mut rc = SCARD_S_SUCCESS;
        for attempt in 0..4 {
            let mut recv_pci = ScardIoRequest {
                protocol: 0,
                pci_length: 0,
            };
            let mut recv_len = recv_buf.len() as PcscDword;
            // SAFETY: buffers and lengths all refer to live allocations; the
            // PC/SC library only writes into `recv_buf` up to `recv_len`.
            rc = unsafe {
                (self.api.transmit)(
                    card,
                    &send_pci as *const ScardIoRequest,
                    apdu.as_ptr(),
                    apdu.len() as PcscDword,
                    &mut recv_pci as *mut ScardIoRequest,
                    recv_buf.as_mut_ptr(),
                    &mut recv_len as *mut PcscDword,
                )
            };
            if rc == SCARD_S_SUCCESS {
                recv_buf.truncate(recv_len as usize);
                return Ok(recv_buf);
            }
            if code(rc) != SCARD_E_NOT_TRANSACTED || attempt == 3 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Err(pcsc_error("SCardTransmit", rc))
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
    context: PcscLong,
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
    fn scard_io_request_matches_platform_layout() {
        let expected = if cfg!(target_os = "macos") {
            8
        } else {
            2 * std::mem::size_of::<std::ffi::c_ulong>()
        };
        assert_eq!(std::mem::size_of::<ScardIoRequest>(), expected);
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

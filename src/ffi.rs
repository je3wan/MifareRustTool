//! Stable C ABI for the native GUIs.
//!
//! The Linux (Qt6), macOS (SwiftUI) and Windows (WinUI 3) front-ends all link
//! this library and drive the exact same Rust core through the functions
//! declared in `include/yamt_core.h`.
//!
//! Design notes:
//! - Every operation opens the automatically detected hardware reader
//!   (`auto`), so unplugging/replugging or moving the reader to another USB
//!   port/hub needs no UI interaction.
//! - Log output is streamed through a callback registered with
//!   [`yamt_core_set_log_callback`].
//! - Return values are `0` on success and non-zero on failure; the last
//!   human-readable error is available from [`yamt_core_last_error`].
//! - All entry points catch panics so unwinding never crosses the FFI boundary.
//!
//! The entry points take raw pointers supplied by C callers; the header
//! documents the ownership contract, so clippy's Rust-side pointer lint does
//! not apply at this boundary.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::os::raw::c_void as RawVoid;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::ptr;
use std::sync::{Arc, Mutex};

use crate::app;
use crate::crypto::parse_hex;
use crate::error::Result;
use crate::log::{LogEntry, LogLevel, LogSink};
use crate::mifare::DumpFile;
use crate::nfc;

const VERSION_C: &[u8] = b"1.4.0\0";

/// Log callback type. `level` uses the `YAMT_LOG_*` values from the header.
pub type YamtLogCallback =
    Option<unsafe extern "C" fn(level: c_int, message: *const c_char, userdata: *mut RawVoid)>;

#[derive(Clone, Copy)]
struct CallbackHandle {
    callback: unsafe extern "C" fn(c_int, *const c_char, *mut RawVoid),
    userdata: *mut RawVoid,
}

// The callback is supplied by the GUI toolkit on the calling thread; the
// toolkit itself is responsible for marshalling to its UI thread (Qt does
// this with a queued signal, Swift with DispatchQueue.main, WinUI with its
// DispatcherQueue). The pointer is only ever passed back to that callback.
unsafe impl Send for CallbackHandle {}
unsafe impl Sync for CallbackHandle {}

pub struct YamtCore {
    callback: Mutex<Option<CallbackHandle>>,
    last_error: Mutex<CString>,
    base_dir: Mutex<Option<PathBuf>>,
}

impl YamtCore {
    fn new() -> Self {
        Self {
            callback: Mutex::new(None),
            last_error: Mutex::new(CString::new("").expect("empty CString")),
            base_dir: Mutex::new(None),
        }
    }

    fn sink(&self) -> LogSink {
        let handle = *self.callback.lock().expect("callback lock");
        Arc::new(move |entry: LogEntry| {
            if let Some(handle) = handle {
                if let Ok(message) = CString::new(entry.message) {
                    // SAFETY: `handle` was registered by the caller and remains
                    // valid until it is replaced or the core is freed.
                    unsafe {
                        (handle.callback)(
                            level_to_c(entry.level),
                            message.as_ptr(),
                            handle.userdata,
                        );
                    }
                }
            }
        })
    }

    fn set_error(&self, message: &str) {
        let cleaned: String = message
            .chars()
            .map(|c| if c == '\0' { ' ' } else { c })
            .collect();
        if let Ok(text) = CString::new(cleaned) {
            if let Ok(mut guard) = self.last_error.lock() {
                *guard = text;
            }
        }
    }

    fn clear_error(&self) {
        if let Ok(mut guard) = self.last_error.lock() {
            *guard = CString::new("").expect("empty CString");
        }
    }

    fn connection(&self) -> String {
        // Hardware-free QA hook: only exists in simulator builds (cargo
        // `--features simulator`). Release builds always auto-detect.
        #[cfg(feature = "simulator")]
        {
            if let Ok(conn) = std::env::var("YAMT_SIMULATOR_CONNECTION") {
                let conn = conn.trim();
                if !conn.is_empty() {
                    return conn.to_string();
                }
            }
        }
        "auto".to_string()
    }
}

fn level_to_c(level: LogLevel) -> c_int {
    match level {
        LogLevel::Trace => 0,
        LogLevel::Debug => 1,
        LogLevel::Information => 2,
        LogLevel::Warning => 3,
        LogLevel::Error => 4,
        LogLevel::Critical => 5,
    }
}

fn cstr_to_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: callers pass NUL-terminated strings.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    Some(cstr.to_string_lossy().into_owned())
}

fn write_cstr(buf: *mut c_char, cap: usize, value: &str) {
    if buf.is_null() || cap == 0 {
        return;
    }
    let bytes = value.as_bytes();
    let len = bytes.len().min(cap - 1);
    // SAFETY: the caller provides a writable buffer of at least `cap` bytes.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, len);
        *buf.add(len) = 0;
    }
}

fn run_op<F>(core: *mut YamtCore, op: F) -> c_int
where
    F: FnOnce(&str, LogSink) -> Result<()>,
{
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if core.is_null() {
            return -1;
        }
        // SAFETY: non-null pointer created by `yamt_core_new` and not freed
        // during this call (FFI contract).
        let core_ref = unsafe { &*core };
        let sink = core_ref.sink();
        let connection = core_ref.connection();
        match op(&connection, sink) {
            Ok(()) => {
                core_ref.clear_error();
                0
            }
            Err(err) => {
                core_ref.set_error(&err.to_string());
                -1
            }
        }
    }));
    match outcome {
        Ok(code) => code,
        Err(_) => {
            if !core.is_null() {
                // SAFETY: see above.
                unsafe { &*core }.set_error("Internal error while running the operation.");
            }
            -1
        }
    }
}

/// Library version string (`"1.4.0"`).
#[no_mangle]
pub extern "C" fn yamt_version() -> *const c_char {
    VERSION_C.as_ptr() as *const c_char
}

/// Allocates a new core instance. Free it with [`yamt_core_free`].
#[no_mangle]
pub extern "C" fn yamt_core_new() -> *mut YamtCore {
    Box::into_raw(Box::new(YamtCore::new()))
}

/// Frees a core instance created by [`yamt_core_new`].
#[no_mangle]
pub extern "C" fn yamt_core_free(core: *mut YamtCore) {
    if core.is_null() {
        return;
    }
    // SAFETY: pointer came from `Box::into_raw` in `yamt_core_new`.
    drop(unsafe { Box::from_raw(core) });
}

/// Registers (or clears, with `callback == NULL`) the log callback.
#[no_mangle]
pub extern "C" fn yamt_core_set_log_callback(
    core: *mut YamtCore,
    callback: YamtLogCallback,
    userdata: *mut c_void,
) {
    if core.is_null() {
        return;
    }
    // SAFETY: non-null core per FFI contract.
    let core = unsafe { &*core };
    let value = callback.map(|callback| CallbackHandle { callback, userdata });
    if let Ok(mut guard) = core.callback.lock() {
        *guard = value;
    }
}

/// Sets the base directory used for `dumps/` by [`yamt_read`]. Passing NULL
/// or an empty string restores the default (current directory / `$YAMT_HOME`).
#[no_mangle]
pub extern "C" fn yamt_core_set_base_dir(core: *mut YamtCore, dir: *const c_char) {
    if core.is_null() {
        return;
    }
    // SAFETY: non-null core per FFI contract.
    let core = unsafe { &*core };
    let dir = cstr_to_string(dir).filter(|d| !d.trim().is_empty());
    if let Ok(mut guard) = core.base_dir.lock() {
        *guard = dir.map(PathBuf::from);
    }
}

/// Returns the last error message. Valid until the next call on this core.
#[no_mangle]
pub extern "C" fn yamt_core_last_error(core: *const YamtCore) -> *const c_char {
    if core.is_null() {
        return ptr::null();
    }
    // SAFETY: non-null core per FFI contract; we only read.
    let core = unsafe { &*core };
    match core.last_error.lock() {
        Ok(guard) => guard.as_ptr(),
        Err(_) => ptr::null(),
    }
}

/// Returns a newly allocated description of the auto-detected reader, or
/// NULL when none is attached. Release with [`yamt_string_free`].
#[no_mangle]
pub extern "C" fn yamt_reader_describe() -> *mut c_char {
    let text = catch_unwind(nfc::describe_detected_reader)
        .unwrap_or_else(|_| "No reader detected".to_string());
    match CString::new(text) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// Frees a string returned by [`yamt_reader_describe`].
#[no_mangle]
pub extern "C" fn yamt_string_free(text: *mut c_char) {
    if text.is_null() {
        return;
    }
    // SAFETY: pointer came from `CString::into_raw` above.
    drop(unsafe { CString::from_raw(text) });
}

/// Identify tab: selects the tag, identifies the magic card type and logs the
/// card summary. Returns 0 on success.
#[no_mangle]
pub extern "C" fn yamt_identify(core: *mut YamtCore) -> c_int {
    run_op(core, |connection, sink| {
        app::identify(connection, sink).map(|_| ())
    })
}

/// Read tab: reads the tag and saves the dump under `<base>/dumps/`. The full
/// path of the written dump is copied into `out_path` when provided.
#[no_mangle]
pub extern "C" fn yamt_read(
    core: *mut YamtCore,
    out_path: *mut c_char,
    out_path_len: usize,
) -> c_int {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if core.is_null() {
            return -1;
        }
        // SAFETY: non-null core per FFI contract.
        let core_ref = unsafe { &*core };
        let sink = core_ref.sink();
        let connection = core_ref.connection();
        let base = core_ref
            .base_dir
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        match app::read_card(&connection, sink, base.as_deref()) {
            Ok(path) => {
                core_ref.clear_error();
                write_cstr(out_path, out_path_len, &path.to_string_lossy());
                0
            }
            Err(err) => {
                core_ref.set_error(&err.to_string());
                -1
            }
        }
    }));
    match outcome {
        Ok(code) => code,
        Err(_) => {
            if !core.is_null() {
                // SAFETY: non-null check above.
                unsafe { &*core }.set_error("Internal error while reading the tag.");
            }
            -1
        }
    }
}

/// Write tab: loads `dump_path` (a 1024-byte dump) and writes it
/// to the tag in the field.
#[no_mangle]
pub extern "C" fn yamt_write(core: *mut YamtCore, dump_path: *const c_char) -> c_int {
    run_op(core, |connection, sink| {
        let Some(path) = cstr_to_string(dump_path) else {
            sink(LogEntry::new(LogLevel::Error, "No dump selected."));
            return Err(crate::error::Error::Failed("No dump selected.".into()));
        };
        if path.trim().is_empty() {
            sink(LogEntry::new(LogLevel::Error, "No dump selected."));
            return Err(crate::error::Error::Failed("No dump selected.".into()));
        }
        let dump = match DumpFile::load(&path) {
            Ok(dump) => dump,
            Err(err) => {
                let message = "Failed to load dump. The file may be corrupted.";
                sink(LogEntry::new(LogLevel::Error, message));
                return Err(crate::error::Error::Failed(format!("{message} ({err})")));
            }
        };
        app::write_dump(connection, sink, &dump)
    })
}

/// Reset tab: clears the data blocks on the tag.
#[no_mangle]
pub extern "C" fn yamt_reset(core: *mut YamtCore) -> c_int {
    run_op(core, app::reset_card)
}

/// Format tab: factory formats a Gen1A/Gen1B tag (or only rewrites block 0
/// when `factory_format == 0`). `input_hex` is NULL/empty for the default
/// UID, 8 hex digits for a 4-byte UID, or 32 hex digits for a 16-byte block 0.
#[no_mangle]
pub extern "C" fn yamt_format(
    core: *mut YamtCore,
    input_hex: *const c_char,
    factory_format: c_int,
) -> c_int {
    run_op(core, |connection, sink| {
        let input = match cstr_to_string(input_hex) {
            Some(text) if !text.trim().is_empty() => {
                let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                match parse_hex(&cleaned) {
                    Some(bytes) => Some(bytes),
                    // Let the MIFARE layer report the original wrong-length
                    // message for anything that is not 4/16 bytes.
                    None => Some(Vec::new()),
                }
            }
            _ => None,
        };
        app::format_card(connection, sink, input.as_deref(), factory_format != 0)
    })
}

/// Validates a dump file for the Write tab and optionally writes a one-line
/// summary ("UID 01020304 - ID 0x1234 - Variant 0x4000") into `out_summary`.
/// Returns 0 when the file is a valid 1024-byte dump.
#[no_mangle]
pub extern "C" fn yamt_validate_dump(
    dump_path: *const c_char,
    out_summary: *mut c_char,
    out_summary_len: usize,
) -> c_int {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let Some(path) = cstr_to_string(dump_path) else {
            return -1;
        };
        match DumpFile::load(&path) {
            Ok(dump) => {
                let uid = crate::crypto::hex_upper(&dump.data[0..4]);
                let signature = if dump.has_signature() {
                    " - Signed"
                } else {
                    ""
                };
                let summary = format!(
                    "UID {} - ID 0x{:04X} - Variant 0x{:04X}{}",
                    uid, dump.id, dump.variant, signature
                );
                write_cstr(out_summary, out_summary_len, &summary);
                0
            }
            Err(_) => {
                write_cstr(out_summary, out_summary_len, "");
                -1
            }
        }
    }));
    match outcome {
        Ok(code) => code,
        Err(_) => {
            write_cstr(out_summary, out_summary_len, "");
            -1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_exposed() {
        let version = unsafe { CStr::from_ptr(yamt_version()) };
        assert_eq!(version.to_str().unwrap(), "1.4.0");
    }

    #[test]
    fn core_allocates_and_frees() {
        let core = yamt_core_new();
        assert!(!core.is_null());
        yamt_core_set_log_callback(core, None, ptr::null_mut());
        yamt_core_set_base_dir(core, ptr::null());
        yamt_core_free(core);
        yamt_core_free(ptr::null_mut());
    }

    #[test]
    fn reader_describe_never_panics() {
        let text = yamt_reader_describe();
        if !text.is_null() {
            yamt_string_free(text);
        }
    }
}

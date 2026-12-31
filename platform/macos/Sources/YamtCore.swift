import Foundation

/// C callback trampoline. The Rust core invokes this synchronously on the
/// thread that runs the operation.
private func yamtLogTrampoline(
    level: Int32,
    message: UnsafePointer<CChar>?,
    userdata: UnsafeMutableRawPointer?
) {
    guard let userdata, let message else { return }
    let core = Unmanaged<YamtCore>.fromOpaque(userdata).takeUnretainedValue()
    core.onLog?(Int(level), String(cString: message))
}

/// Thin Swift wrapper over the Rust core's C ABI (`include/yamt_core.h`).
/// All operations auto-detect the attached reader; there is no reader choice.
final class YamtCore: @unchecked Sendable {
    private var handle: OpaquePointer?
    /// Called on the operation's worker thread. Owners marshal to the main actor.
    var onLog: ((Int, String) -> Void)?

    init() {
        handle = yamt_core_new()
        if let handle {
            let selfPtr = Unmanaged.passUnretained(self).toOpaque()
            yamt_core_set_log_callback(handle, yamtLogTrampoline, selfPtr)
        }
    }

    deinit {
        if let handle {
            yamt_core_set_log_callback(handle, nil, nil)
            yamt_core_free(handle)
        }
    }

    func setBaseDir(_ dir: String) {
        guard let handle else { return }
        if dir.isEmpty {
            yamt_core_set_base_dir(handle, nil)
        } else {
            dir.withCString { yamt_core_set_base_dir(handle, $0) }
        }
    }

    func lastError() -> String {
        guard let handle, let ptr = yamt_core_last_error(handle) else { return "" }
        return String(cString: ptr)
    }

    func identify() -> Bool {
        guard let handle else { return false }
        return yamt_identify(handle) == 0
    }

    func read() -> (ok: Bool, path: String) {
        guard let handle else { return (false, "") }
        var buffer = [CChar](repeating: 0, count: 4096)
        let ok = yamt_read(handle, &buffer, buffer.count) == 0
        return (ok, String(cString: buffer))
    }

    func write(dumpPath: String) -> Bool {
        guard let handle else { return false }
        return dumpPath.withCString { yamt_write(handle, $0) == 0 }
    }

    func reset() -> Bool {
        guard let handle else { return false }
        return yamt_reset(handle) == 0
    }

    func format(inputHex: String, factoryFormat: Bool) -> Bool {
        guard let handle else { return false }
        let trimmed = inputHex.trimmingCharacters(in: .whitespacesAndNewlines)
        let result: Int32
        if trimmed.isEmpty {
            result = yamt_format(handle, nil, factoryFormat ? 1 : 0)
        } else {
            result = trimmed.withCString { yamt_format(handle, $0, factoryFormat ? 1 : 0) }
        }
        return result == 0
    }

    static func describeReader() -> String {
        guard let ptr = yamt_reader_describe() else { return "No reader detected" }
        defer { yamt_string_free(ptr) }
        let text = String(cString: ptr)
        return text.isEmpty ? "No reader detected" : text
    }

    static func validateDump(_ path: String) -> (ok: Bool, summary: String) {
        var buffer = [CChar](repeating: 0, count: 512)
        let ok = path.withCString { yamt_validate_dump($0, &buffer, buffer.count) == 0 }
        return (ok, String(cString: buffer))
    }

    static func version() -> String {
        guard let ptr = yamt_version() else { return "1.4.0" }
        return String(cString: ptr)
    }
}

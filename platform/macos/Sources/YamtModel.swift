import AppKit
import Foundation

struct LogLine: Identifiable, Equatable {
    let id = UUID()
    let level: Int
    let text: String
    let timestamp: Date

    static let formatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return formatter
    }()

    var display: String {
        "\(LogLine.formatter.string(from: timestamp)) - \(text)"
    }
}

@MainActor
final class YamtModel: ObservableObject {
    static let tabNames = ["Identify", "Read", "Write", "Reset", "Format"]

    @Published var logs: [[LogLine]] = Array(repeating: [], count: 5)
    @Published var busy = false
    @Published var selectedTab = 0
    @Published var readerText = "Detecting reader..."
    @Published var readerDetected = false
    @Published var dumpPath = ""
    @Published var dumpSummary = "No dump selected."
    @Published var formatInput = ""
    @Published var factoryFormat = true
    @Published var statusMessage = "Ready"
    @Published var showAbout = false
    @Published var savedDumpPath = ""

    let core = YamtCore()
    let dumpsBaseDir: String
    let dumpsDirectory: String
    let version: String

    private var activeTab = 0
    private let workQueue = DispatchQueue(label: "org.mifarelinuxtool.worker", qos: .userInitiated)

    init() {
        version = YamtCore.version()
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser
        dumpsBaseDir = docs.appendingPathComponent("MifareLinuxTool").path
        dumpsDirectory = docs.appendingPathComponent("MifareLinuxTool/dumps").path

        core.setBaseDir(dumpsBaseDir)
        core.onLog = { [weak self] level, message in
            Task { @MainActor [weak self] in
                guard let self else { return }
                let line = LogLine(level: level, text: message, timestamp: Date())
                let tab = self.activeTab
                guard tab >= 0, tab < self.logs.count else { return }
                self.logs[tab].append(line)
            }
        }

        // Intro banner in the Identify log, matching the original application.
        let welcome = "\n\nMifareLinuxTool supports ACR122U and PN532 V2.0 NFC devices.\n"
            + "You can read, write, reset and format MIFARE S50 1K Gen1 UID Unlocked, Gen1 UID Locked, Gen1A, Gen1B and Gen2 CUID tags.\n"
        logs[0].append(LogLine(level: 1, text: welcome, timestamp: Date()))

        refreshReader()
    }

    func refreshReader() {
        let description = YamtCore.describeReader()
        readerText = description
        readerDetected = !description.lowercased().hasPrefix("no reader detected")
    }

    func clearLog(tab: Int) {
        guard tab >= 0, tab < logs.count else { return }
        logs[tab].removeAll()
    }

    func appendLocalLog(tab: Int, level: Int, message: String) {
        guard tab >= 0, tab < logs.count else { return }
        logs[tab].append(LogLine(level: level, text: message, timestamp: Date()))
    }

    private func runOperation(
        tab: Int,
        label: String,
        work: @escaping @Sendable (YamtCore) -> Bool
    ) {
        guard !busy else { return }
        busy = true
        activeTab = tab
        statusMessage = "Working..."
        let core = self.core
        workQueue.async { [weak self] in
            let ok = work(core)
            let error = core.lastError()
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.busy = false
                self.refreshReader()
                if ok {
                    self.statusMessage = "\(label) complete."
                } else {
                    self.statusMessage = "\(label) failed - see log."
                    if !error.isEmpty {
                        self.appendLocalLog(tab: tab, level: 4, message: error)
                    }
                }
            }
        }
    }

    func identify() {
        runOperation(tab: 0, label: "Identify") { core in core.identify() }
    }

    func read() {
        runOperation(tab: 1, label: "Read") { core in
            let result = core.read()
            if result.ok {
                Task { @MainActor [weak self] in
                    self?.savedDumpPath = result.path
                }
            }
            return result.ok
        }
    }

    func write() {
        guard !busy else { return }
        if dumpPath.isEmpty {
            appendLocalLog(tab: 2, level: 4, message: "No dump selected.")
            statusMessage = "No dump selected."
            return
        }
        let path = dumpPath
        runOperation(tab: 2, label: "Write") { core in core.write(dumpPath: path) }
    }

    func reset() {
        runOperation(tab: 3, label: "Reset") { core in core.reset() }
    }

    func format() {
        guard !busy else { return }
        let input = formatInput.trimmingCharacters(in: .whitespacesAndNewlines)
        if !input.isEmpty {
            let hex = CharacterSet(charactersIn: "0123456789abcdefABCDEF")
            let valid = input.unicodeScalars.allSatisfy { hex.contains($0) }
            if !valid || (input.count != 8 && input.count != 32) {
                appendLocalLog(tab: 4, level: 4,
                               message: "Error: Wrong length of UID (4 byte) / Block 0 (16 byte)")
                statusMessage = "Format failed - see log."
                return
            }
        }
        let factory = factoryFormat
        runOperation(tab: 4, label: "Format") { core in
            core.format(inputHex: input, factoryFormat: factory)
        }
    }

    func selectDump(url: URL) {
        let path = url.path
        let validation = YamtCore.validateDump(path)
        if validation.ok {
            dumpPath = path
            dumpSummary = "Valid dump: \(validation.summary)"
            appendLocalLog(tab: 2, level: 2, message: "Valid dump loaded: \(path)")
        } else {
            dumpPath = ""
            dumpSummary = "No valid dump selected."
            appendLocalLog(tab: 2, level: 4,
                           message: "Failed to load dump. The file may be corrupted.")
        }
    }

    func clearDump() {
        dumpPath = ""
        dumpSummary = "No dump selected."
    }

    func openDumpsFolder() {
        do {
            try FileManager.default.createDirectory(atPath: dumpsDirectory,
                                                    withIntermediateDirectories: true)
            NSWorkspace.shared.open(URL(fileURLWithPath: dumpsDirectory))
        } catch {
            appendLocalLog(tab: 1, level: 4,
                           message: "Error: Unable to create dumps directory \(dumpsDirectory)")
        }
    }
}

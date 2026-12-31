import AppKit
import SwiftUI
import UniformTypeIdentifiers

private func levelColor(_ level: Int) -> Color {
    switch level {
    case 0: return .secondary
    case 1: return .blue
    case 2: return .green
    case 3: return .orange
    case 4: return .red
    default: return Color(nsColor: .systemRed)
    }
}

private func loadLogo() -> NSImage? {
    guard let url = Bundle.main.url(forResource: "logo", withExtension: "png") else { return nil }
    return NSImage(contentsOf: url)
}

struct LogPanel: View {
    let lines: [LogLine]

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    ForEach(lines) { line in
                        Text(line.display)
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundColor(levelColor(line.level))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .id(line.id)
                    }
                }
                .padding(8)
            }
            .background(Color(nsColor: .textBackgroundColor))
            .clipShape(RoundedRectangle(cornerRadius: 8))
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(Color(nsColor: .separatorColor), lineWidth: 1)
            )
            .onChange(of: lines.count) { _ in
                guard let last = lines.last else { return }
                proxy.scrollTo(last.id, anchor: .bottom)
            }
        }
        .frame(minHeight: 220)
    }
}

private func clearButton(_ action: @escaping () -> Void) -> some View {
    Button("Clear Log", action: action)
        .controlSize(.large)
}

struct IdentifyTabView: View {
    @EnvironmentObject var model: YamtModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Reads the tag UID, BCC, SAK, ATQA and access conditions without modifying the tag.")
                .foregroundColor(.secondary)
            HStack {
                Button("Identify Tag") { model.identify() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(model.busy)
                Spacer()
                clearButton { model.clearLog(tab: 0) }
            }
            LogPanel(lines: model.logs[0])
        }
        .padding(14)
    }
}

struct ReadTabView: View {
    @EnvironmentObject var model: YamtModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Reads the full 1024-byte tag and saves it as a .dump file. Saved dumps always carry unlocked access conditions.")
                .foregroundColor(.secondary)
            HStack(spacing: 10) {
                Button("Read Tag") { model.read() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(model.busy)
                Button("Open Dumps Folder") { model.openDumpsFolder() }
                    .controlSize(.large)
                    .disabled(model.busy)
                Spacer()
                clearButton { model.clearLog(tab: 1) }
            }
            Text("Dumps are saved to \(model.dumpsDirectory)")
                .font(.callout)
                .foregroundColor(.secondary)
                .textSelection(.enabled)
            if !model.savedDumpPath.isEmpty {
                Text("Last saved: \(model.savedDumpPath)")
                    .font(.callout)
                    .foregroundColor(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }
            LogPanel(lines: model.logs[1])
        }
        .padding(14)
    }
}

struct WriteTabView: View {
    @EnvironmentObject var model: YamtModel
    let onBrowse: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Writes a .dump file to the tag. Gen1, Gen1A, Gen1B and Gen2 CUID tags are handled automatically.")
                .foregroundColor(.secondary)
            HStack(spacing: 8) {
                Text("Dump file:")
                TextField("Select a .dump file...", text: .constant(model.dumpPath))
                    .textFieldStyle(.roundedBorder)
                    .disabled(true)
                Button("Browse...", action: onBrowse)
                    .disabled(model.busy)
                if !model.dumpPath.isEmpty {
                    Button("Clear") { model.clearDump() }
                        .disabled(model.busy)
                }
            }
            Text(model.dumpSummary)
                .font(.callout)
                .foregroundColor(.secondary)
                .lineLimit(2)
                .truncationMode(.middle)
            HStack {
                Button("Write Dump") { model.write() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(model.busy)
                Spacer()
                clearButton { model.clearLog(tab: 2) }
            }
            LogPanel(lines: model.logs[2])
        }
        .padding(14)
    }
}

struct ResetTabView: View {
    @EnvironmentObject var model: YamtModel
    let onReset: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Resets the tag by clearing its data blocks. This cannot be undone.")
                .foregroundColor(.secondary)
            HStack {
                Button("Reset Tag", action: onReset)
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .controlSize(.large)
                    .disabled(model.busy)
                Spacer()
                clearButton { model.clearLog(tab: 3) }
            }
            LogPanel(lines: model.logs[3])
        }
        .padding(14)
    }
}

struct FormatTabView: View {
    @EnvironmentObject var model: YamtModel
    let onFormat: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Factory formats a Gen1A or Gen1B UID Changeable tag. Leave the field empty for the default UID 01234567, enter 8 hex digits for a new 4-byte UID, or 32 hex digits for a full 16-byte block 0.")
                .foregroundColor(.secondary)
            HStack(spacing: 8) {
                Text("New UID / Block 0:")
                TextField("Optional: 8 hex digits (UID) or 32 hex digits (block 0)",
                          text: $model.formatInput)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .disabled(model.busy)
                    .onChange(of: model.formatInput) { newValue in
                        let filtered = newValue.filter { $0.isHexDigit }
                        let limited = String(filtered.prefix(32))
                        if limited != newValue {
                            model.formatInput = limited
                        }
                    }
            }
            Toggle("Wipe tag and restore blank trailers (factory format)", isOn: $model.factoryFormat)
                .disabled(model.busy)
            HStack {
                Button("Format Tag", action: onFormat)
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(model.busy)
                Spacer()
                clearButton { model.clearLog(tab: 4) }
            }
            LogPanel(lines: model.logs[4])
        }
        .padding(14)
    }
}

struct ContentView: View {
    @EnvironmentObject var model: YamtModel
    @State private var showResetConfirm = false
    @State private var showFormatConfirm = false
    @State private var showImporter = false

    private var resetMessage: String {
        "Resetting the NFC tag will erase all stored data.\n"
            + "Do you wish to continue?"
    }

    private var formatTitle: String {
        model.factoryFormat ? "Confirm Factory Format" : "Confirm UID Update"
    }

    private var formatMessage: String {
        model.factoryFormat
            ? "Factory format the tag and erase everything.\nDo you wish to continue?"
            : "Rewrite the manufacturer block (UID) without wiping the rest of the tag.\nDo you wish to continue?"
    }

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            TabView(selection: $model.selectedTab) {
                IdentifyTabView()
                    .tabItem { Label("Identify", systemImage: "magnifyingglass") }
                    .tag(0)
                ReadTabView()
                    .tabItem { Label("Read", systemImage: "square.and.arrow.down") }
                    .tag(1)
                WriteTabView(onBrowse: { showImporter = true })
                    .tabItem { Label("Write", systemImage: "square.and.arrow.up") }
                    .tag(2)
                ResetTabView(onReset: { showResetConfirm = true })
                    .tabItem { Label("Reset", systemImage: "arrow.counterclockwise") }
                    .tag(3)
                FormatTabView(onFormat: { showFormatConfirm = true })
                    .tabItem { Label("Format", systemImage: "creditcard") }
                    .tag(4)
            }
            .padding(.horizontal, 12)
            .padding(.top, 6)
            .padding(.bottom, 8)
            Divider()
            statusBar
        }
        .frame(minWidth: 900, minHeight: 660)
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            if !model.busy {
                model.refreshReader()
            }
        }
        .fileImporter(isPresented: $showImporter,
                      allowedContentTypes: [UTType.data],
                      allowsMultipleSelection: false) { result in
            if case .success(let urls) = result, let url = urls.first {
                model.selectDump(url: url)
            }
        }
        .alert("Confirm Reset", isPresented: $showResetConfirm) {
            Button("Yes", role: .destructive) { model.reset() }
            Button("No", role: .cancel) {}
        } message: {
            Text(resetMessage)
        }
        .alert(formatTitle, isPresented: $showFormatConfirm) {
            Button("Yes", role: .destructive) { model.format() }
            Button("No", role: .cancel) {}
        } message: {
            Text(formatMessage)
        }
        .sheet(isPresented: $model.showAbout) {
            aboutView
        }
    }

    private var header: some View {
        HStack(spacing: 14) {
            if let logo = loadLogo() {
                Image(nsImage: logo)
                    .resizable()
                    .interpolation(.high)
                    .frame(width: 56, height: 56)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text("MifareRustTool")
                    .font(.system(size: 24, weight: .semibold))
                Text("MIFARE Classic S50 1K  -  ACR122U USB / PN532 V2.0")
                    .font(.callout)
                    .foregroundColor(.secondary)
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 4) {
                HStack(spacing: 8) {
                    Circle()
                        .fill(model.readerDetected ? Color.green : Color.secondary)
                        .frame(width: 10, height: 10)
                    Text(model.readerText)
                        .font(.callout)
                        .lineLimit(1)
                        .help(model.readerText)
                    Button("Rescan") { model.refreshReader() }
                        .disabled(model.busy)
                }
                Text("Reader is detected automatically")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    private var statusBar: some View {
        HStack(spacing: 8) {
            Text(model.statusMessage)
            Spacer()
            if model.busy {
                ProgressView()
                    .controlSize(.small)
            }
            Text("MifareRustTool v\(model.version)")
                .foregroundColor(.secondary)
        }
        .font(.caption)
        .padding(.horizontal, 14)
        .padding(.vertical, 6)
    }

    private var aboutView: some View {
        VStack(spacing: 12) {
            if let logo = loadLogo() {
                Image(nsImage: logo)
                    .resizable()
                    .interpolation(.high)
                    .frame(width: 72, height: 72)
            }
            Text("MifareRustTool")
                .font(.title2)
                .fontWeight(.semibold)
            Text("Version \(model.version)")
                .foregroundColor(.secondary)
            Text("Native SwiftUI front-end for MIFARE Classic S50 1K tags on ACR122U (USB) and PN532 V2.0 (UART) readers.\n\nSupports Gen1 UID Locked, Gen1A UID Changeable, Gen1B UID Changeable and Gen2 CUID tags.")
                .multilineTextAlignment(.center)
                .font(.callout)
                .frame(maxWidth: 420)
            Text("Author: Jeewan\nBased on Yet Another Mifare Tool (YAMT) by skylandersNFC.\nDeveloped with the assistance of AI.")
                .multilineTextAlignment(.center)
                .font(.caption)
                .foregroundColor(.secondary)
                .frame(maxWidth: 420)
            Button("Close") { model.showAbout = false }
                .keyboardShortcut(.defaultAction)
        }
        .padding(28)
        .frame(width: 480)
    }
}

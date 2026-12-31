import AppKit
import SwiftUI

@main
struct YamtApp: App {
    @StateObject private var model = YamtModel()

    var body: some Scene {
        WindowGroup("MifareRustTool v1.4.0") {
            ContentView()
                .environmentObject(model)
        }
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("About MifareRustTool") {
                    model.showAbout = true
                }
            }
            CommandGroup(replacing: .newItem) {}
        }
    }
}

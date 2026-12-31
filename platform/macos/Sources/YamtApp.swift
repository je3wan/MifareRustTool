import AppKit
import SwiftUI

@main
struct YamtApp: App {
    @StateObject private var model = YamtModel()

    var body: some Scene {
        WindowGroup("MifareLinuxTool v1.4.0") {
            ContentView()
                .environmentObject(model)
        }
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("About MifareLinuxTool") {
                    model.showAbout = true
                }
            }
            CommandGroup(replacing: .newItem) {}
        }
    }
}

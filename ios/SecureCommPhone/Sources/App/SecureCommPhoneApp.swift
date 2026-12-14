import SwiftUI

@main
struct SecureCommPhoneApp: App {
    @StateObject private var controller = CallController()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(controller)
                .onAppear { controller.startServices() }
        }
    }
}

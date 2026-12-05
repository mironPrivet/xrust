import SwiftUI

@main
struct XRustVPNApp: App {
    @StateObject private var vpn = VPNManager()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(vpn)
                .preferredColorScheme(colorScheme)
                .tint(M3Color.primary)
        }
    }

    private var colorScheme: ColorScheme? {
        switch vpn.settings.themeMode {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}

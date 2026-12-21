import SwiftUI
import ClipSyncCore

struct MainTabs: View {
    var body: some View {
        TabView {
            HomeView().tabItem { Label("Home", systemImage: "house") }
            SettingsView().tabItem { Label("Settings", systemImage: "gearshape") }
        }
    }
}

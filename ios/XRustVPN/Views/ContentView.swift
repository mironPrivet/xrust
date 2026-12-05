import SwiftUI

enum MainTab: Int, CaseIterable {
    case home
    case servers
    case logs
    case settings

    var title: String {
        switch self {
        case .home: return "Главная"
        case .servers: return "Серверы"
        case .logs: return "Логи"
        case .settings: return "Настройки"
        }
    }

    var icon: String {
        switch self {
        case .home: return "shield"
        case .servers: return "server.rack"
        case .logs: return "doc.text"
        case .settings: return "gearshape"
        }
    }

    var selectedIcon: String {
        switch self {
        case .home: return "shield.fill"
        case .servers: return "server.rack"
        case .logs: return "doc.text.fill"
        case .settings: return "gearshape.fill"
        }
    }
}

struct ContentView: View {
    @State private var selectedTab: MainTab = .home

    var body: some View {
        VStack(spacing: 0) {
            ZStack {
                M3Color.surface.ignoresSafeArea()
                switch selectedTab {
                case .home:
                    HomeView(onOpenServers: { selectedTab = .servers })
                case .servers:
                    ServersView()
                case .logs:
                    LogsView()
                case .settings:
                    SettingsView()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            // Google Material 3 Navigation Bar with pill indicator
            M3BottomNavigationBar(selectedTab: $selectedTab)
        }
        .background(M3Color.surface.ignoresSafeArea())
    }
}

struct M3BottomNavigationBar: View {
    @Binding var selectedTab: MainTab

    var body: some View {
        HStack(spacing: 0) {
            ForEach(MainTab.allCases, id: \.rawValue) { tab in
                let isSelected = selectedTab == tab
                Button {
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.8)) {
                        selectedTab = tab
                    }
                } label: {
                    VStack(spacing: 4) {
                        ZStack {
                            Capsule()
                                .fill(isSelected ? M3Color.secondaryContainer : Color.clear)
                                .frame(width: 64, height: 32)
                            Image(systemName: isSelected ? tab.selectedIcon : tab.icon)
                                .font(.system(size: 18, weight: isSelected ? .semibold : .regular))
                                .foregroundColor(isSelected ? M3Color.onSecondaryContainer : M3Color.onSurfaceVariant)
                        }
                        Text(tab.title)
                            .font(.system(size: 12, weight: isSelected ? .semibold : .medium))
                            .foregroundColor(isSelected ? M3Color.onSurface : M3Color.onSurfaceVariant)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 8)
        .padding(.bottom, 4)
        .background(M3Color.surfaceContainerLow.ignoresSafeArea(edges: .bottom))
        .overlay(
            Divider().background(M3Color.outlineVariant.opacity(0.4)),
            alignment: .top
        )
    }
}

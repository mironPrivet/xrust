import NetworkExtension
import SwiftUI

struct HomeView: View {
    @EnvironmentObject var vpn: VPNManager
    var onOpenServers: () -> Void

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    headerBar
                    connectHeroCard
                    if let err = vpn.lastError {
                        errorBanner(err)
                    }
                    activeServerCard
                    trafficStatsRow
                    memoryCard
                    routingModeCard
                    quickBatteryCard
                }
                .padding(.horizontal, 16)
                .padding(.top, 12)
                .padding(.bottom, 24)
            }
            .background(M3Color.surface)
        }
    }

    private var headerBar: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("XRust")
                    .font(.system(size: 26, weight: .bold))
                    .foregroundColor(M3Color.onSurface)
                Text(vpn.stats.coreVersion)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundColor(M3Color.onSurfaceVariant)
            }
            Spacer()
            Text(vpn.settings.routingMode.title)
                .font(.system(size: 12, weight: .semibold))
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(M3Color.primaryContainer)
                .foregroundColor(M3Color.onPrimaryContainer)
                .clipShape(Capsule())
        }
        .padding(.vertical, 4)
    }

    private var connectHeroCard: some View {
        M3Card(elevated: true, padding: 24) {
            VStack(spacing: 16) {
                Button {
                    vpn.toggleConnection()
                } label: {
                    ZStack {
                        Circle()
                            .fill(heroHaloColor.opacity(0.20))
                            .frame(width: 148, height: 148)
                        Circle()
                            .fill(heroButtonColor)
                            .frame(width: 116, height: 116)
                            .shadow(color: heroButtonColor.opacity(0.32), radius: 14, y: 6)
                        if vpn.status == .connecting || vpn.status == .reasserting {
                            ProgressView()
                                .progressViewStyle(CircularProgressViewStyle(tint: heroIconColor))
                                .scaleEffect(1.4)
                        } else {
                            Image(systemName: "power")
                                .font(.system(size: 42, weight: .semibold))
                                .foregroundColor(heroIconColor)
                        }
                    }
                }
                .buttonStyle(.plain)

                VStack(spacing: 4) {
                    Text(statusTitle)
                        .font(.system(size: 20, weight: .semibold))
                        .foregroundColor(M3Color.onSurface)
                    if vpn.status == .connected {
                        HStack(spacing: 8) {
                            Text(M3Format.duration(vpn.stats.uptimeSeconds))
                                .font(.system(size: 14, weight: .medium, design: .monospaced))
                                .foregroundColor(M3Color.onSurfaceVariant)
                            if vpn.stats.memoryBytes > 0 {
                                Text("·")
                                    .foregroundColor(M3Color.outline)
                                Text("RAM \(M3Format.bytes(Int64(vpn.stats.memoryBytes)))")
                                    .font(.system(size: 13, weight: .medium))
                                    .foregroundColor(M3Color.onSurfaceVariant)
                            }
                        }
                    } else {
                        Text(statusSubtitle)
                            .font(.system(size: 13))
                            .foregroundColor(M3Color.onSurfaceVariant)
                    }
                }
            }
            .frame(maxWidth: .infinity)
        }
    }

    private func errorBanner(_ message: String) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundColor(M3Color.error)
            Text(message)
                .font(.system(size: 13))
                .foregroundColor(M3Color.onErrorContainer)
            Spacer()
            Button {
                vpn.lastError = nil
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundColor(M3Color.onErrorContainer)
            }
        }
        .padding(14)
        .background(M3Color.errorContainer)
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private var activeServerCard: some View {
        Button(action: onOpenServers) {
            M3Card {
                HStack(spacing: 14) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .fill(M3Color.primaryContainer)
                            .frame(width: 44, height: 44)
                        Image(systemName: "globe")
                            .font(.system(size: 20, weight: .medium))
                            .foregroundColor(M3Color.onPrimaryContainer)
                    }

                    VStack(alignment: .leading, spacing: 3) {
                        Text(vpn.selectedProfile?.name ?? "Сервер не выбран")
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundColor(M3Color.onSurface)
                            .lineLimit(1)
                        if let p = vpn.selectedProfile {
                            Text("\(p.transportBadge) · \(p.server):\(p.port)")
                                .font(.system(size: 12))
                                .foregroundColor(M3Color.onSurfaceVariant)
                                .lineLimit(1)
                        } else {
                            Text("Нажмите, чтобы добавить подписку или vless://")
                                .font(.system(size: 12))
                                .foregroundColor(M3Color.onSurfaceVariant)
                        }
                    }

                    Spacer()

                    if let ms = vpn.selectedProfile?.latencyMs {
                        Text(ms >= 0 ? "\(ms) ms" : "err")
                            .font(.system(size: 12, weight: .semibold, design: .monospaced))
                            .foregroundColor(M3Format.latencyColor(ms))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(M3Color.surfaceContainerHigh)
                            .clipShape(Capsule())
                    }

                    Image(systemName: "chevron.right")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundColor(M3Color.onSurfaceVariant)
                }
            }
        }
        .buttonStyle(.plain)
    }

    private var trafficStatsRow: some View {
        HStack(spacing: 12) {
            M3Card(padding: 14) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.down.circle.fill")
                            .foregroundColor(M3Color.primary)
                        Text("Загрузка")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(M3Color.onSurfaceVariant)
                    }
                    Text(M3Format.speed(vpn.downloadSpeedBps))
                        .font(.system(size: 17, weight: .bold, design: .monospaced))
                        .foregroundColor(M3Color.onSurface)
                    Text("Всего: \(M3Format.bytes(vpn.stats.downlinkBytes))")
                        .font(.system(size: 11))
                        .foregroundColor(M3Color.onSurfaceVariant)
                }
            }

            M3Card(padding: 14) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.up.circle.fill")
                            .foregroundColor(M3Color.success)
                        Text("Отдача")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(M3Color.onSurfaceVariant)
                    }
                    Text(M3Format.speed(vpn.uploadSpeedBps))
                        .font(.system(size: 17, weight: .bold, design: .monospaced))
                        .foregroundColor(M3Color.onSurface)
                    Text("Всего: \(M3Format.bytes(vpn.stats.uplinkBytes))")
                        .font(.system(size: 11))
                        .foregroundColor(M3Color.onSurfaceVariant)
                }
            }
        }
    }

    private var memoryCard: some View {
        let extMB = Double(vpn.stats.memoryBytes) / (1024.0 * 1024.0)
        let appMB = Double(vpn.appMemoryBytes) / (1024.0 * 1024.0)
        let limitMB = 50.0
        let ratio = min(1.0, extMB / limitMB)
        let barColor: Color = extMB > 40 ? M3Color.error : (extMB > 30 ? M3Color.warning : M3Color.primary)

        return M3Card(padding: 14) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    HStack(spacing: 6) {
                        Image(systemName: "memorychip")
                            .foregroundColor(M3Color.primary)
                        Text("Потребление ОЗУ")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundColor(M3Color.onSurface)
                    }
                    Spacer()
                    Text(String(format: "UI: %.1f МБ", appMB))
                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                        .foregroundColor(M3Color.onSurfaceVariant)
                }

                HStack {
                    Text("Ядро (PacketTunnel)")
                        .font(.system(size: 12))
                        .foregroundColor(M3Color.onSurfaceVariant)
                    Spacer()
                    if vpn.status == .connected && vpn.stats.memoryBytes > 0 {
                        Text(String(format: "%.1f / %.0f МБ", extMB, limitMB))
                            .font(.system(size: 13, weight: .bold, design: .monospaced))
                            .foregroundColor(barColor)
                    } else if vpn.status == .connected {
                        Text("Ожидание IPC...")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(M3Color.warning)
                    } else if vpn.status == .connecting || vpn.status == .reasserting {
                        Text("Запуск...")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(M3Color.primary)
                    } else {
                        Text("Не запущено")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(M3Color.onSurfaceVariant)
                    }
                }

                ProgressView(value: vpn.status == .connected ? ratio : 0)
                    .tint(barColor)
            }
        }
    }

    private var routingModeCard: some View {
        M3Card {
            VStack(alignment: .leading, spacing: 10) {
                Text("Маршрутизация")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(M3Color.onSurface)
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(RoutingMode.allCases) { mode in
                            M3FilterChip(
                                title: mode.title,
                                selected: vpn.settings.routingMode == mode
                            ) {
                                vpn.applySettings { $0.routingMode = mode }
                            }
                        }
                    }
                }
                Text(vpn.settings.routingMode.subtitle)
                    .font(.system(size: 12))
                    .foregroundColor(M3Color.onSurfaceVariant)
            }
        }
    }

    private var quickBatteryCard: some View {
        M3Card {
            Toggle(isOn: Binding(
                get: { vpn.settings.pauseOnScreenOff },
                set: { val in vpn.applySettings { $0.pauseOnScreenOff = val } }
            )) {
                HStack(spacing: 12) {
                    Image(systemName: "moon.zzz.fill")
                        .font(.system(size: 18))
                        .foregroundColor(M3Color.primary)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Пауза на выключенном экране")
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundColor(M3Color.onSurface)
                        Text("Приостанавливает TUN при сне устройства")
                            .font(.system(size: 12))
                            .foregroundColor(M3Color.onSurfaceVariant)
                    }
                }
            }
            .tint(M3Color.primary)
        }
    }

    private var heroButtonColor: Color {
        switch vpn.status {
        case .connected:
            return vpn.stats.isPaused ? M3Color.warning : M3Color.success
        case .connecting, .reasserting:
            return M3Color.primary
        default:
            return M3Color.primaryContainer
        }
    }

    private var heroHaloColor: Color {
        switch vpn.status {
        case .connected:
            return vpn.stats.isPaused ? M3Color.warning : M3Color.success
        case .connecting, .reasserting:
            return M3Color.primary
        default:
            return M3Color.primary
        }
    }

    private var heroIconColor: Color {
        switch vpn.status {
        case .connected, .connecting, .reasserting:
            return .white
        default:
            return M3Color.onPrimaryContainer
        }
    }

    private var statusTitle: String {
        switch vpn.status {
        case .connected:
            return vpn.stats.isPaused ? "На паузе (сон)" : "Подключено"
        case .connecting:
            return "Подключение..."
        case .reasserting:
            return "Переподключение..."
        case .disconnecting:
            return "Отключение..."
        default:
            return "Отключено"
        }
    }

    private var statusSubtitle: String {
        vpn.selectedProfile == nil ? "Добавьте сервер для подключения" : "Нажмите кнопку для запуска XRUST"
    }
}

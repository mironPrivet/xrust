import SwiftUI

struct SettingsView: View {
    @EnvironmentObject var vpn: VPNManager

    private let dnsPresets = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "77.88.8.8"]
    private let mtuOptions = [1280, 1400, 1500]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Настройки")
                    .font(.system(size: 26, weight: .bold))
                    .foregroundColor(M3Color.onSurface)
                    .padding(.vertical, 4)

                M3SectionHeader(title: "Туннель и батарея")
                M3Card {
                    VStack(spacing: 14) {
                        Toggle(isOn: Binding(
                            get: { vpn.settings.pauseOnScreenOff },
                            set: { val in vpn.applySettings { $0.pauseOnScreenOff = val } }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Пауза туннеля при сне экрана")
                                    .font(.system(size: 15, weight: .medium))
                                    .foregroundColor(M3Color.onSurface)
                                Text("Ставит tun2proxy на паузу в sleep() и мгновенно возобновляет в wake()")
                                    .font(.system(size: 12))
                                    .foregroundColor(M3Color.onSurfaceVariant)
                            }
                        }
                        .tint(M3Color.primary)

                        Divider().background(M3Color.outlineVariant.opacity(0.4))

                        Toggle(isOn: Binding(
                            get: { vpn.settings.disconnectOnSleep },
                            set: { val in vpn.applySettings { $0.disconnectOnSleep = val } }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Полное отключение при сне (iOS)")
                                    .font(.system(size: 15, weight: .medium))
                                    .foregroundColor(M3Color.onSurface)
                                Text("Системный флаг disconnectOnSleep (переподключение при разблокировке)")
                                    .font(.system(size: 12))
                                    .foregroundColor(M3Color.onSurfaceVariant)
                            }
                        }
                        .tint(M3Color.primary)

                        Divider().background(M3Color.outlineVariant.opacity(0.4))

                        Toggle(isOn: Binding(
                            get: { vpn.settings.autoReconnect },
                            set: { val in vpn.applySettings { $0.autoReconnect = val } }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Автопереподключение (On-Demand)")
                                    .font(.system(size: 15, weight: .medium))
                                    .foregroundColor(M3Color.onSurface)
                                Text("Автоматически поднимает VPN при смене сети или пробуждении")
                                    .font(.system(size: 12))
                                    .foregroundColor(M3Color.onSurfaceVariant)
                            }
                        }
                        .tint(M3Color.primary)
                    }
                }

                M3SectionHeader(title: "Сеть и маршрутизация")
                M3Card {
                    VStack(alignment: .leading, spacing: 14) {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Режим маршрутизации")
                                .font(.system(size: 14, weight: .medium))
                                .foregroundColor(M3Color.onSurface)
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

                        Divider().background(M3Color.outlineVariant.opacity(0.4))

                        VStack(alignment: .leading, spacing: 8) {
                            Text("DNS сервер")
                                .font(.system(size: 14, weight: .medium))
                                .foregroundColor(M3Color.onSurface)
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 8) {
                                    ForEach(dnsPresets, id: \.self) { dns in
                                        M3FilterChip(
                                            title: dns,
                                            selected: vpn.settings.dnsServer == dns
                                        ) {
                                            vpn.applySettings { $0.dnsServer = dns }
                                        }
                                    }
                                }
                            }
                        }

                        Divider().background(M3Color.outlineVariant.opacity(0.4))

                        VStack(alignment: .leading, spacing: 8) {
                            Text("MTU туннеля")
                                .font(.system(size: 14, weight: .medium))
                                .foregroundColor(M3Color.onSurface)
                            HStack(spacing: 8) {
                                ForEach(mtuOptions, id: \.self) { mtu in
                                    M3FilterChip(
                                        title: "\(mtu)",
                                        selected: vpn.settings.mtu == mtu
                                    ) {
                                        vpn.applySettings { $0.mtu = mtu }
                                    }
                                }
                            }
                        }

                        Divider().background(M3Color.outlineVariant.opacity(0.4))

                        Toggle(isOn: Binding(
                            get: { vpn.settings.ipv6Enabled },
                            set: { val in vpn.applySettings { $0.ipv6Enabled = val } }
                        )) {
                            Text("Поддержка IPv6 в туннеле")
                                .font(.system(size: 15, weight: .medium))
                                .foregroundColor(M3Color.onSurface)
                        }
                        .tint(M3Color.primary)
                    }
                }

                M3SectionHeader(title: "Логирование")
                M3Card {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Уровень логов ядра XRUST")
                            .font(.system(size: 14, weight: .medium))
                            .foregroundColor(M3Color.onSurface)
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 8) {
                                ForEach(CoreLogLevel.allCases) { level in
                                    M3FilterChip(
                                        title: level.title,
                                        selected: vpn.settings.logLevel == level
                                    ) {
                                        vpn.applySettings { $0.logLevel = level }
                                    }
                                }
                            }
                        }
                    }
                }

                M3SectionHeader(title: "Оформление (Material 3)")
                M3Card {
                    HStack(spacing: 8) {
                        ForEach(AppThemeMode.allCases) { mode in
                            M3FilterChip(
                                title: mode.title,
                                selected: vpn.settings.themeMode == mode
                            ) {
                                vpn.applySettings { $0.themeMode = mode }
                            }
                        }
                    }
                }

                M3SectionHeader(title: "О приложении")
                M3Card {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("Ядро")
                                .foregroundColor(M3Color.onSurfaceVariant)
                            Spacer()
                            Text(vpn.stats.coreVersion)
                                .font(.system(size: 14, weight: .semibold, design: .monospaced))
                                .foregroundColor(M3Color.onSurface)
                        }
                        HStack {
                            Text("Версия приложения")
                                .foregroundColor(M3Color.onSurfaceVariant)
                            Spacer()
                            Text("1.0.0 (iOS Material 3)")
                                .font(.system(size: 14, weight: .medium))
                                .foregroundColor(M3Color.onSurface)
                        }
                    }
                    .font(.system(size: 14))
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, 24)
        }
        .background(M3Color.surface)
    }
}

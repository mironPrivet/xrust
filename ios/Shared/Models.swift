import Foundation

enum ProxyProtocol: String, Codable, CaseIterable {
    case vless
    case shadowsocks
    case hysteria2
    case rawJson

    var displayName: String {
        switch self {
        case .vless: return "VLESS"
        case .shadowsocks: return "Shadowsocks"
        case .hysteria2: return "Hysteria2"
        case .rawJson: return "Xray JSON"
        }
    }
}

struct ProxyProfile: Identifiable, Codable, Equatable, Hashable {
    var id: UUID = UUID()
    var name: String
    var subscriptionId: UUID?
    var proto: ProxyProtocol
    var server: String
    var port: Int
    var rawURI: String
    var rawJSON: String?

    // VLESS fields
    var uuid: String?
    var flow: String?
    var encryption: String?
    var security: String?       // reality | tls | none
    var sni: String?
    var fingerprint: String?
    var publicKey: String?
    var shortId: String?
    var spiderX: String?
    var alpn: [String]?
    var allowInsecure: Bool?

    // Transport fields
    var network: String?        // tcp | ws | grpc | xhttp | httpupgrade
    var path: String?
    var host: String?
    var serviceName: String?
    var xhttpMode: String?
    var xhttpExtra: String?

    // Shadowsocks / Hysteria2 fields
    var method: String?
    var password: String?
    var obfs: String?
    var obfsPassword: String?

    // Runtime metadata (not critical if nil)
    var latencyMs: Int?

    var transportBadge: String {
        var parts = [proto.displayName]
        if let sec = security?.uppercased(), !sec.isEmpty, sec != "NONE" {
            parts.append(sec)
        }
        if let net = network?.uppercased(), !net.isEmpty, net != "TCP" {
            parts.append(net)
        } else if let fl = flow, !fl.isEmpty {
            parts.append("VISION")
        }
        return parts.joined(separator: " · ")
    }
}

struct Subscription: Identifiable, Codable, Equatable {
    var id: UUID = UUID()
    var name: String
    var url: String
    var updatedAt: Date?
    var uploadBytes: Int64?
    var downloadBytes: Int64?
    var totalBytes: Int64?
    var expireTimestamp: Int64?
}

enum RoutingMode: String, Codable, CaseIterable, Identifiable {
    case global = "global"
    case bypassRU = "bypass_ru"
    case direct = "direct"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .global: return "Глобальный"
        case .bypassRU: return "Без РФ"
        case .direct: return "Напрямую"
        }
    }

    var subtitle: String {
        switch self {
        case .global: return "Весь трафик через прокси"
        case .bypassRU: return "РФ-сайты и локальная сеть напрямую"
        case .direct: return "Весь трафик напрямую (тест)"
        }
    }
}

enum CoreLogLevel: String, Codable, CaseIterable, Identifiable {
    case debug
    case info
    case warning
    case error
    case none

    var id: String { rawValue }

    var title: String {
        rawValue.capitalized
    }
}

enum AppThemeMode: String, Codable, CaseIterable, Identifiable {
    case system
    case light
    case dark

    var id: String { rawValue }

    var title: String {
        switch self {
        case .system: return "Системная"
        case .light: return "Светлая"
        case .dark: return "Тёмная"
        }
    }
}

struct AppSettings: Codable, Equatable {
    var pauseOnScreenOff: Bool = true
    var disconnectOnSleep: Bool = false
    var autoReconnect: Bool = false
    var routingMode: RoutingMode = .bypassRU
    var dnsServer: String = "1.1.1.1"
    var mtu: Int = 1500
    var ipv6Enabled: Bool = false
    var logLevel: CoreLogLevel = .warning
    var themeMode: AppThemeMode = .system
    var selectedProfileId: UUID? = nil

    static func load() -> AppSettings {
        guard let data = try? Data(contentsOf: AppGroup.settingsURL),
              let decoded = try? JSONDecoder().decode(AppSettings.self, from: data)
        else {
            return AppSettings()
        }
        return decoded
    }

    func save() {
        if let data = try? JSONEncoder().encode(self) {
            try? data.write(to: AppGroup.settingsURL, options: .atomic)
        }
    }
}

struct TunnelStatsSnapshot: Codable, Equatable {
    var uplinkBytes: Int64 = 0
    var downlinkBytes: Int64 = 0
    var memoryBytes: UInt64 = 0
    var uptimeSeconds: Int = 0
    var isPaused: Bool = false
    var coreVersion: String = "XRUST Core 26.11.9"
}

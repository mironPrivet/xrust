import Darwin
import Foundation
import Network
import NetworkExtension
import SwiftUI
import UIKit

@MainActor
final class VPNManager: ObservableObject {
    @Published var status: NEVPNStatus = .disconnected
    @Published var profiles: [ProxyProfile] = []
    @Published var subscriptions: [Subscription] = []
    @Published var settings: AppSettings = AppSettings.load()
    @Published var stats: TunnelStatsSnapshot = TunnelStatsSnapshot()
    @Published var appMemoryBytes: UInt64 = 0
    @Published var uploadSpeedBps: Double = 0
    @Published var downloadSpeedBps: Double = 0
    @Published var lastError: String? = nil
    @Published var extensionLogs: [String] = []
    @Published var isUpdatingSubscriptions: Bool = false
    @Published var isPingingAll: Bool = false
    private var previousStatus: NEVPNStatus = .disconnected

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var statsTimer: Timer?
    private var prevUplink: Int64 = 0
    private var prevDownlink: Int64 = 0
    private var prevPollTime: Date?
    private var loggedIPCOnce: Bool = false

    var selectedProfile: ProxyProfile? {
        if let id = settings.selectedProfileId,
           let found = profiles.first(where: { $0.id == id }) {
            return found
        }
        return profiles.first
    }

    var isConnectedOrConnecting: Bool {
        status == .connected || status == .connecting || status == .reasserting
    }

    init() {
        loadProfiles()
        loadSubscriptions()
        Task {
            await loadVPNManager()
        }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.syncStatus()
            }
        }
        startStatsPolling()
    }

    deinit {
        if let obs = statusObserver {
            NotificationCenter.default.removeObserver(obs)
        }
        statsTimer?.invalidate()
    }

    // MARK: - VPN Lifecycle

    func loadVPNManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first {
                self.manager = existing
            } else {
                self.manager = makeDefaultManager()
            }
            syncStatus()
        } catch {
            AppGroup.appendTunnelLog("error", "loadAllFromPreferences failed: \(error.localizedDescription)")
        }
    }

    private func makeDefaultManager() -> NETunnelProviderManager {
        let mgr = NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = AppGroup.tunnelBundleID
        proto.serverAddress = "XRust"
        proto.disconnectOnSleep = settings.disconnectOnSleep
        mgr.protocolConfiguration = proto
        mgr.localizedDescription = "XRust"
        mgr.isEnabled = true
        return mgr
    }

    private func statusName(_ s: NEVPNStatus) -> String {
        switch s {
        case .invalid: return "invalid"
        case .disconnected: return "disconnected"
        case .connecting: return "connecting"
        case .connected: return "connected"
        case .reasserting: return "reasserting"
        case .disconnecting: return "disconnecting"
        @unknown default: return "unknown(\(s.rawValue))"
        }
    }

    private func syncStatus() {
        let newStatus = manager?.connection.status ?? .disconnected
        let changed = newStatus != previousStatus
        let wasActive = previousStatus == .connecting || previousStatus == .connected || previousStatus == .reasserting
        previousStatus = newStatus
        status = newStatus

        if changed {
            AppGroup.appendTunnelLog("info", "VPN status -> \(statusName(newStatus)) (ext=\(AppGroup.tunnelBundleID))")
        }

        if newStatus == .connected {
            loggedIPCOnce = false
            pollStats()
            fetchExtensionLogs()
        } else if newStatus == .disconnected {
            uploadSpeedBps = 0
            downloadSpeedBps = 0
            stats.isPaused = false
            stats.uptimeSeconds = 0
            stats.memoryBytes = 0
            prevPollTime = nil
            loggedIPCOnce = false
            if wasActive, let conn = manager?.connection {
                conn.fetchLastDisconnectError { [weak self] err in
                    guard let err else { return }
                    let msg = err.localizedDescription
                    AppGroup.appendTunnelLog("error", "VPN disconnected: \(msg)")
                    Task { @MainActor in
                        self?.lastError = msg
                    }
                }
            }
        }
    }

    func toggleConnection() {
        if isConnectedOrConnecting {
            disconnect()
        } else {
            connect()
        }
    }

    func connect() {
        lastError = nil
        guard let profile = selectedProfile else {
            lastError = "Сначала добавьте и выберите сервер во вкладке «Серверы»."
            return
        }

        Task {
            do {
                settings.selectedProfileId = profile.id
                settings.save()

                let configJSON = try XrayConfigBuilder.buildJSON(profile: profile, settings: settings)
                try configJSON.write(to: AppGroup.activeConfigURL, atomically: true, encoding: .utf8)
                AppGroup.appendTunnelLog("info", "Prepared XRUST config for \(profile.name) (\(profile.transportBadge))")

                let mgr = manager ?? makeDefaultManager()
                let proto = (mgr.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
                proto.providerBundleIdentifier = AppGroup.tunnelBundleID
                proto.serverAddress = "\(profile.server):\(profile.port)"
                proto.disconnectOnSleep = settings.disconnectOnSleep
                proto.providerConfiguration = [
                    "profileName": profile.name,
                    "configJSON": configJSON,
                    "pauseOnScreenOff": settings.pauseOnScreenOff,
                    "mtu": settings.mtu,
                    "dnsServer": settings.dnsServer,
                    "ipv6Enabled": settings.ipv6Enabled
                ]
                mgr.protocolConfiguration = proto
                mgr.localizedDescription = "XRust"
                mgr.isEnabled = true
                mgr.isOnDemandEnabled = settings.autoReconnect
                if settings.autoReconnect {
                    let rule = NEOnDemandRuleConnect()
                    rule.interfaceTypeMatch = .any
                    mgr.onDemandRules = [rule]
                } else {
                    mgr.onDemandRules = []
                }

                try await mgr.saveToPreferences()
                try await mgr.loadFromPreferences()
                self.manager = mgr

                prevUplink = 0
                prevDownlink = 0
                prevPollTime = Date()
                try mgr.connection.startVPNTunnel(options: ["configJSON": configJSON as NSString])
                syncStatus()
            } catch {
                lastError = "Ошибка запуска туннеля: \(error.localizedDescription)"
                AppGroup.appendTunnelLog("error", "startVPNTunnel failed: \(error.localizedDescription)")
            }
        }
    }

    func disconnect() {
        manager?.connection.stopVPNTunnel()
        AppGroup.appendTunnelLog("info", "User requested disconnect")
        syncStatus()
    }

    func applySettings(_ update: (inout AppSettings) -> Void) {
        update(&settings)
        settings.save()
        if status == .connected {
            // Inform extension of pauseOnScreenOff / reconnect preferences if needed.
            sendSimpleMessage("reload_settings")
        }
    }

    func selectProfile(_ profile: ProxyProfile) {
        let wasConnected = isConnectedOrConnecting
        settings.selectedProfileId = profile.id
        settings.save()
        if wasConnected {
            disconnect()
            Task {
                try? await Task.sleep(nanoseconds: 400_000_000)
                connect()
            }
        }
    }

    // MARK: - Live Stats Polling

    private func startStatsPolling() {
        statsTimer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.pollStats()
            }
        }
    }

    private func pollStats() {
        appMemoryBytes = Self.currentAppMemoryFootprint()
        guard status == .connected,
              let session = manager?.connection as? NETunnelProviderSession,
              let req = "stats".data(using: .utf8)
        else { return }

        do {
            try session.sendProviderMessage(req) { [weak self] responseData in
                guard let self else { return }
                guard let data = responseData else {
                    Task { @MainActor in
                        if !self.loggedIPCOnce {
                            self.loggedIPCOnce = true
                            AppGroup.appendTunnelLog("warn", "IPC stats returned nil from extension")
                        }
                    }
                    return
                }
                guard let snap = try? JSONDecoder().decode(TunnelStatsSnapshot.self, from: data) else {
                    return
                }
                Task { @MainActor in
                    let now = Date()
                    if let prev = self.prevPollTime {
                        let dt = max(0.2, now.timeIntervalSince(prev))
                        let dUp = max(0, snap.uplinkBytes - self.prevUplink)
                        let dDown = max(0, snap.downlinkBytes - self.prevDownlink)
                        self.uploadSpeedBps = Double(dUp) / dt
                        self.downloadSpeedBps = Double(dDown) / dt
                    }
                    self.prevUplink = snap.uplinkBytes
                    self.prevDownlink = snap.downlinkBytes
                    self.prevPollTime = now
                    self.stats = snap
                }
            }
        } catch {
            if !loggedIPCOnce {
                loggedIPCOnce = true
                AppGroup.appendTunnelLog("error", "IPC sendProviderMessage failed: \(error.localizedDescription)")
            }
        }
    }

    func fetchExtensionLogs() {
        guard status == .connected || status == .connecting || status == .reasserting,
              let session = manager?.connection as? NETunnelProviderSession,
              let req = "logs".data(using: .utf8)
        else { return }
        try? session.sendProviderMessage(req) { [weak self] data in
            guard let data, let text = String(data: data, encoding: .utf8) else { return }
            let lines = text.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
            Task { @MainActor in
                self?.extensionLogs = lines
            }
        }
    }

    private func sendSimpleMessage(_ msg: String) {
        guard let session = manager?.connection as? NETunnelProviderSession,
              let data = msg.data(using: .utf8)
        else { return }
        try? session.sendProviderMessage(data, responseHandler: nil)
    }

    // MARK: - Profiles & Subscriptions

    func importFromClipboard() async -> String {
        guard let raw = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty
        else {
            return "Буфер обмена пуст."
        }
        if raw.lowercased().hasPrefix("http://") || raw.lowercased().hasPrefix("https://") {
            return await addSubscription(name: "", urlString: raw)
        }
        let parsed = LinkParser.parseSubscriptionBody(raw)
        if parsed.isEmpty {
            return "Не удалось распознать ссылку или Xray JSON."
        }
        profiles.append(contentsOf: parsed)
        if settings.selectedProfileId == nil {
            settings.selectedProfileId = parsed.first?.id
            settings.save()
        }
        saveProfiles()
        return "Импортировано профилей: \(parsed.count)"
    }

    func addManualJSON(name: String, json: String) -> String? {
        guard var profile = LinkParser.parseSingle(json) else {
            return "Некорректный JSON конфиг."
        }
        if !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            profile.name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        profiles.append(profile)
        if settings.selectedProfileId == nil {
            settings.selectedProfileId = profile.id
            settings.save()
        }
        saveProfiles()
        return nil
    }

    func addSubscription(name: String, urlString: String) async -> String {
        let trimmedURL = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard URL(string: trimmedURL) != nil else {
            return "Некорректный URL подписки."
        }
        let subName = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? (URL(string: trimmedURL)?.host ?? "Подписка")
            : name.trimmingCharacters(in: .whitespacesAndNewlines)

        let sub = Subscription(name: subName, url: trimmedURL)
        subscriptions.append(sub)
        saveSubscriptions()
        return await refreshSubscription(sub)
    }

    func refreshSubscription(_ sub: Subscription) async -> String {
        guard let url = URL(string: sub.url) else { return "Некорректный URL" }
        isUpdatingSubscriptions = true
        defer { isUpdatingSubscriptions = false }

        do {
            var req = URLRequest(url: url)
            req.timeoutInterval = 15
            // Remnawave subscription-page returns full Xray JSON array (with balancers)
            // when requested with Happ iOS User-Agent + x-hwid / device headers.
            let hwid = UIDevice.current.identifierForVendor?.uuidString ?? "xrust-ios-device"
            req.setValue("Happ/4.12.0/ios/2606121423635", forHTTPHeaderField: "User-Agent")
            req.setValue(hwid, forHTTPHeaderField: "x-hwid")
            req.setValue("iOS", forHTTPHeaderField: "x-device-os")
            req.setValue(UIDevice.current.systemVersion, forHTTPHeaderField: "x-ver-os")
            req.setValue(UIDevice.current.model, forHTTPHeaderField: "x-device-model")
            let (data, response) = try await URLSession.shared.data(for: req)
            guard let body = String(data: data, encoding: .utf8) else {
                return "Пустой ответ подписки"
            }

            let parsed = LinkParser.parseSubscriptionBody(body, subscriptionId: sub.id)
            if parsed.isEmpty {
                return "В подписке не найдено поддерживаемых серверов."
            }

            if let idx = subscriptions.firstIndex(where: { $0.id == sub.id }) {
                subscriptions[idx].updatedAt = Date()
                if let http = response as? HTTPURLResponse {
                    let userinfo = http.value(forHTTPHeaderField: "Subscription-Userinfo")
                    let info = LinkParser.parseUserinfoHeader(userinfo)
                    subscriptions[idx].uploadBytes = info.upload
                    subscriptions[idx].downloadBytes = info.download
                    subscriptions[idx].totalBytes = info.total
                    subscriptions[idx].expireTimestamp = info.expire
                    if let titleHdr = http.value(forHTTPHeaderField: "profile-title"), !titleHdr.isEmpty {
                        if let decodedData = Data(base64Encoded: titleHdr.replacingOccurrences(of: "base64:", with: "")),
                           let decodedTitle = String(data: decodedData, encoding: .utf8) {
                            subscriptions[idx].name = decodedTitle
                        } else {
                            subscriptions[idx].name = titleHdr
                        }
                    }
                }
                saveSubscriptions()
            }

            let prevSelectedURI = selectedProfile?.rawURI
            profiles.removeAll { $0.subscriptionId == sub.id }
            profiles.append(contentsOf: parsed)
            if let prevURI = prevSelectedURI, let match = profiles.first(where: { $0.rawURI == prevURI }) {
                settings.selectedProfileId = match.id
                settings.save()
            } else if settings.selectedProfileId == nil || !profiles.contains(where: { $0.id == settings.selectedProfileId }) {
                settings.selectedProfileId = profiles.first?.id
                settings.save()
            }
            saveProfiles()
            AppGroup.appendTunnelLog("info", "Updated subscription '\(sub.name)': \(parsed.count) servers")
            return "Обновлено: \(parsed.count) серверов"
        } catch {
            AppGroup.appendTunnelLog("error", "Subscription refresh failed: \(error.localizedDescription)")
            return "Ошибка загрузки: \(error.localizedDescription)"
        }
    }

    func refreshAllSubscriptions() async {
        for sub in subscriptions {
            _ = await refreshSubscription(sub)
        }
    }

    func deleteProfile(_ profile: ProxyProfile) {
        profiles.removeAll { $0.id == profile.id }
        if settings.selectedProfileId == profile.id {
            settings.selectedProfileId = profiles.first?.id
            settings.save()
        }
        saveProfiles()
    }

    func deleteSubscription(_ sub: Subscription) {
        subscriptions.removeAll { $0.id == sub.id }
        profiles.removeAll { $0.subscriptionId == sub.id }
        if !profiles.contains(where: { $0.id == settings.selectedProfileId }) {
            settings.selectedProfileId = profiles.first?.id
            settings.save()
        }
        saveSubscriptions()
        saveProfiles()
    }

    // MARK: - TCP Latency Ping

    func pingAllProfiles() async {
        guard !isPingingAll else { return }
        isPingingAll = true
        defer { isPingingAll = false }

        await withTaskGroup(of: (UUID, Int).self) { group in
            for profile in profiles {
                group.addTask {
                    let ms = await Self.measureTCPPing(host: profile.server, port: profile.port)
                    return (profile.id, ms)
                }
            }
            for await (id, ms) in group {
                if let idx = profiles.firstIndex(where: { $0.id == id }) {
                    profiles[idx].latencyMs = ms
                }
            }
        }
        saveProfiles()
    }

    func pingProfile(_ profile: ProxyProfile) async {
        let ms = await Self.measureTCPPing(host: profile.server, port: profile.port)
        if let idx = profiles.firstIndex(where: { $0.id == profile.id }) {
            profiles[idx].latencyMs = ms
            saveProfiles()
        }
    }

    private static func measureTCPPing(host: String, port: Int) async -> Int {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)) else { return -1 }
        return await withCheckedContinuation { continuation in
            let start = Date()
            let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
            let queue = DispatchQueue(label: "icu.heavendev.xrustvpn.ping")
            var finished = false
            let finish: (Int) -> Void = { ms in
                guard !finished else { return }
                finished = true
                conn.cancel()
                continuation.resume(returning: ms)
            }

            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    let ms = Int(Date().timeIntervalSince(start) * 1000)
                    finish(max(1, ms))
                case .failed, .cancelled:
                    finish(-1)
                default:
                    break
                }
            }
            conn.start(queue: queue)
            queue.asyncAfter(deadline: .now() + 3.0) {
                finish(-1)
            }
        }
    }

    private static func currentAppMemoryFootprint() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size) / 4
        let kr = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), intPtr, &count)
            }
        }
        return kr == KERN_SUCCESS ? info.phys_footprint : 0
    }

    // MARK: - Persistence

    private func loadProfiles() {
        if let data = try? Data(contentsOf: AppGroup.profilesURL),
           let decoded = try? JSONDecoder().decode([ProxyProfile].self, from: data) {
            profiles = decoded
        }
    }

    private func saveProfiles() {
        if let data = try? JSONEncoder().encode(profiles) {
            try? data.write(to: AppGroup.profilesURL, options: .atomic)
        }
    }

    private func loadSubscriptions() {
        if let data = try? Data(contentsOf: AppGroup.subscriptionsURL),
           let decoded = try? JSONDecoder().decode([Subscription].self, from: data) {
            subscriptions = decoded
        }
    }

    private func saveSubscriptions() {
        if let data = try? JSONEncoder().encode(subscriptions) {
            try? data.write(to: AppGroup.subscriptionsURL, options: .atomic)
        }
    }
}

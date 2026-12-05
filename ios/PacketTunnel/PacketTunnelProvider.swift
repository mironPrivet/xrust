import Darwin
import Foundation
import Network
import NetworkExtension
import XRustCore

private weak var activeTunnelInstance: PacketTunnelProvider?

private let rustLogBridge: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?) -> Void = { lvlPtr, msgPtr in
    let lvl = lvlPtr.map { String(cString: $0) } ?? "info"
    let msg = msgPtr.map { String(cString: $0) } ?? ""
    activeTunnelInstance?.logFromRust(lvl, msg)
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var startedAt: Date?
    private var activeTunFD: Int32 = -1
    private var activeMTU: UInt16 = 1500
    private var pauseOnScreenOff: Bool = true
    private var pathMonitor: NWPathMonitor?
    private var lastPathStatus: Network.NWPath.Status?

    private let logLock = NSLock()
    private var memoryLogs: [String] = []
    private var activeCoreLogURL: URL = AppGroup.coreLogURL

    fileprivate func logFromRust(_ level: String, _ message: String) {
        logTunnel(level, message)
    }

    private func logTunnel(_ level: String, _ message: String) {
        AppGroup.appendTunnelLog(level, message)
        let ts = ISO8601DateFormatter().string(from: Date())
        let line = "[\(ts)] [\(level.uppercased())] [Tunnel] \(message)"
        logLock.lock()
        memoryLogs.append(line)
        if memoryLogs.count > 400 {
            memoryLogs.removeFirst(memoryLogs.count - 400)
        }
        logLock.unlock()
    }

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        activeTunnelInstance = self
        xrust_ios_set_log_callback(rustLogBridge)
        configureCABundle()

        let protoCfg = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let fileSettings = AppSettings.load()

        pauseOnScreenOff = (protoCfg?["pauseOnScreenOff"] as? Bool) ?? fileSettings.pauseOnScreenOff
        let rawMTU = (protoCfg?["mtu"] as? Int) ?? fileSettings.mtu
        let mtu = UInt16(clamping: max(1280, min(rawMTU, 9000)))
        activeMTU = mtu
        let dnsServer = (protoCfg?["dnsServer"] as? String) ?? fileSettings.dnsServer
        let ipv6Enabled = (protoCfg?["ipv6Enabled"] as? Bool) ?? fileSettings.ipv6Enabled

        // Prefer configJSON passed directly via NEVPN options / providerConfiguration
        // so the tunnel works even when App Groups are unavailable after re-signing.
        let rawConfigJSON: String? = (options?["configJSON"] as? String)
            ?? (protoCfg?["configJSON"] as? String)
            ?? (try? String(contentsOf: AppGroup.activeConfigURL, encoding: .utf8))

        guard let rawConfigJSON, !rawConfigJSON.isEmpty else {
            let err = makeError("Missing XRUST configJSON (neither providerConfiguration nor App Group file found)")
            logTunnel("error", err.localizedDescription)
            completionHandler(err)
            return
        }

        // Ensure core log file path is writable inside this extension sandbox.
        let configJSON = rewriteCoreLogPath(in: rawConfigJSON)

        // 1. Start XRUST core FIRST (without TUN) so any config/geodata error fails
        // cleanly BEFORE modifying iOS system routes or DNS.
        var errBuf = [CChar](repeating: 0, count: 1024)
        let startRC = configJSON.withCString { cStr in
            xrust_ios_start(cStr, -1, mtu, true, &errBuf, errBuf.count)
        }
        if startRC != 0 {
            let msg = String(cString: errBuf)
            let err = makeError("xrust start failed (rc=\(startRC)): \(msg)")
            logTunnel("error", err.localizedDescription)
            completionHandler(err)
            return
        }

        // 2. Apply iOS tunnel network settings only after XRUST is ready.
        let networkSettings = buildNetworkSettings(dnsServer: dnsServer, ipv6Enabled: ipv6Enabled, mtu: mtu)
        setTunnelNetworkSettings(networkSettings) { [weak self] error in
            guard let self else {
                xrust_ios_stop()
                completionHandler(error)
                return
            }
            if let error {
                self.logTunnel("error", "setTunnelNetworkSettings failed: \(error.localizedDescription)")
                xrust_ios_stop()
                self.setTunnelNetworkSettings(nil) { _ in
                    completionHandler(error)
                }
                return
            }

            guard let tunFD = self.resolveTunnelFD() else {
                let err = self.makeError("Could not obtain utun file descriptor from NEPacketTunnelFlow")
                self.logTunnel("error", err.localizedDescription)
                xrust_ios_stop()
                self.setTunnelNetworkSettings(nil) { _ in
                    completionHandler(err)
                }
                return
            }
            self.activeTunFD = tunFD

            // 3. Attach tun2proxy to the live utun fd on XRUST's shared Tokio runtime.
            var tunErrBuf = [CChar](repeating: 0, count: 512)
            let tunRC = xrust_ios_resume_tun(tunFD, mtu, true, &tunErrBuf, tunErrBuf.count)
            if tunRC != 0 {
                let msg = String(cString: tunErrBuf)
                let err = self.makeError("tun2proxy attach failed (rc=\(tunRC)): \(msg)")
                self.logTunnel("error", err.localizedDescription)
                xrust_ios_stop()
                self.setTunnelNetworkSettings(nil) { _ in
                    completionHandler(err)
                }
                return
            }

            self.startedAt = Date()
            self.startPathMonitor()
            let ver = String(cString: xrust_ios_version())
            let memMB = Double(Self.currentMemoryFootprint()) / (1024.0 * 1024.0)
            self.logTunnel(
                "info",
                String(format: "%@ started (utun fd=%d, mtu=%d, RAM=%.1f MB)", ver, tunFD, mtu, memMB)
            )
            completionHandler(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logTunnel("info", "Stopping tunnel (reason=\(reason.rawValue))")
        pathMonitor?.cancel()
        pathMonitor = nil
        xrust_ios_stop()
        activeTunFD = -1
        startedAt = nil
        // Explicitly clear tunnel network settings so iOS always restores default routes & DNS.
        setTunnelNetworkSettings(nil) { _ in
            completionHandler()
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        if pauseOnScreenOff && xrust_ios_is_running() == 1 {
            xrust_ios_pause_tun()
            logTunnel("info", "Device sleeping — TUN forwarding paused to save battery")
        }
        completionHandler()
    }

    override func wake() {
        if xrust_ios_is_running() != 1 {
            return
        }
        if xrust_ios_is_tun_paused() == 1 {
            let fd = resolveTunnelFD() ?? activeTunFD
            activeTunFD = fd
            var errBuf = [CChar](repeating: 0, count: 256)
            let rc = xrust_ios_resume_tun(fd, activeMTU, true, &errBuf, errBuf.count)
            if rc == 0 {
                logTunnel("info", "Device woke — TUN forwarding resumed (fd=\(fd))")
            } else {
                logTunnel("error", "Failed to resume TUN on wake: \(String(cString: errBuf))")
            }
        } else {
            xrust_ios_reset_connections()
            logTunnel("info", "Device woke — reset pooled outbound connections")
        }
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        let cmd = String(data: messageData, encoding: .utf8) ?? ""
        switch cmd {
        case "stats":
            var up: Int64 = 0
            var down: Int64 = 0
            _ = xrust_ios_query_stats(&up, &down)
            let uptime = startedAt.map { max(0, Int(Date().timeIntervalSince($0))) } ?? 0
            let snap = TunnelStatsSnapshot(
                uplinkBytes: up,
                downlinkBytes: down,
                memoryBytes: Self.currentMemoryFootprint(),
                uptimeSeconds: uptime,
                isPaused: xrust_ios_is_tun_paused() == 1,
                coreVersion: String(cString: xrust_ios_version())
            )
            let data = try? JSONEncoder().encode(snap)
            completionHandler?(data)

        case "logs":
            logLock.lock()
            var combined = memoryLogs
            logLock.unlock()
            if let coreText = try? String(contentsOf: activeCoreLogURL, encoding: .utf8) {
                let coreLines = coreText.split(separator: "\n", omittingEmptySubsequences: true).suffix(300).map(String.init)
                combined.append(contentsOf: coreLines)
            }
            let payload = combined.suffix(500).joined(separator: "\n").data(using: .utf8)
            completionHandler?(payload)

        case "reload_settings":
            let settings = AppSettings.load()
            pauseOnScreenOff = settings.pauseOnScreenOff
            completionHandler?(nil)

        case "reset_connections":
            xrust_ios_reset_connections()
            logTunnel("info", "Reset connections via app message")
            completionHandler?(nil)

        default:
            completionHandler?(nil)
        }
    }

    // MARK: - Helpers

    private func rewriteCoreLogPath(in json: String) -> String {
        let logURL: URL
        if FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: AppGroup.identifier) != nil {
            logURL = AppGroup.coreLogURL
        } else {
            logURL = FileManager.default.temporaryDirectory.appendingPathComponent("xrust.log")
        }
        activeCoreLogURL = logURL
        guard let data = json.data(using: .utf8),
              var obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return json }

        var logObj = (obj["log"] as? [String: Any]) ?? [:]
        let level = (logObj["loglevel"] as? String ?? "warning").lowercased()
        if level != "none" {
            logObj["access"] = logURL.path
            logObj["error"] = logURL.path
            obj["log"] = logObj
        }
        if let updated = try? JSONSerialization.data(withJSONObject: obj, options: []),
           let str = String(data: updated, encoding: .utf8) {
            return str
        }
        return json
    }

    private func configureCABundle() {
        if let certPath = Bundle.main.path(forResource: "cacert", ofType: "pem") {
            setenv("SSL_CERT_FILE", certPath, 1)
        }
        if let resPath = Bundle.main.resourcePath {
            setenv("XRAY_LOCATION_ASSET", resPath, 1)
        }
    }

    private func buildNetworkSettings(dnsServer: String, ipv6Enabled: Bool, mtu: UInt16) -> NEPacketTunnelNetworkSettings {
        let tunnelSettings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "172.19.0.2")
        tunnelSettings.mtu = NSNumber(value: mtu)

        let ipv4 = NEIPv4Settings(addresses: ["172.19.0.1"], subnetMasks: ["255.255.255.252"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        ipv4.excludedRoutes = [
            NEIPv4Route(destinationAddress: "127.0.0.1", subnetMask: "255.255.255.255")
        ]
        tunnelSettings.ipv4Settings = ipv4

        if ipv6Enabled {
            let ipv6 = NEIPv6Settings(addresses: ["fd00::1"], networkPrefixLengths: [126])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            tunnelSettings.ipv6Settings = ipv6
        }

        let trimmedDNS = dnsServer.trimmingCharacters(in: .whitespacesAndNewlines)
        let dns = NEDNSSettings(servers: [trimmedDNS.isEmpty ? "1.1.1.1" : trimmedDNS])
        dns.matchDomains = [""]
        tunnelSettings.dnsSettings = dns

        return tunnelSettings
    }

    private struct SockAddrCtl {
        var sc_len: UInt8 = 0
        var sc_family: UInt8 = 0
        var ss_sysaddr: UInt16 = 0
        var sc_id: UInt32 = 0
        var sc_unit: UInt32 = 0
        var sc_reserved: (UInt32, UInt32, UInt32, UInt32, UInt32) = (0, 0, 0, 0, 0)
    }

    private func resolveTunnelFD() -> Int32? {
        if let fd = packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32, fd >= 0 {
            return fd
        }
        let afSystem: UInt8 = 32
        let sysprotoControl: Int32 = 2
        let utunOptIfname: Int32 = 2
        for fd: Int32 in 0..<1024 {
            var addr = SockAddrCtl()
            var len = socklen_t(MemoryLayout<SockAddrCtl>.size)
            let ok = withUnsafeMutablePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    getpeername(fd, sa, &len) == 0
                }
            }
            if ok && addr.sc_family == afSystem {
                var ifName = [CChar](repeating: 0, count: Int(IFNAMSIZ))
                var ifLen = socklen_t(ifName.count)
                if getsockopt(fd, sysprotoControl, utunOptIfname, &ifName, &ifLen) == 0 {
                    let name = String(cString: ifName)
                    if name.hasPrefix("utun") {
                        return fd
                    }
                }
            }
        }
        return nil
    }

    private func startPathMonitor() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            if let prev = self.lastPathStatus, prev != path.status, path.status == .satisfied {
                xrust_ios_reset_connections()
                self.logTunnel("info", "Network path changed — reset outbound connections")
            }
            self.lastPathStatus = path.status
        }
        monitor.start(queue: DispatchQueue(label: "icu.heavendev.xrustvpn.path"))
        pathMonitor = monitor
    }

    private static func currentMemoryFootprint() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size) / 4
        let kr = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), intPtr, &count)
            }
        }
        return kr == KERN_SUCCESS ? info.phys_footprint : 0
    }

    private func makeError(_ message: String) -> NSError {
        NSError(domain: "icu.heavendev.xrustvpn", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}

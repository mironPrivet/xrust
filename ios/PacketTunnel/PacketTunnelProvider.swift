import Darwin
import Foundation
import Network
import NetworkExtension
import XRustCore

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var startedAt: Date?
    private var activeTunFD: Int32 = -1
    private var activeMTU: UInt16 = 1500
    private var pauseOnScreenOff: Bool = true
    private var pathMonitor: NWPathMonitor?
    private var lastPathStatus: Network.NWPath.Status?

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        configureCABundle()

        let settings = AppSettings.load()
        pauseOnScreenOff = settings.pauseOnScreenOff
        let mtu = UInt16(clamping: max(1280, min(settings.mtu, 9000)))
        activeMTU = mtu

        guard let configJSON = try? String(contentsOf: AppGroup.activeConfigURL, encoding: .utf8),
              !configJSON.isEmpty
        else {
            let err = makeError("Missing active_config.json in App Group")
            AppGroup.appendTunnelLog("error", err.localizedDescription)
            completionHandler(err)
            return
        }

        let networkSettings = buildNetworkSettings(settings: settings, mtu: mtu)
        setTunnelNetworkSettings(networkSettings) { [weak self] error in
            guard let self else {
                completionHandler(error)
                return
            }
            if let error {
                AppGroup.appendTunnelLog("error", "setTunnelNetworkSettings failed: \(error.localizedDescription)")
                completionHandler(error)
                return
            }

            guard let tunFD = self.resolveTunnelFD() else {
                let err = self.makeError("Could not obtain utun file descriptor from NEPacketTunnelFlow")
                AppGroup.appendTunnelLog("error", err.localizedDescription)
                completionHandler(err)
                return
            }
            self.activeTunFD = tunFD

            var errBuf = [CChar](repeating: 0, count: 512)
            let rc = configJSON.withCString { cStr in
                xrust_ios_start(cStr, tunFD, mtu, true, &errBuf, errBuf.count)
            }
            if rc != 0 {
                let msg = String(cString: errBuf)
                let err = self.makeError("xrust_ios_start failed (rc=\(rc)): \(msg)")
                AppGroup.appendTunnelLog("error", err.localizedDescription)
                completionHandler(err)
                return
            }

            self.startedAt = Date()
            self.startPathMonitor()
            let ver = String(cString: xrust_ios_version())
            let memMB = Double(Self.currentMemoryFootprint()) / (1024.0 * 1024.0)
            AppGroup.appendTunnelLog(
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
        AppGroup.appendTunnelLog("info", "Stopping tunnel (reason=\(reason.rawValue))")
        pathMonitor?.cancel()
        pathMonitor = nil
        xrust_ios_stop()
        activeTunFD = -1
        startedAt = nil
        completionHandler()
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        let settings = AppSettings.load()
        pauseOnScreenOff = settings.pauseOnScreenOff
        if pauseOnScreenOff && xrust_ios_is_running() == 1 {
            xrust_ios_pause_tun()
            AppGroup.appendTunnelLog("info", "Device sleeping — TUN forwarding paused to save battery")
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
                AppGroup.appendTunnelLog("info", "Device woke — TUN forwarding resumed (fd=\(fd))")
            } else {
                AppGroup.appendTunnelLog("error", "Failed to resume TUN on wake: \(String(cString: errBuf))")
            }
        } else {
            xrust_ios_reset_connections()
            AppGroup.appendTunnelLog("info", "Device woke — reset pooled outbound connections")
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

        case "reload_settings":
            let settings = AppSettings.load()
            pauseOnScreenOff = settings.pauseOnScreenOff
            completionHandler?(nil)

        case "reset_connections":
            xrust_ios_reset_connections()
            AppGroup.appendTunnelLog("info", "Reset connections via app message")
            completionHandler?(nil)

        default:
            completionHandler?(nil)
        }
    }

    // MARK: - Helpers

    private func configureCABundle() {
        if let certPath = Bundle.main.path(forResource: "cacert", ofType: "pem") {
            setenv("SSL_CERT_FILE", certPath, 1)
        }
    }

    private func buildNetworkSettings(settings: AppSettings, mtu: UInt16) -> NEPacketTunnelNetworkSettings {
        let tunnelSettings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "172.19.0.2")
        tunnelSettings.mtu = NSNumber(value: mtu)

        let ipv4 = NEIPv4Settings(addresses: ["172.19.0.1"], subnetMasks: ["255.255.255.252"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        tunnelSettings.ipv4Settings = ipv4

        if settings.ipv6Enabled {
            let ipv6 = NEIPv6Settings(addresses: ["fd00::1"], networkPrefixLengths: [126])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            tunnelSettings.ipv6Settings = ipv6
        }

        let dnsServer = settings.dnsServer.trimmingCharacters(in: .whitespacesAndNewlines)
        let dns = NEDNSSettings(servers: [dnsServer.isEmpty ? "1.1.1.1" : dnsServer])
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
        // Fallback: scan open file descriptors for a Darwin utun control socket (AF_SYSTEM = 32).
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
                AppGroup.appendTunnelLog("info", "Network path changed — reset outbound connections")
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

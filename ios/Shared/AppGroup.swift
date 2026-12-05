import Foundation

enum AppGroup {
    private static var mainAppBundleID: String {
        let bid = Bundle.main.bundleIdentifier ?? "icu.heavendev.xrustvpn"
        if bid.hasSuffix(".tunnel") {
            return String(bid.dropLast(".tunnel".count))
        }
        return bid
    }

    static var identifier: String {
        let dynamicGroup = "group.\(mainAppBundleID)"
        if FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: dynamicGroup) != nil {
            return dynamicGroup
        }
        return "group.icu.heavendev.xrustvpn"
    }

    static var tunnelBundleID: String {
        if let plugInsURL = Bundle.main.builtInPlugInsURL,
           let contents = try? FileManager.default.contentsOfDirectory(at: plugInsURL, includingPropertiesForKeys: nil) {
            for url in contents where url.pathExtension == "appex" {
                if let bundle = Bundle(url: url), let bid = bundle.bundleIdentifier, !bid.isEmpty {
                    return bid
                }
            }
        }
        return "\(mainAppBundleID).tunnel"
    }

    static var containerURL: URL {
        if let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: identifier) {
            return url
        }
        return FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    }

    static var defaults: UserDefaults {
        UserDefaults(suiteName: identifier) ?? .standard
    }

    static var activeConfigURL: URL {
        containerURL.appendingPathComponent("active_config.json")
    }

    static var coreLogURL: URL {
        containerURL.appendingPathComponent("xrust.log")
    }

    static var tunnelLogURL: URL {
        containerURL.appendingPathComponent("tunnel.log")
    }

    static var settingsURL: URL {
        containerURL.appendingPathComponent("settings.json")
    }

    static var profilesURL: URL {
        containerURL.appendingPathComponent("profiles.json")
    }

    static var subscriptionsURL: URL {
        containerURL.appendingPathComponent("subscriptions.json")
    }

    private static let logQueue = DispatchQueue(label: "icu.heavendev.xrustvpn.log")
    private static let dateFormatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withFullDate, .withTime, .withColonSeparatorInTime, .withFractionalSeconds]
        return f
    }()

    static func appendTunnelLog(_ level: String, _ message: String) {
        let ts = dateFormatter.string(from: Date())
        let line = "[\(ts)] [\(level.uppercased())] [Tunnel] \(message)\n"
        logQueue.async {
            let url = tunnelLogURL
            if let data = line.data(using: .utf8) {
                if FileManager.default.fileExists(atPath: url.path) {
                    if let handle = try? FileHandle(forWritingTo: url) {
                        defer { try? handle.close() }
                        _ = try? handle.seekToEnd()
                        try? handle.write(contentsOf: data)
                        truncateIfNeeded(url: url, maxBytes: 1_500_000)
                    }
                } else {
                    try? data.write(to: url, options: .atomic)
                }
            }
        }
    }

    static func readCombinedLogs(maxLines: Int = 600) -> [String] {
        var lines: [String] = []
        if let tunnelText = try? String(contentsOf: tunnelLogURL, encoding: .utf8) {
            lines.append(contentsOf: tunnelText.split(separator: "\n", omittingEmptySubsequences: true).map(String.init))
        }
        if let coreText = try? String(contentsOf: coreLogURL, encoding: .utf8) {
            lines.append(contentsOf: coreText.split(separator: "\n", omittingEmptySubsequences: true).map { line in
                line.contains("[") ? String(line) : "[CORE] \(line)"
            })
        }
        if lines.count > maxLines {
            return Array(lines.suffix(maxLines))
        }
        return lines
    }

    static func clearLogs() {
        logQueue.sync {
            try? "".write(to: tunnelLogURL, atomically: true, encoding: .utf8)
            try? "".write(to: coreLogURL, atomically: true, encoding: .utf8)
        }
    }

    private static func truncateIfNeeded(url: URL, maxBytes: Int) {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let size = attrs[.size] as? Int,
              size > maxBytes,
              let data = try? Data(contentsOf: url)
        else { return }
        let keep = data.suffix(maxBytes / 2)
        try? keep.write(to: url, options: .atomic)
    }
}

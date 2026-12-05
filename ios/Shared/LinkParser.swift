import Foundation

enum LinkParser {
    /// Parses a single URI (`vless://`, `ss://`, `hysteria2://`, `hy2://`) or raw Xray JSON.
    static func parseSingle(_ raw: String, subscriptionId: UUID? = nil) -> ProxyProfile? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if trimmed.hasPrefix("{") {
            return parseRawJSON(trimmed, subscriptionId: subscriptionId)
        }
        if trimmed.lowercased().hasPrefix("vless://") {
            return parseVLESS(trimmed, subscriptionId: subscriptionId)
        }
        if trimmed.lowercased().hasPrefix("ss://") {
            return parseShadowsocks(trimmed, subscriptionId: subscriptionId)
        }
        if trimmed.lowercased().hasPrefix("hysteria2://") || trimmed.lowercased().hasPrefix("hy2://") {
            return parseHysteria2(trimmed, subscriptionId: subscriptionId)
        }
        return nil
    }

    /// Parses a subscription response body (Xray JSON array, single Xray JSON object,
    /// plain newline-separated URIs, or Base64-encoded URIs/JSON).
    static func parseSubscriptionBody(_ body: String, subscriptionId: UUID? = nil) -> [ProxyProfile] {
        let trimmed = body.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }

        // 1. Xray JSON array (Remnawave / Happ / Incy / v2rayN format with balancers)
        if trimmed.hasPrefix("[") {
            let arrProfiles = parseJSONArray(trimmed, subscriptionId: subscriptionId)
            if !arrProfiles.isEmpty {
                return arrProfiles
            }
        }

        // 2. Single Xray JSON object
        if trimmed.hasPrefix("{") {
            if let profile = parseRawJSON(trimmed, subscriptionId: subscriptionId) {
                return [profile]
            }
            return []
        }

        // 3. Plain URI list or Base64-encoded body (which itself may decode to JSON or URIs)
        let text: String
        if trimmed.contains("://") {
            text = trimmed
        } else if let decoded = decodeBase64Flexible(trimmed) {
            let decTrimmed = decoded.trimmingCharacters(in: .whitespacesAndNewlines)
            if decTrimmed.hasPrefix("[") {
                let arrProfiles = parseJSONArray(decTrimmed, subscriptionId: subscriptionId)
                if !arrProfiles.isEmpty { return arrProfiles }
            } else if decTrimmed.hasPrefix("{") {
                if let profile = parseRawJSON(decTrimmed, subscriptionId: subscriptionId) {
                    return [profile]
                }
            }
            text = decoded
        } else {
            text = trimmed
        }

        var profiles: [ProxyProfile] = []
        for line in text.components(separatedBy: .newlines) {
            let item = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if item.isEmpty || item.hasPrefix("#") { continue }
            if let profile = parseSingle(item, subscriptionId: subscriptionId) {
                profiles.append(profile)
            }
        }
        return profiles
    }

    private static func parseJSONArray(_ json: String, subscriptionId: UUID?) -> [ProxyProfile] {
        guard let data = json.data(using: .utf8),
              let array = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]]
        else { return [] }

        var results: [ProxyProfile] = []
        for obj in array {
            if let itemData = try? JSONSerialization.data(withJSONObject: obj, options: []),
               let itemStr = String(data: itemData, encoding: .utf8),
               let profile = parseRawJSON(itemStr, subscriptionId: subscriptionId) {
                results.append(profile)
            }
        }
        return results
    }

    /// Parses `Subscription-Userinfo: upload=123; download=456; total=789; expire=1700000000`
    static func parseUserinfoHeader(_ header: String?) -> (upload: Int64?, download: Int64?, total: Int64?, expire: Int64?) {
        guard let header, !header.isEmpty else { return (nil, nil, nil, nil) }
        var upload: Int64?
        var download: Int64?
        var total: Int64?
        var expire: Int64?
        for part in header.split(separator: ";") {
            let kv = part.split(separator: "=", maxSplits: 1)
            guard kv.count == 2 else { continue }
            let key = kv[0].trimmingCharacters(in: .whitespaces).lowercased()
            let val = Int64(kv[1].trimmingCharacters(in: .whitespaces))
            switch key {
            case "upload": upload = val
            case "download": download = val
            case "total": total = val
            case "expire": expire = val
            default: break
            }
        }
        return (upload, download, total, expire)
    }

    // MARK: - VLESS

    private static func parseVLESS(_ uri: String, subscriptionId: UUID?) -> ProxyProfile? {
        guard let comps = URLComponents(string: uri),
              let host = comps.host, !host.isEmpty,
              let uuid = comps.user, !uuid.isEmpty
        else { return nil }

        let port = comps.port ?? 443
        var params: [String: String] = [:]
        for item in comps.queryItems ?? [] {
            params[item.name.lowercased()] = item.value ?? ""
        }

        let name = (comps.fragment?.removingPercentEncoding ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let displayName = name.isEmpty ? "\(host):\(port)" : name

        let alpnList: [String]? = params["alpn"]
            .map { $0.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } }
            .flatMap { $0.isEmpty ? nil : $0 }

        let allowInsecure = params["allowinsecure"] == "1" || params["allowinsecure"]?.lowercased() == "true"

        return ProxyProfile(
            name: displayName,
            subscriptionId: subscriptionId,
            proto: .vless,
            server: host,
            port: port,
            rawURI: uri,
            uuid: uuid,
            flow: params["flow"]?.isEmpty == false ? params["flow"] : nil,
            encryption: params["encryption"]?.isEmpty == false ? params["encryption"] : "none",
            security: params["security"]?.isEmpty == false ? params["security"] : "none",
            sni: params["sni"]?.isEmpty == false ? params["sni"] : nil,
            fingerprint: params["fp"]?.isEmpty == false ? params["fp"] : "chrome",
            publicKey: params["pbk"]?.isEmpty == false ? params["pbk"] : nil,
            shortId: params["sid"],
            spiderX: params["spx"]?.isEmpty == false ? params["spx"] : nil,
            alpn: alpnList,
            allowInsecure: allowInsecure,
            network: params["type"]?.isEmpty == false ? params["type"] : "tcp",
            path: params["path"]?.isEmpty == false ? params["path"] : nil,
            host: params["host"]?.isEmpty == false ? params["host"] : nil,
            serviceName: params["servicename"]?.isEmpty == false ? params["servicename"] : nil,
            xhttpMode: params["mode"]?.isEmpty == false ? params["mode"] : nil,
            xhttpExtra: params["extra"]?.isEmpty == false ? params["extra"] : nil
        )
    }

    // MARK: - Shadowsocks

    private static func parseShadowsocks(_ uri: String, subscriptionId: UUID?) -> ProxyProfile? {
        let withoutScheme = String(uri.dropFirst(5))
        let hashSplit = withoutScheme.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        let mainPart = String(hashSplit[0])
        let fragment = hashSplit.count > 1 ? (String(hashSplit[1]).removingPercentEncoding ?? "") : ""

        let querySplit = mainPart.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        let authority = String(querySplit[0])

        var method = ""
        var password = ""
        var host = ""
        var port = 0

        if let atIdx = authority.lastIndex(of: "@") {
            let userInfoRaw = String(authority[..<atIdx])
            let hostPort = String(authority[authority.index(after: atIdx)...])
            let userInfo = decodeBase64Flexible(userInfoRaw) ?? (userInfoRaw.removingPercentEncoding ?? userInfoRaw)
            let credSplit = userInfo.split(separator: ":", maxSplits: 1)
            guard credSplit.count == 2 else { return nil }
            method = String(credSplit[0])
            password = String(credSplit[1])
            guard let (h, p) = splitHostPort(hostPort) else { return nil }
            host = h
            port = p
        } else if let decoded = decodeBase64Flexible(authority),
                  let atIdx = decoded.lastIndex(of: "@") {
            let userInfo = String(decoded[..<atIdx])
            let hostPort = String(decoded[decoded.index(after: atIdx)...])
            let credSplit = userInfo.split(separator: ":", maxSplits: 1)
            guard credSplit.count == 2 else { return nil }
            method = String(credSplit[0])
            password = String(credSplit[1])
            guard let (h, p) = splitHostPort(hostPort) else { return nil }
            host = h
            port = p
        } else {
            return nil
        }

        let displayName = fragment.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "\(host):\(port)" : fragment
        return ProxyProfile(
            name: displayName,
            subscriptionId: subscriptionId,
            proto: .shadowsocks,
            server: host,
            port: port,
            rawURI: uri,
            method: method,
            password: password
        )
    }

    // MARK: - Hysteria 2

    private static func parseHysteria2(_ uri: String, subscriptionId: UUID?) -> ProxyProfile? {
        let normalized = uri.replacingOccurrences(of: "hy2://", with: "hysteria2://", options: [.anchored, .caseInsensitive])
        guard let comps = URLComponents(string: normalized),
              let host = comps.host, !host.isEmpty
        else { return nil }

        let port = comps.port ?? 443
        var params: [String: String] = [:]
        for item in comps.queryItems ?? [] {
            params[item.name.lowercased()] = item.value ?? ""
        }

        let password = comps.user ?? ""
        let name = (comps.fragment?.removingPercentEncoding ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let displayName = name.isEmpty ? "\(host):\(port)" : name
        let insecure = params["insecure"] == "1" || params["insecure"]?.lowercased() == "true"

        return ProxyProfile(
            name: displayName,
            subscriptionId: subscriptionId,
            proto: .hysteria2,
            server: host,
            port: port,
            rawURI: uri,
            security: "tls",
            sni: params["sni"]?.isEmpty == false ? params["sni"] : host,
            allowInsecure: insecure,
            password: password,
            obfs: params["obfs"]?.isEmpty == false ? params["obfs"] : nil,
            obfsPassword: params["obfs-password"]?.isEmpty == false ? params["obfs-password"] : nil
        )
    }

    // MARK: - Raw JSON

    private static func parseRawJSON(_ json: String, subscriptionId: UUID?) -> ProxyProfile? {
        guard let data = json.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }

        var server = "balancer"
        var port = 443
        var name = "Custom Xray JSON"
        var badgeSecurity: String? = nil
        var badgeNetwork: String? = nil

        if let remarks = obj["remarks"] as? String, !remarks.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            name = remarks.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        // Detect balancers
        var balancerCount = 0
        if let routing = obj["routing"] as? [String: Any],
           let balancers = routing["balancers"] as? [[String: Any]] {
            balancerCount = balancers.count
        }

        if let outbounds = obj["outbounds"] as? [[String: Any]] {
            var proxyNodes = 0
            for ob in outbounds {
                let proto = (ob["protocol"] as? String ?? "").lowercased()
                if proto == "freedom" || proto == "blackhole" || proto == "dns" || proto.isEmpty {
                    continue
                }
                proxyNodes += 1
                if server == "balancer" {
                    if let settings = ob["settings"] as? [String: Any] {
                        if let vnext = settings["vnext"] as? [[String: Any]], let node = vnext.first,
                           let addr = node["address"] as? String, !addr.isEmpty, addr != "auto.select" {
                            server = addr
                            port = (node["port"] as? Int) ?? 443
                        } else if let servers = settings["servers"] as? [[String: Any]], let node = servers.first,
                                  let addr = node["address"] as? String, !addr.isEmpty, addr != "auto.select" {
                            server = addr
                            port = (node["port"] as? Int) ?? 443
                        } else if let addr = settings["address"] as? String, !addr.isEmpty, addr != "auto.select" {
                            server = addr
                            port = (settings["port"] as? Int) ?? 443
                        }
                    }
                    if let stream = ob["streamSettings"] as? [String: Any] {
                        badgeSecurity = stream["security"] as? String
                        badgeNetwork = stream["network"] as? String
                    }
                }
            }
            if balancerCount > 0 {
                badgeSecurity = "BALANCER"
                badgeNetwork = "\(proxyNodes) NODES"
            }
            if name == "Custom Xray JSON", let first = outbounds.first,
               let tag = first["tag"] as? String, !tag.isEmpty {
                name = "JSON (\(tag))"
            }
        }

        return ProxyProfile(
            name: name,
            subscriptionId: subscriptionId,
            proto: .rawJson,
            server: server,
            port: port,
            rawURI: json,
            rawJSON: json,
            security: badgeSecurity,
            network: badgeNetwork
        )
    }

    // MARK: - Helpers

    private static func decodeBase64Flexible(_ input: String) -> String? {
        var str = input
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: "\r", with: "")
            .trimmingCharacters(in: .whitespaces)
        let rem = str.count % 4
        if rem > 0 {
            str.append(String(repeating: "=", count: 4 - rem))
        }
        guard let data = Data(base64Encoded: str),
              let decoded = String(data: data, encoding: .utf8)
        else { return nil }
        return decoded
    }

    private static func splitHostPort(_ hostPort: String) -> (String, Int)? {
        if hostPort.hasPrefix("["), let closeBracket = hostPort.firstIndex(of: "]") {
            let host = String(hostPort[hostPort.index(after: hostPort.startIndex)..<closeBracket])
            let rest = hostPort[hostPort.index(after: closeBracket)...]
            if rest.hasPrefix(":"), let port = Int(rest.dropFirst()) {
                return (host, port)
            }
            return nil
        }
        guard let colon = hostPort.lastIndex(of: ":"),
              let port = Int(hostPort[hostPort.index(after: colon)...])
        else { return nil }
        let host = String(hostPort[..<colon])
        return (host, port)
    }
}

import Foundation

enum XrayConfigBuilder {
    static let localSocksPort = 10808

    static func buildJSON(profile: ProxyProfile, settings: AppSettings) throws -> String {
        if profile.proto == .rawJson, let raw = profile.rawJSON,
           let data = raw.data(using: .utf8),
           var obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] {
            // Ensure local SOCKS5 inbound, logging, and stats are present for iOS TUN bridge.
            injectRequiredSections(into: &obj, settings: settings)
            let out = try JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys])
            return String(decoding: out, as: UTF8.self)
        }

        let proxyOutbound = buildOutbound(for: profile)
        let directOutbound: [String: Any] = [
            "tag": "direct",
            "protocol": "freedom",
            "settings": ["domainStrategy": "UseIP"]
        ]
        let blockOutbound: [String: Any] = [
            "tag": "block",
            "protocol": "blackhole",
            "settings": [:]
        ]

        let outbounds: [[String: Any]] = settings.routingMode == .direct
            ? [directOutbound, proxyOutbound, blockOutbound]
            : [proxyOutbound, directOutbound, blockOutbound]

        var root: [String: Any] = [
            "log": buildLogSection(settings: settings),
            "stats": [:],
            "policy": [
                "system": [
                    "statsInboundUplink": true,
                    "statsInboundDownlink": true,
                    "statsOutboundUplink": true,
                    "statsOutboundDownlink": true
                ]
            ],
            "dns": [
                "servers": [
                    settings.dnsServer.isEmpty ? "1.1.1.1" : settings.dnsServer,
                    "8.8.8.8"
                ]
            ],
            "inbounds": [buildLocalSocksInbound()],
            "outbounds": outbounds,
            "routing": buildRoutingSection(mode: settings.routingMode)
        ]

        _ = root.count // silence unused mutability warning if refactored
        let data = try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
        return String(decoding: data, as: UTF8.self)
    }

    private static func buildLocalSocksInbound() -> [String: Any] {
        [
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": localSocksPort,
            "protocol": "socks",
            "settings": [
                "auth": "noauth",
                "udp": true
            ],
            "sniffing": [
                "enabled": true,
                "destOverride": ["http", "tls", "quic"]
            ]
        ]
    }

    private static func buildLogSection(settings: AppSettings) -> [String: Any] {
        let logPath = AppGroup.coreLogURL.path
        return [
            "loglevel": settings.logLevel.rawValue,
            "access": settings.logLevel == .none ? "none" : logPath,
            "error": settings.logLevel == .none ? "none" : logPath
        ]
    }

    private static func buildRoutingSection(mode: RoutingMode) -> [String: Any] {
        var rules: [[String: Any]] = [
            [
                "type": "field",
                "ip": [
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "fc00::/7",
                    "fe80::/10"
                ],
                "outboundTag": "direct"
            ]
        ]

        if mode == .bypassRU {
            rules.append([
                "type": "field",
                "domain": [
                    "regexp:\\.ru$",
                    "regexp:\\.su$",
                    "regexp:\\.xn--p1ai$",
                    "domain:yandex.com",
                    "domain:vk.com",
                    "domain:vk.me",
                    "domain:userapi.com",
                    "domain:mail.ru",
                    "domain:sberbank.ru",
                    "domain:tbank.ru",
                    "domain:tinkoff.ru",
                    "domain:gosuslugi.ru",
                    "domain:ozon.ru",
                    "domain:wildberries.ru",
                    "domain:avito.ru",
                    "domain:kinopoisk.ru",
                    "domain:2gis.ru"
                ],
                "outboundTag": "direct"
            ])
        }

        return [
            "domainStrategy": "AsIs",
            "rules": rules
        ]
    }

    private static func buildOutbound(for profile: ProxyProfile) -> [String: Any] {
        switch profile.proto {
        case .vless:
            return buildVLESSOutbound(profile)
        case .shadowsocks:
            return [
                "tag": "proxy",
                "protocol": "shadowsocks",
                "settings": [
                    "servers": [[
                        "address": profile.server,
                        "port": profile.port,
                        "method": profile.method ?? "2022-blake3-aes-128-gcm",
                        "password": profile.password ?? ""
                    ]]
                ]
            ]
        case .hysteria2:
            let settingsObj: [String: Any] = [
                "version": 2,
                "address": profile.server,
                "port": profile.port
            ]
            let hysteriaSettings: [String: Any] = [
                "version": 2,
                "auth": profile.password ?? ""
            ]
            var tlsSettings: [String: Any] = [
                "serverName": profile.sni ?? profile.server,
                "allowInsecure": false
            ]
            if let alpn = profile.alpn, !alpn.isEmpty {
                tlsSettings["alpn"] = alpn
            }
            var stream: [String: Any] = [
                "network": "hysteria",
                "security": "tls",
                "hysteriaSettings": hysteriaSettings,
                "tlsSettings": tlsSettings
            ]
            if let obfs = profile.obfs, !obfs.isEmpty, obfs.lowercased() == "salamander" {
                stream["finalmask"] = [
                    "udp": [[
                        "type": "salamander",
                        "settings": ["password": profile.obfsPassword ?? ""]
                    ]]
                ]
            }
            return [
                "tag": "proxy",
                "protocol": "hysteria",
                "settings": settingsObj,
                "streamSettings": stream
            ]
        case .rawJson:
            return ["tag": "proxy", "protocol": "freedom"]
        }
    }

    private static func buildVLESSOutbound(_ p: ProxyProfile) -> [String: Any] {
        var user: [String: Any] = [
            "id": p.uuid ?? "",
            "encryption": p.encryption ?? "none"
        ]
        if let flow = p.flow, !flow.isEmpty {
            user["flow"] = flow
        }

        let network = (p.network ?? "tcp").lowercased()
        let security = (p.security ?? "none").lowercased()

        var streamSettings: [String: Any] = [
            "network": network,
            "security": security
        ]

        if security == "reality" {
            var reality: [String: Any] = [
                "serverName": p.sni ?? p.server,
                "fingerprint": p.fingerprint ?? "chrome",
                "publicKey": p.publicKey ?? "",
                "shortId": p.shortId ?? ""
            ]
            if let spx = p.spiderX, !spx.isEmpty {
                reality["spiderX"] = spx
            }
            streamSettings["realitySettings"] = reality
        } else if security == "tls" {
            var tls: [String: Any] = [
                "serverName": p.sni ?? p.server,
                "fingerprint": p.fingerprint ?? "chrome",
                "allowInsecure": p.allowInsecure ?? false
            ]
            if let alpn = p.alpn, !alpn.isEmpty {
                tls["alpn"] = alpn
            }
            streamSettings["tlsSettings"] = tls
        }

        switch network {
        case "ws":
            var ws: [String: Any] = ["path": p.path ?? "/"]
            if let host = p.host, !host.isEmpty {
                ws["headers"] = ["Host": host]
            }
            streamSettings["wsSettings"] = ws
        case "grpc":
            streamSettings["grpcSettings"] = [
                "serviceName": p.serviceName ?? p.path ?? ""
            ]
        case "xhttp", "splithttp":
            streamSettings["network"] = "xhttp"
            var xhttp: [String: Any] = [
                "path": p.path ?? "/",
                "mode": p.xhttpMode ?? "auto"
            ]
            if let host = p.host, !host.isEmpty {
                xhttp["host"] = host
            }
            if let extraStr = p.xhttpExtra,
               let extraData = extraStr.data(using: .utf8),
               let extraObj = try? JSONSerialization.jsonObject(with: extraData) {
                xhttp["extra"] = extraObj
            }
            streamSettings["xhttpSettings"] = xhttp
        case "httpupgrade":
            var hu: [String: Any] = ["path": p.path ?? "/"]
            if let host = p.host, !host.isEmpty {
                hu["host"] = host
            }
            streamSettings["httpupgradeSettings"] = hu
        default:
            break
        }

        return [
            "tag": "proxy",
            "protocol": "vless",
            "settings": [
                "vnext": [[
                    "address": p.server,
                    "port": p.port,
                    "users": [user]
                ]]
            ],
            "streamSettings": streamSettings
        ]
    }

    private static func injectRequiredSections(into obj: inout [String: Any], settings: AppSettings) {
        obj.removeValue(forKey: "remarks")
        obj["log"] = buildLogSection(settings: settings)
        if obj["stats"] == nil {
            obj["stats"] = [:]
        }
        if obj["policy"] == nil {
            obj["policy"] = [
                "system": [
                    "statsInboundUplink": true,
                    "statsInboundDownlink": true,
                    "statsOutboundUplink": true,
                    "statsOutboundDownlink": true
                ]
            ]
        }
        // Avoid simultaneous 15-node TLS probe RAM spikes inside iOS 50 MB Network Extension limit.
        if var bo = obj["burstObservatory"] as? [String: Any] {
            var pingCfg = (bo["pingConfig"] as? [String: Any]) ?? [:]
            pingCfg["enableConcurrency"] = false
            bo["pingConfig"] = pingCfg
            obj["burstObservatory"] = bo
        }
        if var obs = obj["observatory"] as? [String: Any] {
            obs["enableConcurrency"] = false
            obj["observatory"] = obs
        }
        // Replace any TUN/desktop inbounds with our iOS local SOCKS5 inbound for tun2proxy.
        var inbounds = (obj["inbounds"] as? [[String: Any]]) ?? []
        inbounds.removeAll { ib in
            let proto = (ib["protocol"] as? String ?? "").lowercased()
            return proto == "tun" || proto == "dokodemo-door"
        }
        let hasSocks = inbounds.contains { ($0["protocol"] as? String)?.lowercased() == "socks" }
        if !hasSocks {
            inbounds.insert(buildLocalSocksInbound(), at: 0)
        }
        obj["inbounds"] = inbounds
    }
}

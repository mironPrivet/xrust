//! Protocols this core deliberately does not speak. Whoever asks for one, in a
//! configuration, through the API or on the wire, is told what to use instead.

/// The name of the protocol, if `protocol` (a configuration's or an account
/// type's) belongs to a retired one.
pub fn named(protocol: &str) -> Option<&'static str> {
    let protocol = protocol.to_ascii_lowercase();
    let protocol = protocol
        .strip_prefix("xray.proxy.")
        .map_or(protocol.as_str(), |kind| {
            kind.split('.').next().unwrap_or_default()
        });
    match protocol {
        "trojan" => Some("Trojan"),
        "vmess" => Some("VMess"),
        _ => None,
    }
}

/// What is shown to whoever asked, in both languages of the product.
pub fn message(name: &str) -> String {
    format!(
        "{name} is not supported by this core: it is outdated and less secure. \
         Switch to a safer alternative: VLESS with REALITY (or XHTTP), Hysteria 2, \
         or Shadowsocks 2022. / Протокол {name} не поддерживается: он устарел и менее \
         безопасен. Перейдите на более безопасные альтернативы: VLESS + REALITY \
         (или XHTTP), Hysteria 2, Shadowsocks 2022."
    )
}

/// Whether a stream opens as a Trojan client does: 56 hex digits and a CRLF.
/// VMess looks like noise by design and cannot be told apart.
pub fn opens_as_trojan(head: &[u8]) -> bool {
    head.len() >= 58 && head[..56].iter().all(u8::is_ascii_hexdigit) && &head[56..58] == b"\r\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_protocols_are_known_by_name_and_account_type() {
        assert_eq!(named("trojan"), Some("Trojan"));
        assert_eq!(named("VMess"), Some("VMess"));
        assert_eq!(named("xray.proxy.trojan.Account"), Some("Trojan"));
        assert_eq!(named("xray.proxy.vmess.Account"), Some("VMess"));
        assert_eq!(named("vless"), None);
        assert_eq!(named("xray.proxy.vless.Account"), None);
        assert!(message("Trojan").contains("safer alternative"));
    }

    #[test]
    fn a_trojan_opening_is_recognised() {
        let mut head = [b'a'; 58];
        head[56..].copy_from_slice(b"\r\n");
        assert!(opens_as_trojan(&head));
        head[3] = b'z';
        assert!(!opens_as_trojan(&head));
        assert!(!opens_as_trojan(&head[..40]));
    }
}

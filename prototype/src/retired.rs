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

/// What is shown when a retired protocol is configured or requested via API.
pub fn message(name: &str) -> String {
    format!(
        "{name} is not supported by this core: it is outdated and less secure. \
         Please, switch to a safer alternative."
    )
}

/// Short message logged when a client connects using a retired protocol.
pub fn short_message(name: &str) -> String {
    format!("{name} isn't supported.")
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
        assert_eq!(
            message("Trojan"),
            "Trojan is not supported by this core: it is outdated and less secure. Please, switch to a safer alternative."
        );
        assert_eq!(short_message("Trojan"), "Trojan isn't supported.");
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

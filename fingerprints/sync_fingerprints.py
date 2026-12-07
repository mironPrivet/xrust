#!/usr/bin/env python3
"""
Unified Browser Fingerprint Profiles Specification, Generator & Cross-Core Validator
for XRUST (/mnt/data/rwvpn/xrust/XRUST) and CRUST (/home/miron/crust/src).

Modes:
  --check                  Verify 100% parity between profiles.json, xrust, and crust.
                           Exits non-zero on ANY drift.
  --generate-rust [TARGET] Generate Rust profile tables/snippets (crust, xrust, or both).
  --summary                Print a Markdown summary table of all profiles and aliases.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

DEFAULT_XRUST_ROOT = Path("/mnt/data/rwvpn/xrust/XRUST")
DEFAULT_CRUST_ROOT = Path("/home/miron/crust/src")

# Canonical Rust TLS13 CipherSuite name -> hex codepoint
RUSTLS_CIPHER_HEX: dict[str, str] = {
    "TLS13_AES_128_GCM_SHA256": "0x1301",
    "TLS13_AES_256_GCM_SHA384": "0x1302",
    "TLS13_CHACHA20_POLY1305_SHA256": "0x1303",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": "0xc02b",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": "0xc02f",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384": "0xc02c",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384": "0xc030",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": "0xcca9",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256": "0xcca8",
}

RUSTLS_GROUP_HEX: dict[str, str] = {
    "X25519MLKEM768": "0x11ec",
    "X25519": "0x001d",
    "secp256r1": "0x0017",
    "secp384r1": "0x0018",
    "secp521r1": "0x0019",
    "ffdhe2048": "0x0100",
    "ffdhe3072": "0x0101",
}

RUSTLS_EXT_CANON: dict[str, str] = {
    "GREASE": "grease_head",
    "GREASE_TAIL": "grease_tail",
    "ServerName": "server_name",
    "ExtendedMainSecret": "extended_master_secret",
    "RenegotiationInfo": "renegotiation_info",
    "EllipticCurves": "supported_groups",
    "ECPointFormats": "ec_point_formats",
    "SessionTicket": "session_ticket",
    "ALProtocolNegotiation": "alpn",
    "StatusRequest": "status_request",
    "SignatureAlgorithms": "signature_algorithms",
    "DelegatedCredentials": "delegated_credentials",
    "SCT": "sct",
    "KeyShare": "key_share",
    "PSKKeyExchangeModes": "psk_key_exchange_modes",
    "SupportedVersions": "supported_versions",
    "RecordSizeLimit": "record_size_limit",
    "CompressCertificate": "compress_certificate",
    "ApplicationSettings": "application_settings_new",
    "ApplicationSettingsLegacy": "application_settings",
    "EncryptedClientHello": "encrypted_client_hello",
    "Padding": "padding",
}

RUSTLS_CERT_COMP_ID: dict[str, int] = {
    "Zlib": 1,
    "Brotli": 2,
    "Zstd": 3,
}

RUSTLS_HPKE_AEAD_HEX: dict[str, str] = {
    "AES_128_GCM": "0x0001",
    "CHACHA20_POLY1305": "0x0003",
    "CHACHA20_POLY_1305": "0x0003",
}


def norm_hex(val: int | str) -> str:
    if isinstance(val, str):
        s = val.strip()
        if s.upper() == "GREASE":
            return "GREASE"
        return f"0x{int(s, 0):04x}"
    return f"0x{val:04x}"


def strip_comments(src: str) -> str:
    src = re.sub(r"//[^\n]*", "", src)
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return src


def extract_balanced(text: str, start_idx: int, open_ch: str = "{", close_ch: str = "}") -> str:
    pos = text.find(open_ch, start_idx)
    if pos == -1:
        raise ValueError(f"Could not find {open_ch!r} from index {start_idx}")
    depth = 0
    in_str = False
    esc = False
    for i in range(pos, len(text)):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[pos : i + 1]
    raise ValueError(f"Unbalanced {open_ch}{close_ch} starting at {pos}")


def parse_u16_list(expr: str, scalar_consts: dict[str, str], array_consts: dict[str, list[str]]) -> list[str]:
    expr = expr.strip()
    if expr in array_consts:
        return list(array_consts[expr])
    m = re.search(r"&?\[(.*)\]", expr, flags=re.S)
    if not m:
        raise ValueError(f"Cannot parse u16 list from: {expr!r}")
    inner = m.group(1)
    out: list[str] = []
    for tok in inner.split(","):
        tok = tok.strip()
        if not tok:
            continue
        if tok == "GREASE":
            out.append("GREASE")
        elif tok in scalar_consts:
            out.append(scalar_consts[tok])
        else:
            out.append(norm_hex(tok))
    return out


def parse_int_list(expr: str) -> list[int]:
    m = re.search(r"&?\[(.*)\]", expr, flags=re.S)
    if not m:
        raise ValueError(f"Cannot parse int list from: {expr!r}")
    return [int(tok.strip(), 0) for tok in m.group(1).split(",") if tok.strip()]


# =============================================================================
# CRUST PARSER (crates/meow-transport/src/reality_hello.rs)
# =============================================================================

def parse_crust(crust_root: Path) -> dict[str, Any]:
    path = crust_root / "crates/meow-transport/src/reality_hello.rs"
    raw = path.read_text(encoding="utf-8")
    # Strip #[cfg(test)] mod tests onwards so test fixtures don't interfere
    test_idx = raw.find("#[cfg(test)]")
    code = strip_comments(raw[:test_idx] if test_idx != -1 else raw)

    # 1. Scalar u16 constants
    scalar_consts: dict[str, str] = {}
    for m in re.finditer(r"const\s+([A-Z0-9_]+)\s*:\s*u16\s*=\s*([^;]+);", code):
        name, val = m.group(1), m.group(2).strip()
        if name == "GREASE":
            scalar_consts[name] = "GREASE"
        else:
            scalar_consts[name] = norm_hex(val)

    # 2. Array &[u16] constants
    array_consts: dict[str, list[str]] = {}
    for m in re.finditer(r"const\s+([A-Z0-9_]+)\s*:\s*&\[u16\]\s*=\s*&(\[[^\]]*\]);", code, flags=re.S):
        name, body = m.group(1), m.group(2)
        array_consts[name] = parse_u16_list(body, scalar_consts, array_consts)

    # 3. Expand chromium_spec! macro
    macro_m = re.search(r"macro_rules!\s+chromium_spec\s*\{", code)
    chromium_template = ""
    if macro_m:
        macro_body = extract_balanced(code, macro_m.start())
        spec_m = re.search(r"Spec\s*\{", macro_body)
        if spec_m:
            chromium_template = extract_balanced(macro_body, spec_m.start())

    # 4. Parse all `const <NAME>: Spec = ...;`
    specs: dict[str, dict[str, Any]] = {}
    for m in re.finditer(r"const\s+([A-Z0-9_]+)\s*:\s*Spec\s*=", code):
        spec_name = m.group(1)
        rest = code[m.end() :].lstrip()
        if rest.startswith("chromium_spec!"):
            call = extract_balanced(rest, 0, "(", ")")
            # Arguments: ($sigalgs:expr, $ech_lens:expr)
            inner = call[1:-1]
            # Split at first comma outside brackets
            depth = 0
            split_at = -1
            for i, ch in enumerate(inner):
                if ch in "([":
                    depth += 1
                elif ch in ")]":
                    depth -= 1
                elif ch == "," and depth == 0:
                    split_at = i
                    break
            sigalgs_arg = inner[:split_at].strip()
            ech_lens_arg = inner[split_at + 1 :].strip()
            spec_body = (
                chromium_template.replace("$sigalgs", sigalgs_arg).replace("$ech_lens", ech_lens_arg)
            )
        else:
            spec_body = extract_balanced(rest, 0, "{", "}")
        specs[spec_name] = parse_crust_spec(spec_body, scalar_consts, array_consts)

    # 5. Parse HelloProfile enum
    enum_m = re.search(r"enum\s+HelloProfile\s*\{", code)
    if not enum_m:
        raise ValueError("HelloProfile enum not found in crust")
    enum_body = extract_balanced(code, enum_m.start())[1:-1]
    enum_variants = [v.strip() for v in enum_body.split(",") if v.strip()]

    # 6. Parse offers_mlkem
    mlkem_m = re.search(r"fn\s+offers_mlkem\s*\([^)]*\)\s*->\s*bool\s*\{", code)
    mlkem_body = extract_balanced(code, mlkem_m.start())
    mlkem_set = set(re.findall(r"Self::([A-Za-z0-9_]+)", mlkem_body))

    # 7. Parse is_known_name
    known_m = re.search(r"fn\s+is_known_name\s*\([^)]*\)\s*->\s*bool\s*\{", code)
    known_body = extract_balanced(code, known_m.start())
    known_names = set(re.findall(r'"([^"]*)"', known_body))

    # 8. Parse resolve()
    resolve_m = re.search(r"fn\s+resolve\s*\([^)]*\)\s*->\s*Self\s*\{", code)
    resolve_body = extract_balanced(code, resolve_m.start())
    match_m = re.search(r"match\s+lower\.as_str\(\)\s*\{", resolve_body)
    match_body = extract_balanced(resolve_body, match_m.start())[1:-1]

    aliases_by_profile: dict[str, list[str]] = {v: [] for v in enum_variants}
    random_aliases: list[str] = []
    random_pool: list[str] = []

    # Parse top-level match arms
    arm_re = re.compile(
        r'((?:"[^"]*"\s*\|\s*)*"[^"]*")\s*=>\s*(match\s+rand::random[^}]+}|Self::([A-Za-z0-9_]+)|\{\s*Self::([A-Za-z0-9_]+)\s*\})',
        flags=re.S,
    )
    for am in arm_re.finditer(match_body):
        pats = re.findall(r'"([^"]*)"', am.group(1))
        rhs = am.group(2)
        if rhs.startswith("match"):
            random_aliases.extend(pats)
            random_pool = re.findall(r"Self::([A-Za-z0-9_]+)", rhs)
        else:
            target = am.group(3) or am.group(4)
            aliases_by_profile[target].extend(pats)

    # 9. Parse spec() mapping
    spec_fn_m = re.search(r"fn\s+spec\s*\([^)]*\)\s*->\s*&'static\s+Spec\s*\{", code)
    spec_fn_body = extract_balanced(code, spec_fn_m.start())
    profile_to_spec: dict[str, str] = {}
    for sm in re.finditer(r"Self::([A-Za-z0-9_]+)\s*=>\s*&([A-Z0-9_]+)", spec_fn_body):
        profile_to_spec[sm.group(1)] = sm.group(2)

    # 10. Check whether SignatureAlgorithms uses dynamic GREASE or hardcoded GREASE
    sigalg_m = re.search(r"Ext::SignatureAlgorithms\(algs\)\s*=>\s*\{", code)
    sigalg_block = extract_balanced(code, sigalg_m.start()) if sigalg_m else ""
    sigalg_grease_random = "put_u16_list(algs, GREASE," not in sigalg_block and "grease." in sigalg_block

    profiles: dict[str, dict[str, Any]] = {}
    for variant in enum_variants:
        sp = specs[profile_to_spec[variant]]
        offers_mlkem = variant in mlkem_set
        groups = list(sp["supported_groups_base"])
        if offers_mlkem:
            insert_at = 1 if groups and groups[0] == "GREASE" else 0
            groups.insert(insert_at, "0x11ec")
        key_shares: list[str] = []
        if sp["key_share_grease"]:
            key_shares.append("GREASE")
        if offers_mlkem:
            key_shares.append("0x11ec")
        key_shares.append("0x001d")
        if sp["key_share_p256"]:
            key_shares.append("0x0017")

        has_grease_sigalg = "GREASE" in sp["signature_algorithms"]
        profiles[variant] = {
            "id": variant,
            "aliases": aliases_by_profile[variant],
            "offers_mlkem": offers_mlkem,
            "grease": {
                "enabled": "GREASE" in sp["cipher_suites"],
                "cipher": "GREASE" in sp["cipher_suites"],
                "group": "GREASE" in groups,
                "version": "GREASE" in sp["supported_versions"],
                "extensions": "grease_head" in sp["extensions"] and "grease_tail" in sp["extensions"],
                "key_share": sp["key_share_grease"],
                "signature_algorithms": has_grease_sigalg and sigalg_grease_random,
            },
            "sigalg_grease_is_static_bug": has_grease_sigalg and not sigalg_grease_random,
            "shuffle_extensions": sp["shuffle_extensions"],
            "cipher_suites": sp["cipher_suites"],
            "supported_groups": groups,
            "key_shares": key_shares,
            "signature_algorithms": sp["signature_algorithms"],
            "supported_versions": sp["supported_versions"],
            "extensions": sp["extensions"],
            "cert_compression": sp["cert_compression"],
            "alps": sp["alps"],
            "grease_ech": sp["grease_ech"],
            "delegated_credentials": sp["delegated_credentials"],
            "record_size_limit": sp["record_size_limit"],
            "padding": sp["padding"],
        }

    return {
        "variants": enum_variants,
        "known_names": known_names,
        "random_aliases": random_aliases,
        "random_pool": random_pool,
        "profiles": profiles,
    }


def parse_crust_spec(
    spec_body: str, scalar_consts: dict[str, str], array_consts: dict[str, list[str]]
) -> dict[str, Any]:
    # cipher_suites
    cs_m = re.search(r"cipher_suites\s*:\s*(&\[[^\]]*\]|[A-Z0-9_]+)", spec_body, flags=re.S)
    cipher_suites = parse_u16_list(cs_m.group(1), scalar_consts, array_consts)

    # shuffle
    sh_m = re.search(r"shuffle\s*:\s*(true|false)", spec_body)
    shuffle = sh_m.group(1) == "true"

    # extensions
    ext_m = re.search(r"extensions\s*:\s*&\[", spec_body)
    ext_arr = extract_balanced(spec_body, ext_m.start(), "[", "]")[1:-1]

    # Split top-level items in extensions array
    items: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in ext_arr:
        if ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            s = "".join(cur).strip()
            if s:
                items.append(s)
            cur = []
        else:
            cur.append(ch)
    s = "".join(cur).strip()
    if s:
        items.append(s)

    extensions: list[str] = []
    grease_count = 0
    supported_groups_base: list[str] = []
    signature_algorithms: list[str] = []
    supported_versions: list[str] = []
    cert_compression: list[int] = []
    alps: dict[str, Any] | None = None
    grease_ech: dict[str, Any] | None = None
    delegated_credentials: list[str] = []
    record_size_limit: str | None = None
    padding: dict[str, Any] | None = None
    key_share_grease = False
    key_share_p256 = False

    simple_map = {
        "Ext::ServerName": "server_name",
        "Ext::ExtendedMasterSecret": "extended_master_secret",
        "Ext::RenegotiationInfo": "renegotiation_info",
        "Ext::PointFormats": "ec_point_formats",
        "Ext::SessionTicket": "session_ticket",
        "Ext::Alpn": "alpn",
        "Ext::StatusRequest": "status_request",
        "Ext::Sct": "sct",
        "Ext::PskModes": "psk_key_exchange_modes",
    }

    for item in items:
        if item == "Ext::Grease":
            extensions.append("grease_head" if grease_count == 0 else "grease_tail")
            grease_count += 1
        elif item in simple_map:
            extensions.append(simple_map[item])
        elif item.startswith("Ext::SupportedGroups"):
            extensions.append("supported_groups")
            arg = extract_balanced(item, 0, "(", ")")[1:-1]
            supported_groups_base = parse_u16_list(arg, scalar_consts, array_consts)
        elif item.startswith("Ext::SignatureAlgorithms"):
            extensions.append("signature_algorithms")
            arg = extract_balanced(item, 0, "(", ")")[1:-1]
            signature_algorithms = parse_u16_list(arg, scalar_consts, array_consts)
        elif item.startswith("Ext::SupportedVersions"):
            extensions.append("supported_versions")
            arg = extract_balanced(item, 0, "(", ")")[1:-1]
            supported_versions = parse_u16_list(arg, scalar_consts, array_consts)
        elif item.startswith("Ext::KeyShare"):
            extensions.append("key_share")
            key_share_grease = bool(re.search(r"grease\s*:\s*true", item))
            key_share_p256 = bool(re.search(r"p256\s*:\s*true", item))
        elif item.startswith("Ext::CompressCertificates"):
            extensions.append("compress_certificate")
            arg = extract_balanced(item, 0, "(", ")")[1:-1]
            cert_compression = parse_int_list(arg)
        elif item.startswith("Ext::CompressCertificate"):
            extensions.append("compress_certificate")
            arg = extract_balanced(item, 0, "(", ")")[1:-1]
            cert_compression = [int(arg.strip(), 0)]
        elif item == "Ext::ApplicationSettings":
            extensions.append("application_settings")
            alps = {"codepoint": "0x4469", "protocols": ["h2"]}
        elif item == "Ext::ApplicationSettingsNew":
            extensions.append("application_settings_new")
            alps = {"codepoint": "0x44cd", "protocols": ["h2"]}
        elif item.startswith("Ext::GreaseEch"):
            extensions.append("encrypted_client_hello")
            aead_m = re.search(r"aeads\s*:\s*(&\[[^\]]*\])", item, flags=re.S)
            lens_m = re.search(r"payload_lens\s*:\s*(&\[[^\]]*\])", item, flags=re.S)
            grease_ech = {
                "aeads": parse_u16_list(aead_m.group(1), scalar_consts, array_consts),
                "payload_lens": parse_int_list(lens_m.group(1)),
            }
        elif item.startswith("Ext::DelegatedCredentials"):
            extensions.append("delegated_credentials")
            arg = extract_balanced(item, 0, "(", ")")[1:-1]
            delegated_credentials = parse_u16_list(arg, scalar_consts, array_consts)
        elif item.startswith("Ext::RecordSizeLimit"):
            extensions.append("record_size_limit")
            arg = extract_balanced(item, 0, "(", ")")[1:-1]
            record_size_limit = norm_hex(arg)
        elif item == "Ext::Padding":
            extensions.append("padding")
            padding = {"enabled": True, "min_unpadded": 256, "target_len": 512}
        else:
            raise ValueError(f"Unhandled crust Ext item: {item!r}")

    return {
        "cipher_suites": cipher_suites,
        "shuffle_extensions": shuffle,
        "extensions": extensions,
        "supported_groups_base": supported_groups_base,
        "signature_algorithms": signature_algorithms,
        "supported_versions": supported_versions,
        "cert_compression": cert_compression,
        "alps": alps,
        "grease_ech": grease_ech,
        "delegated_credentials": delegated_credentials,
        "record_size_limit": record_size_limit,
        "padding": padding,
        "key_share_grease": key_share_grease,
        "key_share_p256": key_share_p256,
    }


# =============================================================================
# XRUST PARSER (egress.rs + reality-rs/rustls/src/client/{config.rs,hs.rs})
# =============================================================================

def parse_xrust(xrust_root: Path) -> dict[str, Any]:
    egress_raw = (xrust_root / "prototype/src/egress.rs").read_text(encoding="utf-8")
    config_raw = (xrust_root / "reality-rs/rustls/src/client/config.rs").read_text(encoding="utf-8")
    hs_raw = (xrust_root / "reality-rs/rustls/src/client/hs.rs").read_text(encoding="utf-8")
    enums_raw = (xrust_root / "reality-rs/rustls/src/msgs/enums.rs").read_text(encoding="utf-8")

    egress_code = strip_comments(egress_raw)
    config_code = strip_comments(config_raw)
    hs_code = strip_comments(hs_raw)
    enums_code = strip_comments(enums_raw)

    # 1. Enum variants from config.rs
    enum_m = re.search(r"pub\s+enum\s+ClientHelloProfile\s*\{", config_code)
    enum_body = extract_balanced(config_code, enum_m.start())[1:-1]
    all_variants = []
    for line in enum_body.split(","):
        cleaned = re.sub(r"#\[[^\]]*\]", "", line).strip()
        if cleaned and cleaned != "Default":
            all_variants.append(cleaned)

    # 2. offers_mlkem from config.rs
    mlkem_m = re.search(r"pub\s+const\s+fn\s+offers_mlkem\s*\([^)]*\)\s*->\s*bool\s*\{", config_code)
    mlkem_body = extract_balanced(config_code, mlkem_m.start())
    mlkem_set = set(re.findall(r"Self::([A-Za-z0-9_]+)", mlkem_body)) - {"Default"}

    # 3. uses_grease from config.rs
    grease_m = re.search(r"fn\s+uses_grease\s*\([^)]*\)\s*->\s*bool\s*\{", config_code)
    grease_body = extract_balanced(config_code, grease_m.start())
    no_grease = set(re.findall(r"Self::([A-Za-z0-9_]+)", grease_body))
    grease_set = set(all_variants) - no_grease

    # 4. parse_client_hello_profile aliases from egress.rs
    fn_m = re.search(r"fn\s+parse_client_hello_profile\s*\(", egress_code)
    fn_body = extract_balanced(egress_code, fn_m.start())
    match_m = re.search(r"match\s+lower\.as_str\(\)\s*\{", fn_body)
    match_body = extract_balanced(fn_body, match_m.start())[1:-1]

    aliases_by_profile: dict[str, list[str]] = {v: [] for v in all_variants}
    random_aliases: list[str] = []
    random_pool: list[str] = []

    # Empty string default
    empty_m = re.search(r'""\s*=>\s*return\s+Ok\(for_reality\.then_some\(ClientHelloProfile::([A-Za-z0-9_]+)\)\)', match_body)
    if empty_m:
        aliases_by_profile[empty_m.group(1)].append("")

    # Random arm
    rand_m = re.search(r'((?:"[^"]*"\s*\|\s*)*"[^"]*")\s*=>\s*\{([^}]+)\}', match_body, flags=re.S)
    if rand_m and "CHOICES" in rand_m.group(2):
        random_aliases = re.findall(r'"([^"]*)"', rand_m.group(1))
        random_pool = re.findall(r"ClientHelloProfile::([A-Za-z0-9_]+)", rand_m.group(2))

    # Direct arms
    arm_re = re.compile(
        r'((?:"[^"]*"\s*\|\s*)*"[^"]*")\s*=>\s*(?:\{\s*)?ClientHelloProfile::([A-Za-z0-9_]+)',
        flags=re.S,
    )
    for am in arm_re.finditer(match_body):
        pats = re.findall(r'"([^"]*)"', am.group(1))
        target = am.group(2)
        if pats == [""]:
            continue
        aliases_by_profile[target].extend(pats)

    # 5. TLS 1.3 cipher_suites from config.rs
    cs_fn_m = re.search(r"fn\s+cipher_suites\s*\([^)]*\)\s*->\s*&'static\s+\[CipherSuite\]\s*\{", config_code)
    cs_fn_body = extract_balanced(config_code, cs_fn_m.start())
    tls13_ciphers_by_profile: dict[str, list[str]] = {}
    for arm_m in re.finditer(r"((?:Self::[A-Za-z0-9_]+\s*\|\s*)*Self::[A-Za-z0-9_]+)\s*=>\s*&(\[[^\]]*\])", cs_fn_body, flags=re.S):
        profs = re.findall(r"Self::([A-Za-z0-9_]+)", arm_m.group(1))
        suites = [
            RUSTLS_CIPHER_HEX[s]
            for s in re.findall(r"CipherSuite::([A-Z0-9_]+)", arm_m.group(2))
            if s.startswith("TLS13_")
        ]
        for p in profs:
            if p != "Default":
                tls13_ciphers_by_profile[p] = suites

    # 6. named_groups from config.rs
    ng_fn_m = re.search(r"fn\s+named_groups\s*\([^)]*\)\s*->\s*&'static\s+\[NamedGroup\]\s*\{", config_code)
    ng_fn_body = extract_balanced(config_code, ng_fn_m.start())
    named_groups_by_profile: dict[str, list[str]] = {}
    for arm_m in re.finditer(r"((?:Self::[A-Za-z0-9_]+\s*\|\s*)*Self::[A-Za-z0-9_]+)\s*=>\s*&(\[[^\]]*\])", ng_fn_body, flags=re.S):
        profs = re.findall(r"Self::([A-Za-z0-9_]+)", arm_m.group(1))
        groups = [RUSTLS_GROUP_HEX[g] for g in re.findall(r"NamedGroup::([A-Za-z0-9_]+)", arm_m.group(2))]
        for p in profs:
            if p != "Default":
                named_groups_by_profile[p] = groups

    # 7. extension_order from config.rs
    eo_fn_m = re.search(r"fn\s+extension_order\s*\([^)]*\)\s*->\s*&'static\s+\[crate::msgs::ExtensionType\]\s*\{", config_code)
    eo_fn_body = extract_balanced(config_code, eo_fn_m.start())
    ext_order_by_profile: dict[str, list[str]] = {}
    for arm_m in re.finditer(r"((?:Self::[A-Za-z0-9_]+\s*\|\s*)*Self::[A-Za-z0-9_]+)\s*=>\s*&(\[[^\]]*\])", eo_fn_body, flags=re.S):
        profs = re.findall(r"Self::([A-Za-z0-9_]+)", arm_m.group(1))
        exts = [RUSTLS_EXT_CANON[e] for e in re.findall(r"ExtensionType::([A-Za-z0-9_]+)", arm_m.group(2))]
        for p in profs:
            if p != "Default":
                ext_order_by_profile[p] = exts

    # 8. Parse profile family sets from hs.rs
    def parse_family_set(var_name: str) -> set[str]:
        m = re.search(rf"let\s+{var_name}\s*=\s*matches!\(", hs_code)
        if not m:
            return set()
        block = extract_balanced(hs_code, m.start(), "(", ")")
        return set(re.findall(r"ClientHelloProfile::([A-Za-z0-9_]+)", block))

    firefox_family = parse_family_set("firefox_profile")
    chromium_family = parse_family_set("chromium_profile")
    safari_family = parse_family_set("safari_profile")

    # 9. ALPS codepoint in enums.rs
    alps_cp_m = re.search(r"ApplicationSettings\s*=>\s*(0x[0-9a-fA-F]+)", enums_code)
    alps_codepoint = norm_hex(alps_cp_m.group(1)) if alps_cp_m else "0x44cd"
    has_legacy_alps_ext = "ApplicationSettingsLegacy" in enums_code

    # 10. Parse REALITY wire overrides in hs.rs
    # Extract cipher_suites appends
    def extract_hs_ciphers(pattern: str) -> list[str]:
        m = re.search(pattern, hs_code, flags=re.S)
        if not m:
            return []
        block = extract_balanced(hs_code, m.start(), "{", "}")
        arr_m = re.search(r"\[([^\]]+)\]\s*\.into_iter\(\)\s*\.map\(CipherSuite\)", block, flags=re.S)
        return [norm_hex(x.strip()) for x in arr_m.group(1).split(",") if x.strip()] if arr_m else []

    hs_ciphers_firefox = extract_hs_ciphers(r"if\s+reality_browser_hello\s*&&\s*profile\s*==\s*ClientHelloProfile::Firefox\s*\{")
    hs_ciphers_xray_ff = extract_hs_ciphers(r"else\s+if\s+reality_browser_hello\s*&&\s*profile\s*==\s*ClientHelloProfile::XrayFirefox\s*\{")
    hs_ciphers_ff120 = extract_hs_ciphers(r"else\s+if\s+reality_browser_hello\s*&&\s*profile\s*==\s*ClientHelloProfile::Firefox120\s*\{")
    hs_ciphers_chromium = extract_hs_ciphers(r"else\s+if\s+reality_browser_hello\s*&&\s*chromium_profile\s*\{")
    hs_ciphers_ios14 = extract_hs_ciphers(r"else\s+if\s+reality_browser_hello\s*&&\s*profile\s*==\s*ClientHelloProfile::Ios14\s*\{")
    hs_ciphers_safari = extract_hs_ciphers(r"else\s+if\s+reality_browser_hello\s*&&\s*safari_profile\s*\{")

    # Parse reality_browser_hello block for groups, sigalgs, cert_comp, alps, etc.
    rbh_m = re.search(r"if\s+reality_browser_hello\s*\{", hs_code)
    rbh_block = extract_balanced(hs_code, rbh_m.start())

    # Chromium block
    chr_m = re.search(r"if\s+chromium_profile\s*\{", rbh_block)
    chr_block = extract_balanced(rbh_block, chr_m.start())
    chr_mldsa_m = re.search(r"if\s+matches!\(([^)]+)\)\s*\{\s*sigs\.extend\(\[([^\]]+)\]", chr_block, flags=re.S)
    chr_mldsa_profs = set(re.findall(r"ClientHelloProfile::([A-Za-z0-9_]+)", chr_mldsa_m.group(1))) if chr_mldsa_m else set()
    chr_mldsa_sigs = [norm_hex(x.strip()) for x in chr_mldsa_m.group(2).split(",") if x.strip()] if chr_mldsa_m else []
    chr_base_sigs_m = re.search(r"sigs\.extend\(\s*\[([^\]]+)\]\s*\.into_iter\(\)\s*\.map\(SignatureScheme\)", chr_block[chr_mldsa_m.end() :] if chr_mldsa_m else chr_block, flags=re.S)
    chr_base_sigs = [norm_hex(x.strip()) for x in chr_base_sigs_m.group(1).split(",") if x.strip()] if chr_base_sigs_m else []
    chr_grease_sig_profs = set(re.findall(r"if\s+profile\s*==\s*ClientHelloProfile::([A-Za-z0-9_]+)\s*\{\s*sigs\.push\(SignatureScheme\(grease_value", chr_block))
    chr_cert_comp = [RUSTLS_CERT_COMP_ID[c] for c in re.findall(r"CertificateCompressionAlgorithm::([A-Za-z0-9_]+)", chr_block)]

    # Safari block
    saf_m = re.search(r"else\s+if\s+safari_profile\s*\{", rbh_block)
    saf_block = extract_balanced(rbh_block, saf_m.start())
    saf_groups_m = re.search(r"groups\.extend\(\[([^\]]+)\]", saf_block)
    saf_base_groups = [norm_hex(x.strip()) for x in saf_groups_m.group(1).split(",") if x.strip()] if saf_groups_m else []
    saf_sig_arrays = re.findall(r"\[([0x0-9a-fA-F,\s]+)\]\s*\.into_iter\(\)\s*\.map\(SignatureScheme\)", saf_block)
    saf_latest_sigs = [norm_hex(x.strip()) for x in saf_sig_arrays[0].split(",") if x.strip()] if len(saf_sig_arrays) >= 1 else []
    saf_legacy_sigs = [norm_hex(x.strip()) for x in saf_sig_arrays[1].split(",") if x.strip()] if len(saf_sig_arrays) >= 2 else []
    saf_cert_comp = [RUSTLS_CERT_COMP_ID[c] for c in re.findall(r"CertificateCompressionAlgorithm::([A-Za-z0-9_]+)", saf_block)]

    # Firefox block
    ff_m = re.search(r"else\s+if\s+firefox_profile\s*\{", rbh_block)
    ff_block = extract_balanced(rbh_block, ff_m.start())
    ff_group_arrays = re.findall(r"groups\.extend\(\[([^\]]+)\]", ff_block)
    ff_base_groups = [norm_hex(x.strip()) for x in ff_group_arrays[0].split(",") if x.strip()] if len(ff_group_arrays) >= 1 else []
    ff_extra_groups = [norm_hex(x.strip()) for x in ff_group_arrays[1].split(",") if x.strip()] if len(ff_group_arrays) >= 2 else []
    ff_extra_profs_m = re.search(r"if\s+matches!\(([^)]+)\)\s*\{\s*groups\.extend", ff_block, flags=re.S)
    ff_extra_profs = set(re.findall(r"ClientHelloProfile::([A-Za-z0-9_]+)", ff_extra_profs_m.group(1))) if ff_extra_profs_m else set()
    ff_sig_arrays = re.findall(r"\[([0x0-9a-fA-F,\s]+)\]\s*\.into_iter\(\)\s*\.map\(SignatureScheme\)", ff_block)
    ff_sigs = [norm_hex(x.strip()) for x in ff_sig_arrays[0].split(",") if x.strip()] if len(ff_sig_arrays) >= 1 else []
    ff_dc_sigs = [norm_hex(x.strip()) for x in ff_sig_arrays[1].split(",") if x.strip()] if len(ff_sig_arrays) >= 2 else []
    ff_cert_comp = [RUSTLS_CERT_COMP_ID[c] for c in re.findall(r"CertificateCompressionAlgorithm::([A-Za-z0-9_]+)", ff_block)]
    ff_rsl_m = re.search(r"exts\.record_size_limit\s*=\s*Some\((0x[0-9a-fA-F]+)\)", ff_block)
    ff_rsl = norm_hex(ff_rsl_m.group(1)) if ff_rsl_m else None

    # SCT check in hs.rs
    sct_unconditional_browser = bool(re.search(r"if\s+is_browser\s*&&\s*retryreq\.is_none\(\)\s*&&\s*!input\.protocol\.is_quic\(\)\s*\{\s*exts\.sct_request\s*=\s*Some\(\(\)\);", hs_code))

    # GREASE ECH block in hs.rs
    ech_m = re.search(r"if\s+config\.ech_mode\.is_none\(\)\s*&&\s*retryreq\.is_none\(\)\s*&&\s*!input\.protocol\.is_quic\(\)\s*\{", hs_code)
    ech_block = extract_balanced(hs_code, ech_m.start()) if ech_m else ""

    def parse_ech_call(sub: str) -> dict[str, Any] | None:
        m = re.search(
            r"browser_grease_ech\([^,]+,\s*([A-Za-z0-9_]+),\s*(Some\(HpkeAead::([A-Z0-9_]+)\)|None)\s*,?\s*\)",
            sub,
            flags=re.S,
        )
        if not m:
            return None
        len_expr = m.group(1)
        if len_expr.isdigit():
            payload_lens = [int(len_expr)]
        else:
            arr_m = re.search(r"\[([0-9,\s]+)\]", sub)
            payload_lens = [int(x.strip()) for x in arr_m.group(1).split(",") if x.strip()] if arr_m else []
        if m.group(2) == "None":
            aeads = ["0x0001", "0x0003"]
        else:
            aeads = [RUSTLS_HPKE_AEAD_HEX[m.group(3)]]
        return {"aeads": aeads, "payload_lens": payload_lens}

    ech_xray_chr_m = re.search(r"if\s+matches!\(\s*profile,\s*ClientHelloProfile::XrayChrome\s*\|\s*ClientHelloProfile::Chrome120\s*\)\s*\{", ech_block, flags=re.S)
    ech_xray_chr = parse_ech_call(extract_balanced(ech_block, ech_xray_chr_m.start())) if ech_xray_chr_m else None
    ech_chr_m = re.search(r"(?:else\s+)?if\s+chromium_profile\s*&&\s*profile\s*!=\s*ClientHelloProfile::Edge85\s*\{", ech_block)
    ech_chr = parse_ech_call(extract_balanced(ech_block, ech_chr_m.start())) if ech_chr_m else None
    ech_ff_m = re.search(r"else\s+if\s+profile\s*==\s*ClientHelloProfile::Firefox\s*\{", ech_block)
    ech_ff = parse_ech_call(extract_balanced(ech_block, ech_ff_m.start())) if ech_ff_m else None
    ech_ff_other_m = re.search(r"else\s+if\s+firefox_profile\s*\{", ech_block)
    ech_ff_other = parse_ech_call(extract_balanced(ech_block, ech_ff_other_m.start())) if ech_ff_other_m else None

    # Legacy TLS 1.1/1.0 supported_versions profiles in hs.rs
    legacy_sv_profs: set[str] = set()
    for lsv_m in re.finditer(r"legacy_tls10_11\s*:\s*(.*?)(?:\.\.supported_versions|\})", hs_code, flags=re.S):
        legacy_sv_profs.update(re.findall(r"ClientHelloProfile::([A-Za-z0-9_]+)", lsv_m.group(1)))

    # Padding check in hs.rs
    emits_padding = "ExtensionType::Padding" in hs_code or ".padding" in hs_code

    profiles: dict[str, dict[str, Any]] = {}
    for variant in all_variants:
        offers_mlkem = variant in mlkem_set
        uses_grease = variant in grease_set
        is_chromium = variant in chromium_family
        is_safari = variant in safari_family
        is_firefox = variant in firefox_family

        # Cipher suites
        ciphers = list(tls13_ciphers_by_profile[variant])
        if uses_grease:
            ciphers.insert(0, "GREASE")
        if variant == "Firefox":
            ciphers.extend(hs_ciphers_firefox)
        elif variant == "XrayFirefox":
            ciphers.extend(hs_ciphers_xray_ff)
        elif variant == "Firefox120":
            ciphers.extend(hs_ciphers_ff120)
        elif is_chromium:
            ciphers.extend(hs_ciphers_chromium)
        elif variant == "Ios14":
            ciphers.extend(hs_ciphers_ios14)
        elif is_safari:
            ciphers.extend(hs_ciphers_safari)

        # Supported groups
        if is_safari:
            groups = ["GREASE"] + (["0x11ec"] if offers_mlkem else []) + list(saf_base_groups)
        elif is_firefox:
            groups = (["0x11ec"] if offers_mlkem else []) + list(ff_base_groups)
            if variant in ff_extra_profs:
                groups.extend(ff_extra_groups)
        else:
            groups = (["GREASE"] if uses_grease else []) + list(named_groups_by_profile[variant])

        # Key shares
        key_shares: list[str] = []
        if uses_grease:
            key_shares.append("GREASE")
        if offers_mlkem:
            key_shares.append("0x11ec")
        key_shares.append("0x001d")
        if is_firefox:
            key_shares.append("0x0017")

        # Signature algorithms
        if is_chromium:
            sigs: list[str] = []
            if variant in chr_grease_sig_profs:
                sigs.append("GREASE")
            if variant in chr_mldsa_profs:
                sigs.extend(chr_mldsa_sigs)
            sigs.extend(chr_base_sigs)
        elif is_safari:
            sigs = list(saf_latest_sigs if variant == "Safari" else saf_legacy_sigs)
        else:
            sigs = list(ff_sigs)

        # Supported versions
        supported_versions = (["GREASE"] if uses_grease else []) + ["0x0304", "0x0303"]
        if variant in legacy_sv_profs:
            supported_versions.extend(["0x0302", "0x0301"])

        # Cert compression
        if is_chromium:
            cert_comp = list(chr_cert_comp)
        elif is_safari:
            cert_comp = [] if variant == "Ios14" else list(saf_cert_comp)
        else:
            cert_comp = [] if variant == "Firefox120" else list(ff_cert_comp)

        # ALPS
        if is_chromium and variant != "Edge85":
            cp = "0x4469" if (variant == "Chrome120" and has_legacy_alps_ext) else alps_codepoint
            alps = {"codepoint": cp, "protocols": ["h2"]}
        else:
            alps = None

        # GREASE ECH
        if variant in ("XrayChrome", "Chrome120") and ech_xray_chr is not None:
            grease_ech = ech_xray_chr
        elif is_chromium and variant != "Edge85":
            grease_ech = ech_chr
        elif variant == "Firefox":
            grease_ech = ech_ff
        elif is_firefox:
            grease_ech = ech_ff_other
        else:
            grease_ech = None

        # Delegated credentials & record size limit
        dc = list(ff_dc_sigs) if is_firefox else []
        rsl = ff_rsl if is_firefox else None

        # Extensions list
        order = list(ext_order_by_profile[variant])
        shuffle = len(order) == 0
        if shuffle:
            # Build set of emitted extensions for shuffled Chromium profiles
            exts = [
                "grease_head",
                "server_name",
                "extended_master_secret",
                "renegotiation_info",
                "supported_groups",
                "ec_point_formats",
                "session_ticket",
                "alpn",
                "status_request",
                "signature_algorithms",
                "sct",
                "key_share",
                "psk_key_exchange_modes",
                "supported_versions",
                "compress_certificate",
            ]
            if alps:
                exts.append("application_settings" if alps["codepoint"] == "0x4469" else "application_settings_new")
            if grease_ech:
                exts.append("encrypted_client_hello")
            exts.append("grease_tail")
            if emits_padding:
                exts.append("padding")
        else:
            # Fixed order: filter out extensions not actually populated in hs.rs
            exts = []
            for e in order:
                if e == "compress_certificate" and not cert_comp:
                    continue
                if e == "sct" and not sct_unconditional_browser and variant == "Firefox120":
                    continue
                exts.append(e)
            if grease_ech and "encrypted_client_hello" not in exts:
                exts.append("encrypted_client_hello")
            if emits_padding and uses_grease and "padding" not in exts:
                exts.append("padding")

        profiles[variant] = {
            "id": variant,
            "aliases": aliases_by_profile[variant],
            "offers_mlkem": offers_mlkem,
            "grease": {
                "enabled": uses_grease,
                "cipher": uses_grease,
                "group": uses_grease,
                "version": uses_grease,
                "extensions": uses_grease,
                "key_share": uses_grease,
                "signature_algorithms": variant in chr_grease_sig_profs,
            },
            "shuffle_extensions": shuffle,
            "cipher_suites": ciphers,
            "supported_groups": groups,
            "key_shares": key_shares,
            "signature_algorithms": sigs,
            "supported_versions": supported_versions,
            "extensions": exts,
            "cert_compression": cert_comp,
            "alps": alps,
            "grease_ech": grease_ech,
            "delegated_credentials": dc,
            "record_size_limit": rsl,
            "padding": {"enabled": True, "min_unpadded": 256, "target_len": 512} if (emits_padding and uses_grease) else None,
        }

    return {
        "variants": all_variants,
        "random_aliases": random_aliases,
        "random_pool": random_pool,
        "profiles": profiles,
    }


# =============================================================================
# CHECK MODE
# =============================================================================

def check_core(core_name: str, spec: dict[str, Any], actual: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    spec_ids = [p["id"] for p in spec["profiles"]]

    if set(actual["variants"]) != set(spec_ids):
        errors.append(
            f"[{core_name}] enum variants mismatch: expected {spec_ids}, got {actual['variants']}"
        )

    if set(actual["random_aliases"]) != set(spec["random_aliases"]):
        errors.append(
            f"[{core_name}] random_aliases mismatch: expected {spec['random_aliases']}, got {actual['random_aliases']}"
        )

    if actual["random_pool"] != spec["random_pool"]:
        errors.append(
            f"[{core_name}] random_pool mismatch: expected {spec['random_pool']}, got {actual['random_pool']}"
        )

    # For crust, verify is_known_name covers every non-empty alias + random aliases
    if "known_names" in actual:
        expected_known = set(spec["random_aliases"])
        for p in spec["profiles"]:
            for a in p["aliases"]:
                if a != "":
                    expected_known.add(a)
        missing = sorted(expected_known - actual["known_names"])
        extra = sorted(actual["known_names"] - expected_known)
        if missing or extra:
            errors.append(
                f"[{core_name}] is_known_name drift: missing={missing}, extra={extra}"
            )

    fields_to_compare = [
        "offers_mlkem",
        "grease",
        "shuffle_extensions",
        "cipher_suites",
        "supported_groups",
        "key_shares",
        "signature_algorithms",
        "supported_versions",
        "cert_compression",
        "alps",
        "grease_ech",
        "delegated_credentials",
        "record_size_limit",
        "padding",
    ]

    for p in spec["profiles"]:
        pid = p["id"]
        if pid not in actual["profiles"]:
            errors.append(f"[{core_name}:{pid}] profile missing from core")
            continue
        act = actual["profiles"][pid]

        if act.get("sigalg_grease_is_static_bug"):
            errors.append(
                f"[{core_name}:{pid}] signature_algorithms GREASE uses static 0x0a0a instead of per-hello random GREASE value"
            )

        if set(act["aliases"]) != set(p["aliases"]):
            errors.append(
                f"[{core_name}:{pid}] aliases mismatch:\n"
                f"    spec:   {sorted(p['aliases'])}\n"
                f"    actual: {sorted(act['aliases'])}"
            )

        for field in fields_to_compare:
            if act[field] != p[field]:
                errors.append(
                    f"[{core_name}:{pid}] {field} mismatch:\n"
                    f"    spec:   {p[field]}\n"
                    f"    actual: {act[field]}"
                )

        # Extensions: exact order for fixed profiles, exact set for shuffled profiles
        if p["shuffle_extensions"]:
            if set(act["extensions"]) != set(p["extensions"]):
                missing = sorted(set(p["extensions"]) - set(act["extensions"]))
                extra = sorted(set(act["extensions"]) - set(p["extensions"]))
                errors.append(
                    f"[{core_name}:{pid}] extensions set mismatch: missing={missing}, extra={extra}"
                )
        else:
            if act["extensions"] != p["extensions"]:
                errors.append(
                    f"[{core_name}:{pid}] extensions order/set mismatch:\n"
                    f"    spec:   {p['extensions']}\n"
                    f"    actual: {act['extensions']}"
                )

    return errors


# =============================================================================
# GENERATE-RUST MODE
# =============================================================================

def fmt_u16_list(items: list[str]) -> str:
    return ", ".join(items)


def generate_crust_rust(spec: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("// === GENERATED FROM fingerprints/profiles.json (CRUST) ===")
    lines.append("")
    lines.append("#[derive(Clone, Copy, Debug, PartialEq, Eq)]")
    lines.append("pub(crate) enum HelloProfile {")
    for p in spec["profiles"]:
        lines.append(f"    {p['id']},")
    lines.append("}")
    lines.append("")
    lines.append("impl HelloProfile {")
    mlkem_ids = [f"Self::{p['id']}" for p in spec["profiles"] if p["offers_mlkem"]]
    lines.append("    pub(crate) const fn offers_mlkem(self) -> bool {")
    lines.append("        matches!(self, " + " | ".join(mlkem_ids) + ")")
    lines.append("    }")
    lines.append("")
    known: list[str] = []
    for p in spec["profiles"]:
        for a in p["aliases"]:
            if a:
                known.append(f'"{a}"')
    for a in spec["random_aliases"]:
        known.append(f'"{a}"')
    lines.append("    pub(crate) fn is_known_name(fingerprint: &str) -> bool {")
    lines.append("        let lower = fingerprint.trim().to_ascii_lowercase();")
    lines.append("        matches!(lower.as_str(), " + " | ".join(known) + ")")
    lines.append("    }")
    lines.append("")
    lines.append("    pub(crate) fn resolve(fingerprint: Option<&str>) -> Self {")
    lines.append("        let Some(raw) = fingerprint else { return Self::Chrome; };")
    lines.append("        let lower = raw.trim().to_ascii_lowercase();")
    lines.append("        match lower.as_str() {")
    for p in spec["profiles"]:
        pats = " | ".join(f'"{a}"' for a in p["aliases"])
        lines.append(f"            {pats} => Self::{p['id']},")
    rpats = " | ".join(f'"{a}"' for a in spec["random_aliases"])
    pool = spec["random_pool"]
    lines.append(f"            {rpats} => match rand::random::<u8>() % {len(pool)} {{")
    for idx, pid in enumerate(pool):
        arm = "_" if idx == len(pool) - 1 else str(idx)
        lines.append(f"                {arm} => Self::{pid},")
    lines.append("            },")
    lines.append("            other => {")
    lines.append('                tracing::warn!("client-fingerprint=\\"{other}\\" has no TLS 1.3 profile; using \\"chrome\\"");')
    lines.append("                Self::Chrome")
    lines.append("            }")
    lines.append("        }")
    lines.append("    }")
    lines.append("}")
    lines.append("")

    for p in spec["profiles"]:
        const_name = re.sub(r"(?<!^)(?=[A-Z0-9])", "_", p["id"]).upper()
        # Normalize Chrome120 -> CHROME_120 etc.
        const_name = re.sub(r"([A-Z])_(\d)", r"\1_\2", const_name)
        const_name = re.sub(r"(\d)_(\d)", r"\1\2", const_name)
        base_groups = [g for g in p["supported_groups"] if g != "0x11ec"]
        lines.append(f"/// {p['description']}")
        lines.append(f"const {const_name}: Spec = Spec {{")
        lines.append(f"    cipher_suites: &[{fmt_u16_list(p['cipher_suites'])}],")
        lines.append("    extensions: &[")
        for ext in p["extensions"]:
            if ext in ("grease_head", "grease_tail"):
                lines.append("        Ext::Grease,")
            elif ext == "server_name":
                lines.append("        Ext::ServerName,")
            elif ext == "extended_master_secret":
                lines.append("        Ext::ExtendedMasterSecret,")
            elif ext == "renegotiation_info":
                lines.append("        Ext::RenegotiationInfo,")
            elif ext == "supported_groups":
                lines.append(f"        Ext::SupportedGroups(&[{fmt_u16_list(base_groups)}]),")
            elif ext == "ec_point_formats":
                lines.append("        Ext::PointFormats,")
            elif ext == "session_ticket":
                lines.append("        Ext::SessionTicket,")
            elif ext == "alpn":
                lines.append("        Ext::Alpn,")
            elif ext == "status_request":
                lines.append("        Ext::StatusRequest,")
            elif ext == "signature_algorithms":
                lines.append(f"        Ext::SignatureAlgorithms(&[{fmt_u16_list(p['signature_algorithms'])}]),")
            elif ext == "delegated_credentials":
                lines.append(f"        Ext::DelegatedCredentials(&[{fmt_u16_list(p['delegated_credentials'])}]),")
            elif ext == "sct":
                lines.append("        Ext::Sct,")
            elif ext == "key_share":
                g = "true" if "GREASE" in p["key_shares"] else "false"
                p256 = "true" if "0x0017" in p["key_shares"] else "false"
                lines.append(f"        Ext::KeyShare {{ grease: {g}, p256: {p256} }},")
            elif ext == "psk_key_exchange_modes":
                lines.append("        Ext::PskModes,")
            elif ext == "supported_versions":
                lines.append(f"        Ext::SupportedVersions(&[{fmt_u16_list(p['supported_versions'])}]),")
            elif ext == "record_size_limit":
                lines.append(f"        Ext::RecordSizeLimit({p['record_size_limit']}),")
            elif ext == "compress_certificate":
                cc = p["cert_compression"]
                if len(cc) == 1:
                    lines.append(f"        Ext::CompressCertificate({cc[0]}),")
                else:
                    lines.append(f"        Ext::CompressCertificates(&[{', '.join(str(x) for x in cc)}]),")
            elif ext == "application_settings":
                lines.append("        Ext::ApplicationSettings,")
            elif ext == "application_settings_new":
                lines.append("        Ext::ApplicationSettingsNew,")
            elif ext == "encrypted_client_hello":
                ech = p["grease_ech"]
                aeads = ", ".join(ech["aeads"])
                lens = ", ".join(str(x) for x in ech["payload_lens"])
                lines.append(f"        Ext::GreaseEch {{ aeads: &[{aeads}], payload_lens: &[{lens}] }},")
            elif ext == "padding":
                lines.append("        Ext::Padding,")
        lines.append("    ],")
        lines.append(f"    shuffle: {'true' if p['shuffle_extensions'] else 'false'},")
        lines.append("};")
        lines.append("")
    lines.append("")
    lines.append("### QUIC / HTTP/3 Browser Profiles")
    lines.append("")
    lines.append("| Profile | Version | ALPN | Initial Pad | Max Data | Stream Bidi (L/R) | GREASE Bit/TP | Shuffle | H3 GREASE |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for p in quic_profiles_from_spec(spec):
        q = p["quic"]
        alpn = ",".join(q["alpn"])
        gb = "Yes" if q["grease_quic_bit"] else "No"
        gtp = "Yes" if q["grease_transport_parameter"] else "No"
        shuf = "Yes" if q["shuffle_transport_params"] else "No"
        h3g = "Yes" if q["h3"]["send_grease"] else "No"
        lines.append(
            f"| `{p['id']}` ({p['label']}) | `{q['version']}` | `{alpn}` | {q['initial_packet_size']} B | "
            f"{q['initial_max_data']} | {q['initial_max_stream_data_bidi_local']}/{q['initial_max_stream_data_bidi_remote']} | "
            f"{gb}/{gtp} | {shuf} | {h3g} |"
        )
    return "\n".join(lines)


def generate_xrust_rust(spec: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("// === GENERATED FROM fingerprints/profiles.json (XRUST) ===")
    lines.append("")
    lines.append("// 1. reality-rs/rustls/src/client/config.rs — ClientHelloProfile")
    lines.append("#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]")
    lines.append("#[non_exhaustive]")
    lines.append("pub enum ClientHelloProfile {")
    lines.append("    #[default]")
    lines.append("    Default,")
    for p in spec["profiles"]:
        lines.append(f"    /// {p['description']}")
        lines.append(f"    {p['id']},")
    lines.append("}")
    lines.append("")
    mlkem_ids = ["Self::Default"] + [f"Self::{p['id']}" for p in spec["profiles"] if p["offers_mlkem"]]
    lines.append("impl ClientHelloProfile {")
    lines.append("    pub const fn offers_mlkem(self) -> bool {")
    lines.append("        matches!(self, " + " | ".join(mlkem_ids) + ")")
    lines.append("    }")
    lines.append("}")
    lines.append("")
    lines.append("// 2. prototype/src/egress.rs — parse_client_hello_profile match arms")
    lines.append("match lower.as_str() {")
    for p in spec["profiles"]:
        if "" in p["aliases"]:
            lines.append(f'    "" => return Ok(for_reality.then_some(ClientHelloProfile::{p["id"]})),')
        non_empty = [a for a in p["aliases"] if a != ""]
        if non_empty:
            pats = " | ".join(f'"{a}"' for a in non_empty)
            lines.append(f"    {pats} => ClientHelloProfile::{p['id']},")
    rpats = " | ".join(f'"{a}"' for a in spec["random_aliases"])
    pool = ", ".join(f"ClientHelloProfile::{pid}" for pid in spec["random_pool"])
    lines.append(f"    {rpats} => {{")
    lines.append(f"        const CHOICES: [ClientHelloProfile; {len(spec['random_pool'])}] = [{pool}];")
    lines.append("        let mut byte = [0u8; 1];")
    lines.append("        let _ = aws_lc_rs::rand::fill(&mut byte);")
    lines.append("        CHOICES[(byte[0] as usize) % CHOICES.len()]")
    lines.append("    }")
    lines.append('    other => bail!("unsupported TLS/REALITY fingerprint: {other}"),')
    lines.append("}")
    lines.append("")
    lines.append("// 3. Wire TLS 1.2+ cipher suite tails & signature schemes (for hs.rs)")
    for p in spec["profiles"]:
        tail = [c for c in p["cipher_suites"] if c not in ("GREASE", "0x1301", "0x1302", "0x1303")]
        lines.append(f"// {p['id']} ({p['label']}):")
        lines.append(f"//   tls12_ciphers: &[{', '.join(tail)}]")
        lines.append(f"//   groups:        &[{', '.join(p['supported_groups'])}]")
        lines.append(f"//   sig_algs:      &[{', '.join(p['signature_algorithms'])}]")
        lines.append(f"//   versions:      &[{', '.join(p['supported_versions'])}]")
        lines.append(f"//   cert_comp:     &[{', '.join(str(x) for x in p['cert_compression'])}]")
        lines.append(f"//   alps:          {p['alps']}")
        lines.append(f"//   grease_ech:    {p['grease_ech']}")
    lines.append("")
    lines.append("### QUIC / HTTP/3 Browser Profiles")
    lines.append("")
    lines.append("| Profile | Version | ALPN | Initial Pad | Max Data | Stream Bidi (L/R) | GREASE Bit/TP | Shuffle | H3 GREASE |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for p in quic_profiles_from_spec(spec):
        q = p["quic"]
        alpn = ",".join(q["alpn"])
        gb = "Yes" if q["grease_quic_bit"] else "No"
        gtp = "Yes" if q["grease_transport_parameter"] else "No"
        shuf = "Yes" if q["shuffle_transport_params"] else "No"
        h3g = "Yes" if q["h3"]["send_grease"] else "No"
        lines.append(
            f"| `{p['id']}` ({p['label']}) | `{q['version']}` | `{alpn}` | {q['initial_packet_size']} B | "
            f"{q['initial_max_data']} | {q['initial_max_stream_data_bidi_local']}/{q['initial_max_stream_data_bidi_remote']} | "
            f"{gb}/{gtp} | {shuf} | {h3g} |"
        )
    return "\n".join(lines)


# =============================================================================
# QUIC / HTTP/3 SHARED CRATE GENERATOR & CHECKER (crates/xcommon/src/quic_fp.rs)
# =============================================================================

QUIC_PARAM_RUST_VARIANT: dict[str, str] = {
    "max_idle_timeout": "MaxIdleTimeout",
    "max_udp_payload_size": "MaxUdpPayloadSize",
    "initial_max_data": "InitialMaxData",
    "initial_max_stream_data_bidi_local": "InitialMaxStreamDataBidiLocal",
    "initial_max_stream_data_bidi_remote": "InitialMaxStreamDataBidiRemote",
    "initial_max_stream_data_uni": "InitialMaxStreamDataUni",
    "initial_max_streams_bidi": "InitialMaxStreamsBidi",
    "initial_max_streams_uni": "InitialMaxStreamsUni",
    "ack_delay_exponent": "AckDelayExponent",
    "max_ack_delay": "MaxAckDelay",
    "disable_active_migration": "DisableActiveMigration",
    "active_connection_id_limit": "ActiveConnectionIdLimit",
    "initial_source_connection_id": "InitialSourceConnectionId",
    "version_information": "VersionInformation",
    "max_datagram_frame_size": "MaxDatagramFrameSize",
    "grease_quic_bit": "GreaseQuicBit",
    "min_ack_delay_draft07": "MinAckDelayDraft07",
    "grease_transport_parameter": "GreaseTransportParameter",
}


def quic_profiles_from_spec(spec: dict[str, Any]) -> list[dict[str, Any]]:
    return [p for p in spec["profiles"] if p.get("quic") is not None]


def validate_quic_spec(spec: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    qprofiles = quic_profiles_from_spec(spec)
    ids = {p["id"] for p in qprofiles}
    for required in ("Chrome", "Firefox", "Safari", "Edge"):
        if required not in ids:
            errors.append(f"profiles.json missing quic section for required profile {required!r}")
    for p in qprofiles:
        q = p["quic"]
        pid = p["id"]
        if not q.get("alpn"):
            errors.append(f"{pid}.quic: alpn must be non-empty")
        if int(q.get("initial_packet_size", 0)) < 1200:
            errors.append(f"{pid}.quic: initial_packet_size must be >= 1200")
        if int(q.get("max_udp_payload_size", 0)) < 1200:
            errors.append(f"{pid}.quic: max_udp_payload_size must be >= 1200")
        if int(q.get("active_connection_id_limit", 0)) < 2:
            errors.append(f"{pid}.quic: active_connection_id_limit must be >= 2")
        for param in q.get("transport_param_order", []):
            if param not in QUIC_PARAM_RUST_VARIANT:
                errors.append(f"{pid}.quic: unknown transport_param_order entry {param!r}")
    return errors


def _quic_family_id(profile_id: str, quic_ids: set[str]) -> str:
    if profile_id in quic_ids:
        return profile_id
    low = profile_id.lower()
    if "firefox" in low:
        return "Firefox"
    if "safari" in low or "ios" in low:
        return "Safari"
    if "edge" in low:
        return "Edge"
    return "Chrome"


def generate_quic_xcommon_rust(spec: dict[str, Any]) -> str:
    qprofiles = quic_profiles_from_spec(spec)
    quic_ids = {p["id"] for p in qprofiles}

    lines: list[str] = [
        "// @generated by fingerprints/sync_fingerprints.py --generate-rust quic",
        "// DO NOT EDIT BY HAND — edit fingerprints/profiles.json and re-run the generator.",
        "",
        "//! Canonical QUIC Initial / HTTP/3 browser fingerprint profiles shared by",
        "//! `xrust` (`quinn`) and `crust` (`quiche`).",
        "",
        "/// Browser QUIC / HTTP/3 fingerprint identifier.",
        "#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]",
        "pub enum QuicProfileId {",
        "    #[default]",
    ]
    for p in qprofiles:
        lines.append(f"    /// {p['label']}")
        lines.append(f"    {p['id']},")
    lines.extend([
        "}",
        "",
        "/// QUIC transport parameter wire identifier.",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]",
        "pub enum QuicTransportParamId {",
        "    MaxIdleTimeout,",
        "    MaxUdpPayloadSize,",
        "    InitialMaxData,",
        "    InitialMaxStreamDataBidiLocal,",
        "    InitialMaxStreamDataBidiRemote,",
        "    InitialMaxStreamDataUni,",
        "    InitialMaxStreamsBidi,",
        "    InitialMaxStreamsUni,",
        "    AckDelayExponent,",
        "    MaxAckDelay,",
        "    DisableActiveMigration,",
        "    ActiveConnectionIdLimit,",
        "    InitialSourceConnectionId,",
        "    VersionInformation,",
        "    MaxDatagramFrameSize,",
        "    GreaseQuicBit,",
        "    MinAckDelayDraft07,",
        "    GreaseTransportParameter,",
        "}",
        "",
        "impl QuicTransportParamId {",
        "    /// RFC 9000 / extension wire codepoint (`None` for random GREASE `31*N + 27`).",
        "    pub const fn wire_id(self) -> Option<u64> {",
        "        match self {",
        "            Self::MaxIdleTimeout => Some(0x0001),",
        "            Self::MaxUdpPayloadSize => Some(0x0003),",
        "            Self::InitialMaxData => Some(0x0004),",
        "            Self::InitialMaxStreamDataBidiLocal => Some(0x0005),",
        "            Self::InitialMaxStreamDataBidiRemote => Some(0x0006),",
        "            Self::InitialMaxStreamDataUni => Some(0x0007),",
        "            Self::InitialMaxStreamsBidi => Some(0x0008),",
        "            Self::InitialMaxStreamsUni => Some(0x0009),",
        "            Self::AckDelayExponent => Some(0x000a),",
        "            Self::MaxAckDelay => Some(0x000b),",
        "            Self::DisableActiveMigration => Some(0x000c),",
        "            Self::ActiveConnectionIdLimit => Some(0x000e),",
        "            Self::InitialSourceConnectionId => Some(0x000f),",
        "            Self::VersionInformation => Some(0x0011),",
        "            Self::MaxDatagramFrameSize => Some(0x0020),",
        "            Self::GreaseQuicBit => Some(0x2ab2),",
        "            Self::MinAckDelayDraft07 => Some(0xff04de1a),",
        "            Self::GreaseTransportParameter => None,",
        "        }",
        "    }",
        "}",
        "",
        "/// HTTP/3 SETTINGS and GREASE behavior for a browser profile.",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub struct H3Profile {",
        "    pub send_grease: bool,",
        "    pub qpack_max_table_capacity: u64,",
        "    pub qpack_blocked_streams: u64,",
        "    pub max_field_section_size: u64,",
        "}",
        "",
        "/// QUIC Initial / HTTP/3 transport parameter profile.",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub struct QuicProfile {",
        "    pub id: QuicProfileId,",
        "    pub name: &'static str,",
        "    pub version: u32,",
        "    pub supported_versions: &'static [u32],",
        "    pub alpn: &'static [&'static [u8]],",
        "    pub initial_packet_size: u16,",
        "    pub max_udp_payload_size: u16,",
        "    pub max_idle_timeout_ms: u64,",
        "    pub initial_max_data: u64,",
        "    pub initial_max_stream_data_bidi_local: u64,",
        "    pub initial_max_stream_data_bidi_remote: u64,",
        "    pub initial_max_stream_data_uni: u64,",
        "    pub initial_max_streams_bidi: u64,",
        "    pub initial_max_streams_uni: u64,",
        "    pub ack_delay_exponent: u8,",
        "    pub max_ack_delay_ms: u64,",
        "    pub active_connection_id_limit: u64,",
        "    pub disable_active_migration: bool,",
        "    pub max_datagram_frame_size: Option<u64>,",
        "    pub grease_quic_bit: bool,",
        "    pub grease_transport_parameter: bool,",
        "    pub min_ack_delay_us: Option<u64>,",
        "    pub shuffle_transport_params: bool,",
        "    pub transport_param_order: &'static [QuicTransportParamId],",
        "    pub h3: H3Profile,",
        "}",
        "",
    ])

    for p in qprofiles:
        q = p["quic"]
        const_name = f"QUIC_{p['id'].upper()}"
        ver = f"0x{int(q['version'], 0):08x}"
        sup_vers = ", ".join(f"0x{int(v, 0):08x}" for v in q["supported_versions"])
        alpn = ", ".join(f'b"{a}"' for a in q["alpn"])
        dgram = "None" if q["max_datagram_frame_size"] is None else f"Some({q['max_datagram_frame_size']})"
        min_ack = "None" if q["min_ack_delay_us"] is None else f"Some({q['min_ack_delay_us']})"
        h3 = q["h3"]
        lines.append(f"pub const {const_name}: QuicProfile = QuicProfile {{")
        lines.append(f"    id: QuicProfileId::{p['id']},")
        lines.append(f"    name: \"{p['label']}\",")
        lines.append(f"    version: {ver},")
        lines.append(f"    supported_versions: &[{sup_vers}],")
        lines.append(f"    alpn: &[{alpn}],")
        lines.append(f"    initial_packet_size: {q['initial_packet_size']},")
        lines.append(f"    max_udp_payload_size: {q['max_udp_payload_size']},")
        lines.append(f"    max_idle_timeout_ms: {q['max_idle_timeout_ms']},")
        lines.append(f"    initial_max_data: {q['initial_max_data']},")
        lines.append(f"    initial_max_stream_data_bidi_local: {q['initial_max_stream_data_bidi_local']},")
        lines.append(f"    initial_max_stream_data_bidi_remote: {q['initial_max_stream_data_bidi_remote']},")
        lines.append(f"    initial_max_stream_data_uni: {q['initial_max_stream_data_uni']},")
        lines.append(f"    initial_max_streams_bidi: {q['initial_max_streams_bidi']},")
        lines.append(f"    initial_max_streams_uni: {q['initial_max_streams_uni']},")
        lines.append(f"    ack_delay_exponent: {q['ack_delay_exponent']},")
        lines.append(f"    max_ack_delay_ms: {q['max_ack_delay_ms']},")
        lines.append(f"    active_connection_id_limit: {q['active_connection_id_limit']},")
        lines.append(f"    disable_active_migration: {'true' if q['disable_active_migration'] else 'false'},")
        lines.append(f"    max_datagram_frame_size: {dgram},")
        lines.append(f"    grease_quic_bit: {'true' if q['grease_quic_bit'] else 'false'},")
        lines.append(f"    grease_transport_parameter: {'true' if q['grease_transport_parameter'] else 'false'},")
        lines.append(f"    min_ack_delay_us: {min_ack},")
        lines.append(f"    shuffle_transport_params: {'true' if q['shuffle_transport_params'] else 'false'},")
        lines.append("    transport_param_order: &[")
        for param in q["transport_param_order"]:
            lines.append(f"        QuicTransportParamId::{QUIC_PARAM_RUST_VARIANT[param]},")
        lines.append("    ],")
        lines.append("    h3: H3Profile {")
        lines.append(f"        send_grease: {'true' if h3['send_grease'] else 'false'},")
        lines.append(f"        qpack_max_table_capacity: {h3['qpack_max_table_capacity']},")
        lines.append(f"        qpack_blocked_streams: {h3['qpack_blocked_streams']},")
        lines.append(f"        max_field_section_size: {h3['max_field_section_size']},")
        lines.append("    },")
        lines.append("};")
        lines.append("")

    # Build alias map for all profiles -> QuicProfileId
    aliases_by_qid: dict[str, list[str]] = {p["id"]: [] for p in qprofiles}
    for p in spec["profiles"]:
        target_qid = _quic_family_id(p["id"], quic_ids)
        for alias in p["aliases"]:
            if alias not in aliases_by_qid[target_qid]:
                aliases_by_qid[target_qid].append(alias)

    all_consts = ", ".join(f"&QUIC_{p['id'].upper()}" for p in qprofiles)
    pool_ids = [pid for pid in spec["random_pool"] if pid in quic_ids]
    rpats = " | ".join(f'"{a}"' for a in spec["random_aliases"])

    lines.extend([
        "pub const ALL_QUIC_PROFILES: &[&QuicProfile] =",
        f"    &[{all_consts}];",
        "",
        "impl QuicProfile {",
        "    pub const fn from_id(id: QuicProfileId) -> &'static Self {",
        "        match id {",
    ])
    for p in qprofiles:
        lines.append(f"            QuicProfileId::{p['id']} => &QUIC_{p['id'].upper()},")
    lines.extend([
        "        }",
        "    }",
        "",
        "    /// Resolve a configured `fingerprint` / `client-fingerprint` name to a QUIC profile.",
        "    ///",
        "    /// Returns `None` for unrecognized names so callers can reject invalid config",
        "    /// or fall back to [`Self::resolve_or_default`].",
        "    pub fn resolve(fingerprint: &str, rand_byte: impl FnOnce() -> u8) -> Option<&'static Self> {",
        "        let lower = fingerprint.trim().to_ascii_lowercase();",
        "        let id = match lower.as_str() {",
    ])
    for p in qprofiles:
        alist = aliases_by_qid[p["id"]]
        if alist:
            lines.append("            #[rustfmt::skip]")
            pats = " | ".join(f'"{a}"' for a in alist)
            lines.append(f"            {pats} => QuicProfileId::{p['id']},")
    lines.extend([
        f"            {rpats} => {{",
        "                const CHOICES: &[QuicProfileId] = &[",
    ])
    for pid in pool_ids:
        lines.append(f"                    QuicProfileId::{pid},")
    lines.extend([
        "                ];",
        "                CHOICES[(rand_byte() as usize) % CHOICES.len()]",
        "            }",
        "            _ => return None,",
        "        };",
        "        Some(Self::from_id(id))",
        "    }",
        "",
        "    /// Resolve a fingerprint name, falling back to the default (`Chrome`) profile.",
        "    pub fn resolve_or_default(fingerprint: &str, rand_byte: impl FnOnce() -> u8) -> &'static Self {",
        "        Self::resolve(fingerprint, rand_byte).unwrap_or(&QUIC_CHROME)",
        "    }",
        "}",
        "",
        "#[cfg(test)]",
        "mod tests {",
        "    use super::*;",
        "",
        "    #[test]",
        "    fn all_browser_profiles_meet_rfc9000_invariants() {",
        "        assert_eq!(ALL_QUIC_PROFILES.len(), 4);",
        "        for p in ALL_QUIC_PROFILES {",
        "            assert_eq!(p.version, 0x0000_0001);",
        "            assert!(!p.alpn.is_empty());",
        "            assert!(p.initial_packet_size >= 1200);",
        "            assert!(p.max_udp_payload_size >= 1200);",
        "            assert!(p.active_connection_id_limit >= 2);",
        "            assert!(p.initial_max_data >= p.initial_max_stream_data_bidi_local);",
        "            assert!(p.initial_max_data >= p.initial_max_stream_data_bidi_remote);",
        "            assert!(p.initial_max_data >= p.initial_max_stream_data_uni);",
        "            assert!(!p.transport_param_order.is_empty());",
        "        }",
        "    }",
        "",
        "    #[test]",
        "    fn resolves_aliases_and_random_pool() {",
        "        let cases = [",
        "            (\"\", 0, QuicProfileId::Chrome),",
        "            (\"chrome\", 0, QuicProfileId::Chrome),",
        "            (\"firefox\", 0, QuicProfileId::Firefox),",
        "            (\"safari\", 0, QuicProfileId::Safari),",
        "            (\"ios\", 0, QuicProfileId::Safari),",
        "            (\"edge\", 0, QuicProfileId::Edge),",
        "            (\"random\", 1, QuicProfileId::Firefox),",
        "            (\"random\", 2, QuicProfileId::Safari),",
        "            (\"random\", 3, QuicProfileId::Edge),",
        "        ];",
        "        for (name, byte, expected) in cases {",
        "            assert_eq!(QuicProfile::resolve(name, || byte).unwrap().id, expected);",
        "        }",
        "        assert!(QuicProfile::resolve(\"nonexistent\", || 0).is_none());",
        "    }",
        "}",
        "",
    ])
    return "\n".join(lines)


def check_quic_xcommon(core_name: str, repo_root: Path, spec: dict[str, Any]) -> list[str]:
    errors = validate_quic_spec(spec)
    target = repo_root / "crates" / "xcommon" / "src" / "quic_fp.rs"
    if not target.exists():
        errors.append(f"{core_name}: missing generated QUIC profile module {target}")
        return errors
    expected = generate_quic_xcommon_rust(spec)
    actual = target.read_text(encoding="utf-8")
    if actual != expected:
        errors.append(
            f"{core_name}: crates/xcommon/src/quic_fp.rs is out of sync with profiles.json "
            "(run: python3 fingerprints/sync_fingerprints.py --generate-rust quic > crates/xcommon/src/quic_fp.rs)"
        )
    return errors


# =============================================================================
# SUMMARY MODE
# =============================================================================

def generate_summary(spec: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("### Latest Browser Profiles (Default)")
    lines.append("")
    lines.append("| `fingerprint` | Profile | Enum | ML-KEM | Suites | GREASE | Shuffle |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for p in spec["profiles"]:
        if p["tier"] != "latest":
            continue
        aliases = ", ".join(f'`""`' if a == "" else f"`{a}`" for a in p["aliases"])
        mlkem = "Yes" if p["offers_mlkem"] else "No"
        grease = "Yes" if p["grease"]["enabled"] else "No"
        shuffle = "Yes" if p["shuffle_extensions"] else "No"
        lines.append(
            f"| {aliases} | {p['label']} | `{p['id']}` | {mlkem} | {len(p['cipher_suites'])} | {grease} | {shuffle} |"
        )
    raliases = ", ".join(f"`{a}`" for a in spec["random_aliases"])
    lines.append(
        f"| {raliases} | Random from {', '.join(spec['random_pool'])} | *(random)* | Yes | — | — | — |"
    )
    lines.append("")
    lines.append("### Explicit Legacy Xray Profiles")
    lines.append("")
    lines.append("| `fingerprint` | Profile | Enum | ML-KEM | Suites | GREASE | Shuffle |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for p in spec["profiles"]:
        if p["tier"] != "legacy_xray":
            continue
        aliases = ", ".join(f"`{a}`" for a in p["aliases"])
        mlkem = "Yes" if p["offers_mlkem"] else "No"
        grease = "Yes" if p["grease"]["enabled"] else "No"
        shuffle = "Yes" if p["shuffle_extensions"] else "No"
        lines.append(
            f"| {aliases} | {p['label']} | `{p['id']}` | {mlkem} | {len(p['cipher_suites'])} | {grease} | {shuffle} |"
        )
    lines.append("")
    lines.append("### QUIC / HTTP/3 Browser Profiles")
    lines.append("")
    lines.append("| Profile | Version | ALPN | Initial Pad | Max Data | Stream Bidi (L/R) | GREASE Bit/TP | Shuffle | H3 GREASE |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for p in quic_profiles_from_spec(spec):
        q = p["quic"]
        alpn = ",".join(q["alpn"])
        gb = "Yes" if q["grease_quic_bit"] else "No"
        gtp = "Yes" if q["grease_transport_parameter"] else "No"
        shuf = "Yes" if q["shuffle_transport_params"] else "No"
        h3g = "Yes" if q["h3"]["send_grease"] else "No"
        lines.append(
            f"| `{p['id']}` ({p['label']}) | `{q['version']}` | `{alpn}` | {q['initial_packet_size']} B | "
            f"{q['initial_max_data']} | {q['initial_max_stream_data_bidi_local']}/{q['initial_max_stream_data_bidi_remote']} | "
            f"{gb}/{gtp} | {shuf} | {h3g} |"
        )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Unified XRUST + CRUST Browser Fingerprint Spec Validator & Rust Generator"
    )
    parser.add_argument(
        "--spec",
        type=Path,
        default=Path(__file__).resolve().parent / "profiles.json",
        help="Path to profiles.json",
    )
    parser.add_argument("--xrust", type=Path, default=DEFAULT_XRUST_ROOT, help="Path to XRUST root")
    parser.add_argument("--crust", type=Path, default=DEFAULT_CRUST_ROOT, help="Path to CRUST root")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true", help="Verify 100% parity across profiles.json, xrust, and crust")
    group.add_argument(
        "--generate-rust",
        nargs="?",
        const="both",
        choices=["crust", "xrust", "quic", "both"],
        help="Generate Rust profile tables/snippets from profiles.json",
    )
    group.add_argument("--summary", action="store_true", help="Print Markdown summary table of all profiles & aliases")

    args = parser.parse_args()
    spec = json.loads(args.spec.read_text(encoding="utf-8"))

    if args.summary:
        print(generate_summary(spec))
        return 0

    if args.generate_rust:
        if args.generate_rust == "quic":
            sys.stdout.write(generate_quic_xcommon_rust(spec))
            return 0
        if args.generate_rust in ("crust", "both"):
            print(generate_crust_rust(spec))
        if args.generate_rust in ("xrust", "both"):
            print(generate_xrust_rust(spec))
        if args.generate_rust == "both":
            print(generate_quic_xcommon_rust(spec))
        return 0

    if args.check:
        crust_actual = parse_crust(args.crust)
        xrust_actual = parse_xrust(args.xrust)

        crust_errors = check_core("crust", spec, crust_actual) + check_quic_xcommon("crust", args.crust, spec)
        xrust_errors = check_core("xrust", spec, xrust_actual) + check_quic_xcommon("xrust", args.xrust, spec)

        print(f"Checked {len(spec['profiles'])} profiles against:")
        print(f"  spec:  {args.spec}")
        print(f"  crust: {args.crust}")
        print(f"  xrust: {args.xrust}")
        print("")

        if not crust_errors:
            print("CRUST: OK (100% parity with profiles.json)")
        else:
            print(f"CRUST: {len(crust_errors)} discrepancy(ies) found:")
            for err in crust_errors:
                print(f"  - {err}")

        print("")

        if not xrust_errors:
            print("XRUST: OK (100% parity with profiles.json)")
        else:
            print(f"XRUST: {len(xrust_errors)} discrepancy(ies) found:")
            for err in xrust_errors:
                print(f"  - {err}")

        return 0 if (not crust_errors and not xrust_errors) else 1

    return 0


if __name__ == "__main__":
    sys.exit(main())

//! Identity of this binary: the Xray version it follows and the build of the core itself.
//!
//! The crate version tracks Xray (`26.11.10`) and stayed the same across builds
//! v36..v41, so on its own it cannot tell two cores apart. The build comes from
//! `build.rs` (`XRUST_BUILD`, else `git describe`): `v41`, `v41-20-g37cc219`,
//! `v41-dirty`.

/// Xray version the core is compatible with (the crate version).
pub const XRAY: &str = env!("CARGO_PKG_VERSION");
/// Build of the core: release tag, commits since it and the short hash.
pub const BUILD: &str = env!("XRUST_BUILD");
/// Short commit hash the binary was built from.
pub const COMMIT: &str = env!("XRUST_COMMIT");
/// `rustc` version used for the build.
pub const RUSTC: &str = env!("XRUST_RUSTC");
/// `os/arch` the binary was built for.
pub const TARGET: &str = env!("XRUST_TARGET");

/// Longest build tag kept in the semver pre-release.
const MAX_TAG: usize = 64;

/// `build` as a semver pre-release tail that survives `semver.coerce`.
///
/// Only `[0-9A-Za-z.-]` is kept (anything else becomes `-`), empty identifiers
/// are dropped and numeric identifiers lose their leading zeros: semver stops
/// the pre-release at an identifier like `042`, which would cut the tag.
fn semver_tag(build: &str) -> String {
    let cleaned: String = build
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let mut tag = String::new();
    for part in cleaned.split('.').filter(|part| !part.is_empty()) {
        let part = if part.bytes().all(|b| b.is_ascii_digit()) {
            let trimmed = part.trim_start_matches('0');
            if trimmed.is_empty() { "0" } else { trimmed }
        } else {
            part
        };
        if tag.len() + part.len() + 1 > MAX_TAG {
            break;
        }
        if !tag.is_empty() {
            tag.push('.');
        }
        tag.push_str(part);
    }
    if tag.is_empty() {
        tag.push_str("unknown");
    }
    tag
}

/// `26.11.10-xrust.v42`: the Xray version with the core name and build as a
/// semver pre-release. This is what Remnawave Node reports as the core version.
pub fn core_version() -> String {
    format!("{XRAY}-xrust.{}", semver_tag(BUILD))
}

/// `XRUST Core 26.11.10-xrust.v42 (build v42)`: the first line of `xrust version`
/// and the text of the start message.
///
/// Remnawave Node feeds the first line of `version` to
/// `semver.coerce(line, {includePrerelease: true})` and shows the result as the
/// core version, so the first version in the line carries the name of the core:
/// the panel shows `26.11.10-xrust.v42` instead of a bare `26.11.10`.
pub fn short() -> String {
    format!("XRUST Core {} (build {BUILD})", core_version())
}

/// The first line of `xrust version`, like Xray's
/// `Xray 26.11.9 (Xray, Penetrates Everything.) a4a3dff (go1.26 linux/amd64)`.
pub fn banner() -> String {
    format!(
        "{} (Xray-core compatible, Rust native core) {COMMIT} (rustc {RUSTC} {TARGET})",
        short()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `semver.valid(semver.coerce(text, {includePrerelease: true}))` from the
    /// `semver` package as used by Remnawave Node: the first `X.Y.Z` not glued to
    /// other digits, followed by the longest valid `-pre.release` (a numeric
    /// identifier with a leading zero ends it). Build metadata is dropped.
    fn coerce(text: &str) -> Option<String> {
        let bytes = text.as_bytes();
        let digits = |from: usize| {
            bytes[from..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count()
        };
        for start in 0..bytes.len() {
            if !bytes[start].is_ascii_digit() || (start > 0 && bytes[start - 1].is_ascii_digit()) {
                continue;
            }
            let mut end = start;
            let mut parts = Vec::new();
            for index in 0..3 {
                if index > 0 {
                    if bytes.get(end) != Some(&b'.') {
                        break;
                    }
                    end += 1;
                }
                let count = digits(end);
                if count == 0 {
                    break;
                }
                parts.push(text[end..end + count].parse::<u64>().ok()?.to_string());
                end += count;
            }
            if parts.len() != 3 || bytes.get(end).is_some_and(u8::is_ascii_digit) {
                continue;
            }
            let mut version = parts.join(".");
            if bytes.get(end) == Some(&b'-') {
                let mut identifiers = Vec::new();
                let mut at = end + 1;
                loop {
                    let len = bytes[at..]
                        .iter()
                        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'-')
                        .count();
                    let id = &text[at..at + len];
                    let numeric = id.bytes().all(|b| b.is_ascii_digit());
                    if id.is_empty() || (numeric && id.len() > 1 && id.starts_with('0')) {
                        break;
                    }
                    identifiers.push(id);
                    at += len;
                    if bytes.get(at) != Some(&b'.') {
                        break;
                    }
                    at += 1;
                }
                if !identifiers.is_empty() {
                    version = format!("{version}-{}", identifiers.join("."));
                }
            }
            return Some(version);
        }
        None
    }

    fn banner_for(build: &str) -> String {
        format!(
            "XRUST Core {XRAY}-xrust.{} (build {build}) (Xray-core compatible, Rust native core) {COMMIT} (rustc {RUSTC} {TARGET})",
            semver_tag(build)
        )
    }

    #[test]
    fn coerce_follows_semver() {
        assert_eq!(
            coerce("Xray 26.11.9 (Xray, Penetrates Everything.) a4a3dff").unwrap(),
            "26.11.9"
        );
        assert_eq!(coerce("v 1.2.3-rc.1+meta").unwrap(), "1.2.3-rc.1");
        assert_eq!(coerce("1.2.3-xrust.042 x").unwrap(), "1.2.3-xrust");
        assert_eq!(coerce("a 1.2.3-a-1.b x").unwrap(), "1.2.3-a-1.b");
    }

    #[test]
    fn panel_version_names_the_core() {
        for (build, tag) in [
            ("v42", "v42"),
            ("v42-20-g37cc219", "v42-20-g37cc219"),
            ("v42-dirty", "v42-dirty"),
            ("v42-20-g37cc219-dirty", "v42-20-g37cc219-dirty"),
            ("unknown", "unknown"),
            ("37cc219", "37cc219"),
            ("v42+local build", "v42-local-build"),
            ("1.042.0", "1.42.0"),
            ("..", "unknown"),
            ("", "unknown"),
        ] {
            assert_eq!(semver_tag(build), tag, "{build}");
            let banner = banner_for(build);
            let shown = coerce(&banner).unwrap();
            assert_eq!(shown, format!("{XRAY}-xrust.{tag}"), "{banner}");
            assert!(shown.contains("xrust"), "{banner}");
        }
    }

    #[test]
    fn this_build_reaches_the_panel_whole() {
        let banner = banner();
        assert_eq!(coerce(&banner).unwrap(), core_version(), "{banner}");
        assert!(core_version().starts_with(&format!("{XRAY}-xrust.")));
    }

    #[test]
    fn xray_version_leads_the_banner() {
        // version.min/max and the panel compare against the Xray version.
        let banner = banner();
        let shown = coerce(&banner).unwrap();
        assert_eq!(shown.split('-').next().unwrap(), XRAY, "{banner}");
    }

    #[test]
    fn banner_names_the_build() {
        assert!(short().contains(&format!("build {BUILD})")));
        assert!(!BUILD.is_empty() && !COMMIT.is_empty());
        // install.py and xrust-updater.sh recognise the core by these words.
        let banner = banner();
        assert!(banner.contains("XRUST") && banner.contains("Rust"));
        assert!(banner.starts_with("XRUST Core "));
    }
}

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

/// `XRUST Core 26.11.10 (build v41)`: the first line of `xrust version` and the
/// text of the start message.
///
/// The Xray version stays the first number in the line: Remnawave Node feeds the
/// first line of `version` to `semver.coerce` and shows the result as the core version.
pub fn short() -> String {
    format!("XRUST Core {XRAY} (build {BUILD})")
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

    #[test]
    fn xray_version_is_the_first_number_of_the_banner() {
        // Remnawave Node coerces the first line of `version` to a semver.
        let banner = banner();
        let first = banner
            .split(|c: char| !(c.is_ascii_digit() || c == '.'))
            .find(|part| part.contains('.') && !part.starts_with('.'))
            .unwrap();
        assert_eq!(first, XRAY, "{banner}");
    }

    #[test]
    fn banner_names_the_build() {
        assert!(short().contains(&format!("build {BUILD}")));
        assert!(!BUILD.is_empty() && !COMMIT.is_empty());
        // install.py and xrust-updater.sh recognise the core by these words.
        let banner = banner();
        assert!(banner.contains("XRUST") && banner.contains("Rust"));
    }
}

use std::path::PathBuf;
use std::process::Command;

/// Runs `program args...` and returns its trimmed stdout when it succeeded.
fn capture(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?.trim().to_owned();
    (!text.is_empty()).then_some(text)
}

fn git(args: &[&str]) -> Option<String> {
    // `safe.directory=*`: release builds mount the sources read-only under another uid.
    let mut full = vec!["-c", "safe.directory=*"];
    full.extend_from_slice(args);
    capture("git", &full)
}

/// Build identity baked into the binary.
///
/// The crate version follows Xray (26.11.10) and did not change between builds
/// v36..v41, so the build is identified separately: `XRUST_BUILD` if set (CI,
/// source tarballs without `.git`), otherwise `git describe` over the `vN` tags:
/// `v41` on the tagged commit, `v41-20-g37cc219` after it, `-dirty` for a
/// modified tree.
fn emit_build_identity() {
    println!("cargo:rerun-if-env-changed=XRUST_BUILD");
    for path in ["HEAD", "index", "packed-refs", "refs/tags"] {
        if let Some(found) = git(&["rev-parse", "--git-path", path]) {
            println!("cargo:rerun-if-changed={found}");
        }
    }
    if let Some(reference) = git(&["symbolic-ref", "-q", "HEAD"])
        && let Some(found) = git(&["rev-parse", "--git-path", &reference])
    {
        println!("cargo:rerun-if-changed={found}");
    }

    let commit = git(&["rev-parse", "--short=7", "HEAD"]).unwrap_or_else(|| "unknown".to_owned());
    let build = std::env::var("XRUST_BUILD")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .or_else(|| {
            git(&[
                "describe", "--tags", "--match", "v[0-9]*", "--always", "--dirty",
            ])
        })
        .unwrap_or_else(|| "unknown".to_owned());
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let compiler = capture(&rustc, &["--version"])
        .and_then(|text| text.split_whitespace().nth(1).map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned());
    let target = format!(
        "{}/{}",
        std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default(),
        std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default()
    );
    println!("cargo:rustc-env=XRUST_BUILD={build}");
    println!("cargo:rustc-env=XRUST_COMMIT={commit}");
    println!("cargo:rustc-env=XRUST_RUSTC={compiler}");
    println!("cargo:rustc-env=XRUST_TARGET={target}");
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=proto");
    emit_build_identity();
    let out_dir = PathBuf::from(std::env::var("OUT_DIR")?);
    let mut prost = tonic_prost_build::Config::new();
    prost.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);
    tonic_prost_build::configure()
        .build_client(true)
        .file_descriptor_set_path(out_dir.join("xrust_descriptor.bin"))
        .compile_with_config(
            prost,
            &[
                "proto/handler.proto",
                "proto/stats.proto",
                "proto/router.proto",
                "proto/log.proto",
                "proto/reload.proto",
                "proto/reflection_v1.proto",
                "proto/reflection_v1alpha.proto",
            ],
            &["proto"],
        )?;
    Ok(())
}

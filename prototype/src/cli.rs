//! Xray-compatible CLI utility subcommands (`uuid`, `x25519`, `wg`, `mldsa65`, `help`)
//! and multi-file JSON config merging (`-c` repeated, `-confdir`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::{
    agreement, digest, rand,
    signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair},
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use uuid::Uuid;

pub fn print_help() {
    println!(
        "XRUST Core {} (Rust native core)\n\
         Usage:\n\
         \txrust [run] [-c config.json ...] [-confdir dir] [-format json] [-test]\n\
         \txrust version\n\
         \txrust uuid [-i <input>]\n\
         \txrust x25519 [-i <private_key>] [--std-encoding]\n\
         \txrust wg [-i <private_key>]\n\
         \txrust mldsa65 [-i <seed>]\n\
         \txrust vlessenc\n\
         \txrust help",
        env!("CARGO_PKG_VERSION")
    );
}

/// Generates a random UUIDv4, or Xray-compatible UUIDv5 from `input` (<= 30 bytes).
pub fn generate_uuid(input: Option<&str>) -> Result<Uuid> {
    let Some(text) = input.filter(|s| !s.is_empty()) else {
        return Ok(Uuid::new_v4());
    };
    if let Ok(parsed) = Uuid::parse_str(text) {
        return Ok(parsed);
    }
    ensure!(text.len() <= 30, "Input must be within 30 bytes.");
    let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(&[0u8; 16]);
    ctx.update(text.as_bytes());
    let sum = ctx.finish();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&sum.as_ref()[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(Uuid::from_bytes(bytes))
}

pub fn run_uuid(args: &[String]) -> Result<()> {
    let mut input: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-i" | "--i" => {
                i += 1;
                input = Some(args.get(i).context("missing value for -i")?.as_str());
            }
            arg if arg.starts_with("-i=") => {
                input = Some(&arg[3..]);
            }
            other => bail!("unsupported uuid argument: {other}"),
        }
        i += 1;
    }
    println!("{}", generate_uuid(input)?);
    Ok(())
}

pub struct X25519Keypair {
    pub private_key: String,
    pub public_key: String,
    pub hash32: String,
}

pub fn generate_x25519(input: Option<&str>, std_encoding: bool) -> Result<X25519Keypair> {
    let mut private = [0u8; 32];
    if let Some(encoded) = input.filter(|s| !s.is_empty()) {
        let decoded = if std_encoding {
            STANDARD.decode(encoded)
        } else {
            URL_SAFE_NO_PAD.decode(encoded)
        }
        .context("Invalid X25519 private key encoding.")?;
        ensure!(decoded.len() == 32, "Invalid length of X25519 private key.");
        private.copy_from_slice(&decoded);
    } else {
        rand::fill(&mut private).map_err(|_| anyhow::anyhow!("CSPRNG failed"))?;
    }
    // Clamp per RFC 7748 / Xray curve25519.go.
    private[0] &= 248;
    private[31] &= 127;
    private[31] |= 64;

    let key = agreement::PrivateKey::from_private_key(&agreement::X25519, &private)
        .map_err(|_| anyhow::anyhow!("invalid X25519 private key"))?;
    let public = key
        .compute_public_key()
        .map_err(|_| anyhow::anyhow!("X25519 public key derivation failed"))?;
    let hash32 = blake3::hash(public.as_ref());

    let encode = |bytes: &[u8]| {
        if std_encoding {
            STANDARD.encode(bytes)
        } else {
            URL_SAFE_NO_PAD.encode(bytes)
        }
    };
    Ok(X25519Keypair {
        private_key: encode(&private),
        public_key: encode(public.as_ref()),
        hash32: encode(hash32.as_bytes()),
    })
}

pub fn run_x25519(args: &[String], force_std: bool) -> Result<()> {
    let mut input: Option<&str> = None;
    let mut std_encoding = force_std;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-i" | "--i" => {
                i += 1;
                input = Some(args.get(i).context("missing value for -i")?.as_str());
            }
            arg if arg.starts_with("-i=") => {
                input = Some(&arg[3..]);
            }
            "--std-encoding" | "-std-encoding" => {
                std_encoding = true;
            }
            other => bail!("unsupported x25519 argument: {other}"),
        }
        i += 1;
    }
    let pair = generate_x25519(input, std_encoding)?;
    println!("PrivateKey: {}", pair.private_key);
    println!("Password (PublicKey): {}", pair.public_key);
    println!("Hash32: {}", pair.hash32);
    Ok(())
}

pub struct Mldsa65Keypair {
    pub seed: String,
    pub verify: String,
}

pub fn generate_mldsa65(input: Option<&str>) -> Result<Mldsa65Keypair> {
    let mut seed = [0u8; 32];
    if let Some(encoded) = input.filter(|s| !s.is_empty()) {
        let decoded = URL_SAFE_NO_PAD
            .decode(encoded)
            .context("Invalid ML-DSA-65 seed encoding.")?;
        ensure!(decoded.len() == 32, "Invalid length of ML-DSA-65 seed.");
        seed.copy_from_slice(&decoded);
    } else {
        rand::fill(&mut seed).map_err(|_| anyhow::anyhow!("CSPRNG failed"))?;
    }
    let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed)
        .map_err(|_| anyhow::anyhow!("ML-DSA-65 key generation failed"))?;
    Ok(Mldsa65Keypair {
        seed: URL_SAFE_NO_PAD.encode(seed),
        verify: URL_SAFE_NO_PAD.encode(key.public_key().as_ref()),
    })
}

pub fn run_mldsa65(args: &[String]) -> Result<()> {
    let mut input: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-i" | "--i" => {
                i += 1;
                input = Some(args.get(i).context("missing value for -i")?.as_str());
            }
            arg if arg.starts_with("-i=") => {
                input = Some(&arg[3..]);
            }
            other => bail!("unsupported mldsa65 argument: {other}"),
        }
        i += 1;
    }
    let pair = generate_mldsa65(input)?;
    println!("Seed: {}", pair.seed);
    println!("Verify: {}", pair.verify);
    Ok(())
}

pub struct VlessEncPairs {
    pub x25519_decryption: String,
    pub x25519_encryption: String,
    pub mlkem768_decryption: String,
    pub mlkem768_encryption: String,
}

pub fn generate_vlessenc() -> Result<VlessEncPairs> {
    let x25519 = generate_x25519(None, false)?;
    let (seed, pq_pub) = crate::vless_enc::generate_mlkem768_seed()?;
    let pq_seed = URL_SAFE_NO_PAD.encode(seed);
    let pq_key = URL_SAFE_NO_PAD.encode(pq_pub);
    Ok(VlessEncPairs {
        x25519_decryption: format!("mlkem768x25519plus.native.600s.{}", x25519.private_key),
        x25519_encryption: format!("mlkem768x25519plus.native.0rtt.{}", x25519.public_key),
        mlkem768_decryption: format!("mlkem768x25519plus.native.600s.{pq_seed}"),
        mlkem768_encryption: format!("mlkem768x25519plus.native.0rtt.{pq_key}"),
    })
}

pub fn run_vlessenc() -> Result<()> {
    let pairs = generate_vlessenc()?;
    println!("Choose one Authentication to use, do not mix them. Ephemeral key exchange is Post-Quantum safe anyway.\n");
    println!(
        "Authentication: X25519, not Post-Quantum\n\"decryption\": \"{}\"\n\"encryption\": \"{}\"\n",
        pairs.x25519_decryption, pairs.x25519_encryption
    );
    println!(
        "Authentication: ML-KEM-768, Post-Quantum\n\"decryption\": \"{}\"\n\"encryption\": \"{}\"",
        pairs.mlkem768_decryption, pairs.mlkem768_encryption
    );
    Ok(())
}

/// Collects sorted `.json` files from a `-confdir` directory.
pub fn confdir_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)
        .with_context(|| format!("failed to read confdir {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            files.push(path);
        }
    }
    files.sort();
    ensure!(
        !files.is_empty(),
        "no .json files found in confdir {}",
        dir.display()
    );
    Ok(files)
}

/// Merges two Xray JSON config objects: nested objects merge recursively, arrays concatenate,
/// scalars overwrite (matching Xray-core's multi-file config merge semantics).
pub fn merge_json(base: &mut serde_json::Value, overlay: serde_json::Value) {
    match (base, overlay) {
        (serde_json::Value::Object(a), serde_json::Value::Object(b)) => {
            for (k, v) in b {
                match a.get_mut(&k) {
                    Some(existing) => merge_json(existing, v),
                    None => {
                        a.insert(k, v);
                    }
                }
            }
        }
        (serde_json::Value::Array(a), serde_json::Value::Array(b)) => {
            a.extend(b);
        }
        (slot, value) => {
            *slot = value;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuidv5_matches_xray_core() {
        // Xray 26.11.9 `xray uuid -i example` -> feb54431-301b-52bb-a6dd-e1e93e81bb9e
        let u = generate_uuid(Some("example")).unwrap();
        assert_eq!(u.to_string(), "feb54431-301b-52bb-a6dd-e1e93e81bb9e");
        assert!(generate_uuid(None).is_ok());
        assert!(generate_uuid(Some(&"a".repeat(31))).is_err());
    }

    #[test]
    fn x25519_and_mldsa65_round_trip() {
        let pair = generate_x25519(None, false).unwrap();
        let again = generate_x25519(Some(&pair.private_key), false).unwrap();
        assert_eq!(pair.private_key, again.private_key);
        assert_eq!(pair.public_key, again.public_key);
        assert_eq!(pair.hash32, again.hash32);

        let pq = generate_mldsa65(None).unwrap();
        let pq_again = generate_mldsa65(Some(&pq.seed)).unwrap();
        assert_eq!(pq.seed, pq_again.seed);
        assert_eq!(pq.verify, pq_again.verify);
        assert_eq!(URL_SAFE_NO_PAD.decode(&pq.verify).unwrap().len(), 1952);
    }

    #[test]
    fn merge_json_combines_objects_and_arrays() {
        let mut a = serde_json::json!({
            "inbounds": [{"tag": "a"}],
            "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field"}]}
        });
        let b = serde_json::json!({
            "inbounds": [{"tag": "b"}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [{"type": "field", "outboundTag": "direct"}]}
        });
        merge_json(&mut a, b);
        assert_eq!(a["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(a["outbounds"].as_array().unwrap().len(), 1);
        assert_eq!(a["routing"]["rules"].as_array().unwrap().len(), 2);
        assert_eq!(a["routing"]["domainStrategy"], "AsIs");
    }
}

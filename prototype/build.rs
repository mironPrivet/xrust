use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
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

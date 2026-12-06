//! Generates the gRPC code; protoc comes from `protoc-bin-vendored` (no system install needed).

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = prost_build::Config::new();
    config.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);
    tonic_prost_build::configure().compile_with_config(
        config,
        &[
            "proto/opngw/sync/v1/sync.proto",
            "proto/opngw/runner/v1/runner.proto",
            "proto/opngw/storage/v1/storage.proto",
            "proto/opngw/database/v1/database.proto",
            "proto/opngw/mail/v1/mail.proto",
            "proto/opngw/media/v1/media.proto",
        ],
        &["proto"],
    )?;
    println!("cargo:rerun-if-changed=proto");
    Ok(())
}

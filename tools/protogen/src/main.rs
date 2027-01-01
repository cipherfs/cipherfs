//! Explicit protobuf generation, separate from ordinary project builds.

use agent_first_data::{
    build_cli_error,
    cli::{
        ArgSpec, BuiltCliSpec, CliHandler, CliMain, CliSpec, CliSpecError, CliStop, Combination,
        CommandSpec, OutputSpec, ProcessEmitter, ResolvedInvocation,
    },
    file::write_atomic,
    json_error, json_result,
};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

const GENERATED_FILENAME: &str = "cipherfs.v1.rs";

fn output_spec() -> OutputSpec {
    OutputSpec::protocol(
        ["json", "yaml", "plain"],
        ["split", "stdout", "stderr"],
        "json",
        "split",
    )
}

fn cli_spec() -> Result<BuiltCliSpec, CliSpecError> {
    CliSpec::new("cipherfs-protogen", env!("CARGO_PKG_VERSION"))
        .about("Explicit protobuf source generation for CipherFS wire types")
        .lifecycle_output(output_spec())
        .command(
            CommandSpec::root()
                .arg(
                    ArgSpec::positional("proto", 0, "PROTO_PATH")
                        .about("Path to the .proto source file"),
                )
                .arg(
                    ArgSpec::positional("include", 1, "INCLUDE_DIR")
                        .about("Directory containing imported protobuf schemas"),
                )
                .arg(
                    ArgSpec::positional("output_path", 2, "OUTPUT_RS")
                        .about("Destination path for the generated Rust source"),
                )
                .combination(
                    Combination::new("generate")
                        .action("generate")
                        .about("Generate Rust protobuf source atomically")
                        .required(["proto", "include", "output_path"])
                        .output(output_spec()),
                ),
        )
        .build()
}

fn run_generate(invocation: &ResolvedInvocation) -> Result<Value, CliStop> {
    let proto = PathBuf::from(invocation.text("proto")?);
    let include = PathBuf::from(invocation.text("include")?);
    let output = PathBuf::from(invocation.text("output_path")?);
    match generate(&proto, &include, &output) {
        Ok(size_bytes) => Ok(json!({
            "code": "generated",
            "file_path": output,
            "size_bytes": size_bytes,
        })),
        Err(error) => {
            let message = error.to_string();
            let event = json_error("generation_failed", &message)
                .build()
                .unwrap_or_else(|_| build_cli_error(&message, None));
            Err(CliStop::new(event, 1))
        }
    }
}

fn main() -> ExitCode {
    CliMain::new(cli_spec(), |_| {
        [("generate", run_generate as CliHandler<Value>)]
    })
    .run(
        std::env::args_os(),
        |payload, _invocation, emitter: &mut ProcessEmitter| {
            Ok(emitter.finish(json_result(payload).build(), 0))
        },
    )
}

fn generate(proto: &Path, include: &Path, output: &Path) -> Result<usize> {
    let generation_dir = tempfile::Builder::new()
        .prefix("cipherfs-protogen-")
        .tempdir()
        .context("cannot create isolated generation directory")?;
    let descriptors =
        protox::compile([proto], [include]).context("cannot compile protobuf descriptors")?;
    prost_build::Config::new()
        .out_dir(generation_dir.path())
        .compile_fds(descriptors)
        .context("cannot generate Rust protobuf source")?;
    let source_bytes = fs::read(generation_dir.path().join(GENERATED_FILENAME))
        .context("cannot read generated cipherfs.v1.rs")?;

    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).context("cannot create output directory")?;
    write_atomic(output, &source_bytes).context("cannot atomically replace output file")?;
    Ok(source_bytes.len())
}

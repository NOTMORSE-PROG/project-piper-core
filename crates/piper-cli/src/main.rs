//! Command-line entry point for Piper's streaming codec.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use piper_core::{DecodeOptions, EncodeMode, EncodeOptions, StreamStats, compress, decompress};
use serde::Serialize;
use tempfile::NamedTempFile;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "piper",
    version,
    about = "Piper lossless compression laboratory"
)]
struct Cli {
    /// Increase diagnostic detail (-v for debug, -vv for trace).
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    /// Diagnostic log representation. Logs always go to stderr.
    #[arg(long, value_enum, default_value_t = LogFormat::Text, global = true)]
    log_format: LogFormat,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CompressionMode {
    Stored,
    SelectiveRle,
    ScoutRle,
    PacketSavingsRle,
    SelectiveLz,
}

impl From<CompressionMode> for EncodeMode {
    fn from(value: CompressionMode) -> Self {
        match value {
            CompressionMode::Stored => Self::Stored,
            CompressionMode::SelectiveRle => Self::SelectiveRle,
            CompressionMode::ScoutRle => Self::ScoutRle,
            CompressionMode::PacketSavingsRle => Self::PacketSavingsRle,
            CompressionMode::SelectiveLz => Self::SelectiveLz,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Compress a byte stream into the Piper v1 container.
    Compress(CompressArgs),
    /// Restore and verify a Piper container.
    Decompress(DecompressArgs),
    /// Decode to a sink and report integrity metadata.
    Verify(VerifyArgs),
}

#[derive(Debug, Args)]
struct CompressArgs {
    /// Input file.
    input: PathBuf,
    /// Destination `.piper` file.
    output: PathBuf,
    /// Uncompressed bytes per container block.
    #[arg(long, default_value_t = piper_format::DEFAULT_BLOCK_SIZE)]
    block_size: u32,
    /// Per-block compression mode.
    #[arg(long, value_enum, default_value_t = CompressionMode::Stored)]
    mode: CompressionMode,
    /// Replace an existing destination after a successful encode.
    #[arg(long)]
    force: bool,
    /// Print the result as JSON on stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DecompressArgs {
    /// Input `.piper` file.
    input: PathBuf,
    /// Restored destination file.
    output: PathBuf,
    /// Refuse to emit more than this many bytes.
    #[arg(long)]
    max_output_bytes: Option<u64>,
    /// Replace an existing destination after a successful verified decode.
    #[arg(long)]
    force: bool,
    /// Print the result as JSON on stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Input `.piper` file.
    input: PathBuf,
    /// Refuse to decode more than this many bytes.
    #[arg(long)]
    max_output_bytes: Option<u64>,
    /// Print the result as JSON on stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Serialize)]
struct OperationReport<'a> {
    operation: &'a str,
    input: String,
    output: Option<String>,
    original_bytes: u64,
    container_bytes: u64,
    blocks: u64,
    sha256: String,
    verified: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    init_logging(cli.verbose, cli.log_format)?;

    match cli.command {
        Command::Compress(args) => run_compress(&args),
        Command::Decompress(args) => run_decompress(&args),
        Command::Verify(args) => run_verify(&args),
    }
}

fn init_logging(verbosity: u8, format: LogFormat) -> Result<()> {
    let default_directive = match verbosity {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    let filter = if verbosity == 0 {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_directive))
    } else {
        EnvFilter::new(default_directive)
    };

    match format {
        LogFormat::Text => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(io::stderr)
            .with_target(false)
            .try_init()
            .map_err(|error| anyhow::anyhow!("initialize text logging: {error}"))?,
        LogFormat::Json => tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_writer(io::stderr)
            .with_current_span(false)
            .try_init()
            .map_err(|error| anyhow::anyhow!("initialize JSON logging: {error}"))?,
    }
    Ok(())
}

fn run_compress(args: &CompressArgs) -> Result<()> {
    validate_distinct_paths(&args.input, &args.output)?;
    ensure_output_policy(&args.output, args.force)?;
    let input =
        File::open(&args.input).with_context(|| format!("open input {}", args.input.display()))?;
    let input_len = input.metadata()?.len();
    let mut temporary = temporary_output(&args.output)?;

    info!(
        input = %args.input.display(),
        output = %args.output.display(),
        block_size = args.block_size,
        mode = ?args.mode,
        "starting encode"
    );
    let stats = compress(
        BufReader::new(input),
        BufWriter::new(temporary.as_file_mut()),
        EncodeOptions {
            block_size: args.block_size,
            mode: args.mode.into(),
        },
    )
    .context("encode Piper stream")?;
    temporary.as_file_mut().sync_all()?;
    publish_temporary(temporary, &args.output, args.force)?;
    let container_len = fs::metadata(&args.output)?.len();

    let report = OperationReport {
        operation: "compress",
        input: args.input.display().to_string(),
        output: Some(args.output.display().to_string()),
        original_bytes: input_len,
        container_bytes: container_len,
        blocks: stats.blocks,
        sha256: stats.sha256_hex(),
        verified: false,
    };
    emit_report(&report, args.json)?;
    Ok(())
}

fn run_decompress(args: &DecompressArgs) -> Result<()> {
    validate_distinct_paths(&args.input, &args.output)?;
    ensure_output_policy(&args.output, args.force)?;
    let input = File::open(&args.input)
        .with_context(|| format!("open archive {}", args.input.display()))?;
    let container_len = input.metadata()?.len();
    let mut temporary = temporary_output(&args.output)?;

    info!(
        input = %args.input.display(),
        output = %args.output.display(),
        max_output_bytes = ?args.max_output_bytes,
        "starting verified decode"
    );
    let stats = decompress(
        BufReader::new(input),
        BufWriter::new(temporary.as_file_mut()),
        DecodeOptions {
            max_output_size: args.max_output_bytes,
        },
    )
    .context("decode and verify Piper stream")?;
    temporary.as_file_mut().sync_all()?;
    publish_temporary(temporary, &args.output, args.force)?;

    let report = operation_report(
        "decompress",
        &args.input,
        Some(&args.output),
        container_len,
        &stats,
        true,
    );
    emit_report(&report, args.json)?;
    Ok(())
}

fn run_verify(args: &VerifyArgs) -> Result<()> {
    let input = File::open(&args.input)
        .with_context(|| format!("open archive {}", args.input.display()))?;
    let container_len = input.metadata()?.len();
    info!(input = %args.input.display(), "starting archive verification");
    let stats = decompress(
        BufReader::new(input),
        io::sink(),
        DecodeOptions {
            max_output_size: args.max_output_bytes,
        },
    )
    .context("verify Piper stream")?;

    let report = operation_report("verify", &args.input, None, container_len, &stats, true);
    emit_report(&report, args.json)?;
    Ok(())
}

fn operation_report<'a>(
    operation: &'a str,
    input: &Path,
    output: Option<&Path>,
    container_bytes: u64,
    stats: &StreamStats,
    verified: bool,
) -> OperationReport<'a> {
    OperationReport {
        operation,
        input: input.display().to_string(),
        output: output.map(|path| path.display().to_string()),
        original_bytes: stats.original_size,
        container_bytes,
        blocks: stats.blocks,
        sha256: stats.sha256_hex(),
        verified,
    }
}

fn emit_report(report: &OperationReport<'_>, json: bool) -> Result<()> {
    if json {
        serde_json::to_writer_pretty(io::stdout().lock(), report)?;
        println!();
    } else {
        println!(
            "{}: {} bytes, {} blocks, SHA-256 {}, verified={}",
            report.operation, report.original_bytes, report.blocks, report.sha256, report.verified
        );
    }
    Ok(())
}

fn temporary_output(destination: &Path) -> Result<NamedTempFile> {
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty());
    let parent = parent.unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("create output directory {}", parent.display()))?;
    NamedTempFile::new_in(parent).context("create temporary output")
}

fn ensure_output_policy(destination: &Path, force: bool) -> Result<()> {
    if destination.exists() && !force {
        bail!(
            "destination {} already exists; pass --force to replace it",
            destination.display()
        );
    }
    Ok(())
}

fn publish_temporary(temporary: NamedTempFile, destination: &Path, force: bool) -> Result<()> {
    if force && destination.exists() {
        warn!(path = %destination.display(), "replacing existing destination");
        fs::remove_file(destination)
            .with_context(|| format!("remove existing destination {}", destination.display()))?;
    }
    temporary
        .persist(destination)
        .map_err(|error| error.error)
        .with_context(|| format!("publish destination {}", destination.display()))?;
    Ok(())
}

fn validate_distinct_paths(input: &Path, output: &Path) -> Result<()> {
    let input =
        fs::canonicalize(input).with_context(|| format!("resolve input {}", input.display()))?;
    let output = absolute_candidate(output)?;
    if input == output {
        bail!("input and output resolve to the same file");
    }
    Ok(())
}

fn absolute_candidate(path: &Path) -> Result<PathBuf> {
    if path.exists() {
        return fs::canonicalize(path)
            .with_context(|| format!("resolve destination {}", path.display()));
    }
    path.file_name()
        .context("destination must include a file name")?;
    std::path::absolute(path)
        .with_context(|| format!("resolve destination candidate {}", path.display()))
}

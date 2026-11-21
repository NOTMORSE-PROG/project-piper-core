//! Reproducible benchmark runner for Piper and external baselines.

mod lz4_hc;

#[cfg(feature = "benchmark-ablation")]
use qualification::{QualifiedCodec, qualified_trial, run_qualification};

use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use clap::{Parser, ValueEnum};
use lz4_flex::frame::{FrameDecoder, FrameEncoder};
use piper_core::{
    DecodeOptions, EncodeMode, EncodeOptions, PacketSavingsDecision, packet_savings_gate,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sysinfo::System;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use walkdir::WalkDir;

const REPORT_SCHEMA_VERSION: u32 = 1;
const DEFAULT_MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;
const QUALIFICATION_BLOCK: usize = 1 << 20;

fn qualified_capacity(length: usize) -> Result<usize> {
    ensure!(
        length <= 64 << 20,
        "input exceeds the 64 MiB qualification limit"
    );
    length
        .checked_add(QUALIFICATION_BLOCK)
        .context("encoded buffer size overflow")
}

#[derive(Clone, Copy)]
enum BufferLimit {
    AtMost(usize),
    Exactly(usize),
}

fn timed_buffer(
    limit: BufferLimit,
    operation: impl FnOnce(&mut [u8]) -> Result<usize>,
) -> Result<(Vec<u8>, Duration)> {
    let capacity = match limit {
        BufferLimit::AtMost(n) | BufferLimit::Exactly(n) => n,
    };
    let start = Instant::now();
    let mut output = Vec::new();
    output.try_reserve_exact(capacity)?;
    output.resize(capacity, 0);
    let written = operation(&mut output)?;
    ensure!(written <= capacity, "operation exceeded its output bound");
    if let BufferLimit::Exactly(n) = limit {
        ensure!(
            written == n,
            "operation did not produce its declared output"
        );
    }
    output.truncate(written);
    Ok((output, start.elapsed()))
}

#[derive(Debug, Parser)]
#[command(
    name = "piper-bench",
    version,
    about = "Reproducible Piper benchmark harness"
)]
struct Args {
    /// Run one fixed qualification configuration on a single file.
    #[cfg(feature = "benchmark-ablation")]
    #[arg(long, value_enum, conflicts_with_all = ["codecs", "zstd_levels"])]
    qualification: Option<QualifiedCodec>,

    /// Save the final measured P16 or P1 frame alongside the reports.
    #[cfg(feature = "benchmark-ablation")]
    #[arg(long, requires = "qualification", conflicts_with = "force")]
    retain_frame: bool,

    /// Input file or directory. Directories are traversed recursively.
    #[arg(long)]
    input: PathBuf,

    /// Output path prefix; `.json` and `.csv` are added.
    #[arg(long)]
    output: PathBuf,

    /// Baselines to execute.
    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        default_value = "piper,zstd,lz4"
    )]
    codecs: Vec<Codec>,

    /// Zstd levels, one result per level.
    #[arg(long, value_delimiter = ',', default_value = "1,3,9")]
    zstd_levels: Vec<i32>,

    /// Measured repetitions per file and codec.
    #[arg(long, default_value_t = 3)]
    iterations: u32,

    /// Unrecorded warm-up repetitions per file and codec.
    #[arg(long, default_value_t = 1)]
    warmups: u32,

    /// Piper stored-block size.
    #[arg(long, default_value_t = piper_format::DEFAULT_BLOCK_SIZE)]
    block_size: u32,

    /// Refuse larger individual inputs. The v0 harness benchmarks in memory.
    #[arg(long, default_value_t = DEFAULT_MAX_INPUT_BYTES)]
    max_input_bytes: u64,

    /// Replace existing report files.
    #[arg(long)]
    force: bool,

    /// Increase diagnostics (-v debug, -vv trace).
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Emit structured diagnostics on stderr.
    #[arg(long)]
    json_logs: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Codec {
    /// Piper Stored baseline; retained as `piper` for protocol compatibility.
    Piper,
    PiperUniform,
    PiperPacket,
    PiperUnselected,
    PiperSelected,
    PiperScoutOnly,
    PiperScoutRle,
    PiperPacketSavingsOnly,
    PiperPacketSavingsRle,
    PiperLz,
    #[cfg(feature = "benchmark-ablation")]
    #[value(name = "piper-lz-p1")]
    PiperLzP1,
    Zstd,
    Lz4,
    #[value(name = "lz4-hc9")]
    Lz4Hc9,
}

#[derive(Debug, Serialize)]
struct BenchmarkReport {
    schema_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    qualification_schema_version: Option<u32>,
    run_id: String,
    started_at: DateTime<Utc>,
    harness_version: String,
    git: GitMetadata,
    host: HostMetadata,
    configuration: RunConfiguration,
    limitations: Vec<String>,
    results: Vec<BenchmarkResult>,
}

#[derive(Debug, Serialize)]
struct GitMetadata {
    commit: Option<String>,
    dirty: Option<bool>,
}

#[derive(Debug, Serialize)]
struct HostMetadata {
    os: String,
    os_version: Option<String>,
    architecture: String,
    cpu: Option<String>,
    logical_threads: usize,
    physical_cores: Option<usize>,
    total_memory_bytes: u64,
    rustc: Option<String>,
}

#[derive(Debug, Serialize)]
struct RunConfiguration {
    input: String,
    codecs: Vec<String>,
    zstd_levels: Vec<i32>,
    iterations: u32,
    warmups: u32,
    piper_block_size: u32,
    max_input_bytes: u64,
    timing_statistic: &'static str,
    throughput_unit: &'static str,
}

#[derive(Debug, Clone, Serialize)]
struct BenchmarkResult {
    run_id: String,
    dataset_path: String,
    dataset_sha256: String,
    original_bytes: u64,
    codec: String,
    codec_version: String,
    settings: String,
    compressed_bytes: u64,
    compression_ratio: f64,
    bits_per_byte: f64,
    encode_nanoseconds_median: u128,
    decode_nanoseconds_median: u128,
    encode_mib_per_second: f64,
    decode_mib_per_second: f64,
    encode_samples_nanoseconds: Vec<u128>,
    decode_samples_nanoseconds: Vec<u128>,
    original_sha256: String,
    decoded_sha256: String,
    roundtrip_verified: bool,
    packet_savings_evaluated: Option<bool>,
    packet_savings_accepted: Option<bool>,
    packet_savings_signed_bytes: Option<i32>,
    packet_savings_inspected_bytes: Option<u32>,
    peak_ram_bytes: Option<u64>,
    cpu_utilization_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    qualification_identity: Option<serde_json::Value>,
}

#[derive(Debug)]
struct Trial {
    encoded: Vec<u8>,
    decoded: Vec<u8>,
    encode_elapsed: Duration,
    decode_elapsed: Duration,
}

#[allow(clippy::too_many_lines)]
fn main() -> Result<()> {
    let args = Args::parse();
    init_logging(args.verbose, args.json_logs)?;
    #[cfg(feature = "benchmark-ablation")]
    if let Some(codec) = args.qualification {
        return run_qualification(&args, codec);
    }
    validate_args(&args)?;

    let started_at = Utc::now();
    let run_id = started_at.format("%Y%m%dT%H%M%SZ").to_string();
    let files = collect_inputs(&args.input)?;
    ensure!(!files.is_empty(), "input contains no regular files");
    info!(files = files.len(), run_id, "starting benchmark run");

    let mut results = Vec::new();
    for path in files {
        let metadata = fs::metadata(&path)?;
        if metadata.len() > args.max_input_bytes {
            bail!(
                "{} is {} bytes, above --max-input-bytes {}",
                path.display(),
                metadata.len(),
                args.max_input_bytes
            );
        }
        let data = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
        let dataset_path = dataset_label(&args.input, &path);
        let source_hash = sha256_hex(&data);
        info!(path = %dataset_path, bytes = data.len(), "benchmarking dataset");

        for codec in &args.codecs {
            match codec {
                Codec::Piper => results.push(benchmark_case(
                    &run_id,
                    &dataset_path,
                    &source_hash,
                    &data,
                    "piper-stored",
                    env!("CARGO_PKG_VERSION"),
                    &format!("block_size={}", args.block_size),
                    None,
                    args.warmups,
                    args.iterations,
                    || piper_trial(&data, args.block_size, EncodeMode::Stored),
                )?),
                Codec::PiperUniform => results.push(benchmark_case(
                    &run_id,
                    &dataset_path,
                    &source_hash,
                    &data,
                    "uniform-only",
                    env!("CARGO_PKG_VERSION"),
                    &format!("block_size={}; mode=uniform-only", args.block_size),
                    None,
                    args.warmups,
                    args.iterations,
                    || piper_trial(&data, args.block_size, EncodeMode::UniformOnly),
                )?),
                Codec::PiperPacket => results.push(benchmark_case(
                    &run_id,
                    &dataset_path,
                    &source_hash,
                    &data,
                    "packet-only",
                    env!("CARGO_PKG_VERSION"),
                    &format!("block_size={}; mode=packet-only", args.block_size),
                    None,
                    args.warmups,
                    args.iterations,
                    || piper_trial(&data, args.block_size, EncodeMode::PacketOnly),
                )?),
                Codec::PiperUnselected => results.push(benchmark_case(
                    &run_id,
                    &dataset_path,
                    &source_hash,
                    &data,
                    "uniform-plus-packets-unselected",
                    env!("CARGO_PKG_VERSION"),
                    &format!("block_size={}; mode=rle-unselected", args.block_size),
                    None,
                    args.warmups,
                    args.iterations,
                    || piper_trial(&data, args.block_size, EncodeMode::RleUnselected),
                )?),
                Codec::PiperSelected => results.push(benchmark_case(
                    &run_id,
                    &dataset_path,
                    &source_hash,
                    &data,
                    "selective-rle",
                    env!("CARGO_PKG_VERSION"),
                    &format!("block_size={}; mode=selective-rle", args.block_size),
                    None,
                    args.warmups,
                    args.iterations,
                    || piper_trial(&data, args.block_size, EncodeMode::SelectiveRle),
                )?),
                Codec::PiperScoutOnly => results.push(benchmark_case(
                    &run_id,
                    &dataset_path,
                    &source_hash,
                    &data,
                    "scout-only-counter",
                    env!("CARGO_PKG_VERSION"),
                    &format!(
                        "block_size={}; mode=scout-only; schedule=splitmix; seed=0x4558503030303453; q=32; h=3; L=4; tau=1",
                        args.block_size
                    ),
                    None,
                    args.warmups,
                    args.iterations,
                    || piper_trial(&data, args.block_size, EncodeMode::ScoutOnly),
                )?),
                Codec::PiperScoutRle => results.push(benchmark_case(
                    &run_id,
                    &dataset_path,
                    &source_hash,
                    &data,
                    "scout-rle-splitmix-v1",
                    env!("CARGO_PKG_VERSION"),
                    &format!(
                        "block_size={}; mode=scout-rle; schedule=splitmix; seed=0x4558503030303453; q=32; h=3; L=4; tau=1",
                        args.block_size
                    ),
                    None,
                    args.warmups,
                    args.iterations,
                    || piper_trial(&data, args.block_size, EncodeMode::ScoutRle),
                )?),
                Codec::PiperPacketSavingsOnly => results.push(benchmark_case(
                    &run_id,
                    &dataset_path,
                    &source_hash,
                    &data,
                    "packet-savings-only-counter",
                    env!("CARGO_PKG_VERSION"),
                    &format!(
                        "block_size={}; mode=packet-savings-only; schedule=splitmix; seed=0x4558503030303553; q=64; w=64; threshold=1",
                        args.block_size
                    ),
                    Some((args.block_size, EncodeMode::PacketSavingsOnly)),
                    args.warmups,
                    args.iterations,
                    || piper_trial(&data, args.block_size, EncodeMode::PacketSavingsOnly),
                )?),
                Codec::PiperPacketSavingsRle => results.push(benchmark_case(
                    &run_id,
                    &dataset_path,
                    &source_hash,
                    &data,
                    "packet-savings-rle-v1",
                    env!("CARGO_PKG_VERSION"),
                    &format!(
                        "block_size={}; mode=packet-savings-rle; schedule=splitmix; seed=0x4558503030303553; q=64; w=64; threshold=1",
                        args.block_size
                    ),
                    Some((args.block_size, EncodeMode::PacketSavingsRle)),
                    args.warmups,
                    args.iterations,
                    || piper_trial(&data, args.block_size, EncodeMode::PacketSavingsRle),
                )?),
                #[cfg(not(feature = "benchmark-ablation"))]
                Codec::PiperLz => results.push(benchmark_case(
                    &run_id,
                    &dataset_path,
                    &source_hash,
                    &data,
                    "piper-lz",
                    env!("CARGO_PKG_VERSION"),
                    &format!("block_size={}; mode=selective-lz", args.block_size),
                    None,
                    args.warmups,
                    args.iterations,
                    || piper_trial(&data, args.block_size, EncodeMode::SelectiveLz),
                )?),
                #[cfg(feature = "benchmark-ablation")]
                Codec::PiperLz | Codec::PiperLzP1 => {
                    let choice = if *codec == Codec::PiperLz {
                        QualifiedCodec::P16
                    } else {
                        QualifiedCodec::P1
                    };
                    results.push(benchmark_case(
                        &run_id, &dataset_path, &source_hash, &data, choice.id(),
                        env!("CARGO_PKG_VERSION"), &choice.settings().to_string(), None,
                        args.warmups, args.iterations, || qualified_trial(&data, choice).map(|v| v.0),
                    )?);
                }
                Codec::Zstd => {
                    for &level in &args.zstd_levels {
                        results.push(benchmark_case(
                            &run_id,
                            &dataset_path,
                            &source_hash,
                            &data,
                            "zstd",
                            &format!(
                                "zstd crate 0.13.3 / libzstd {}",
                                zstd::zstd_safe::version_string()
                            ),
                            &format!("level={level}"),
                            None,
                            args.warmups,
                            args.iterations,
                            || zstd_trial(&data, level),
                        )?);
                    }
                }
                Codec::Lz4Hc9 => results.push(benchmark_case(
                    &run_id,
                    &dataset_path,
                    &source_hash,
                    &data,
                    "lz4-hc9",
                    &format!("lz4 1.28.1 / liblz4 {}", lz4::version()),
                    "level=9; block_size=1048576; linked; content_checksum=true; block_checksum=false",
                    None,
                    args.warmups,
                    args.iterations,
                    || lz4_hc::trial(&data),
                )?),
                Codec::Lz4 => results.push(benchmark_case(
                    &run_id,
                    &dataset_path,
                    &source_hash,
                    &data,
                    "lz4-frame",
                    "lz4_flex crate 0.14.0",
                    "default frame settings",
                    None,
                    args.warmups,
                    args.iterations,
                    || lz4_trial(&data),
                )?),
            }
        }
    }

    let report = BenchmarkReport {
        schema_version: REPORT_SCHEMA_VERSION,
        qualification_schema_version: None,
        run_id: run_id.clone(),
        started_at,
        harness_version: env!("CARGO_PKG_VERSION").to_owned(),
        git: git_metadata(),
        host: host_metadata(),
        configuration: RunConfiguration {
            input: args.input.display().to_string(),
            codecs: args.codecs.iter().map(|value| format!("{value:?}")).collect(),
            zstd_levels: args.zstd_levels,
            iterations: args.iterations,
            warmups: args.warmups,
            piper_block_size: args.block_size,
            max_input_bytes: args.max_input_bytes,
            timing_statistic: "median of independent wall-clock samples",
            throughput_unit: "MiB/s (1 MiB = 1,048,576 bytes)",
        },
        limitations: vec![
            "v0 reads each benchmark input into memory; the Piper codec itself streams".to_owned(),
            "peak RAM and CPU utilization are not yet sampled and are reported as null".to_owned(),
            "short fixture timings are dominated by timer and process noise; use larger corpora before making performance claims".to_owned(),
        ],
        results,
    };

    write_reports(&args.output, &report, args.force)?;
    println!(
        "benchmark {}: {} results -> {}.json and {}.csv",
        report.run_id,
        report.results.len(),
        args.output.display(),
        args.output.display()
    );
    Ok(())
}

fn init_logging(verbosity: u8, json_logs: bool) -> Result<()> {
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
    if json_logs {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_writer(io::stderr)
            .with_current_span(false)
            .try_init()
            .map_err(|error| anyhow::anyhow!("initialize JSON logging: {error}"))?;
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(io::stderr)
            .with_target(false)
            .try_init()
            .map_err(|error| anyhow::anyhow!("initialize text logging: {error}"))?;
    }
    Ok(())
}

fn validate_args(args: &Args) -> Result<()> {
    #[cfg(feature = "benchmark-ablation")]
    if args.codecs.contains(&Codec::PiperLz) || args.codecs.contains(&Codec::PiperLzP1) {
        ensure!(
            args.block_size as usize == QUALIFICATION_BLOCK,
            "fixed LZ trials require 1 MiB blocks"
        );
    }
    if args.codecs.contains(&Codec::Lz4Hc9) {
        ensure!(
            args.block_size as usize == QUALIFICATION_BLOCK,
            "lz4-hc9 requires 1 MiB blocks"
        );
    }
    ensure!(args.iterations > 0, "--iterations must be at least 1");
    ensure!(!args.codecs.is_empty(), "select at least one codec");
    if args.codecs.contains(&Codec::Zstd) {
        ensure!(
            !args.zstd_levels.is_empty(),
            "provide at least one Zstd level"
        );
        let accepted = zstd::compression_level_range();
        for level in &args.zstd_levels {
            ensure!(
                accepted.contains(level),
                "Zstd level {level} is outside {accepted:?}"
            );
        }
    }
    ensure!(
        args.max_input_bytes > 0,
        "--max-input-bytes must be positive"
    );
    Ok(())
}

fn collect_inputs(input: &Path) -> Result<Vec<PathBuf>> {
    if input.is_file() {
        return Ok(vec![input.to_path_buf()]);
    }
    ensure!(input.is_dir(), "input {} does not exist", input.display());
    let mut paths = WalkDir::new(input)
        .follow_links(false)
        .into_iter()
        .filter_map(|entry| match entry {
            Ok(entry) if entry.file_type().is_file() => Some(Ok(entry.into_path())),
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
        .collect::<Result<Vec<_>, _>>()?;
    paths.sort();
    Ok(paths)
}

fn dataset_label(root: &Path, path: &Path) -> String {
    if root.is_dir() {
        path.strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string()
    } else {
        path.file_name()
            .unwrap_or(path.as_os_str())
            .to_string_lossy()
            .into_owned()
    }
}

#[allow(clippy::cast_precision_loss, clippy::too_many_arguments)]
fn benchmark_case<F>(
    run_id: &str,
    dataset_path: &str,
    source_hash: &str,
    data: &[u8],
    codec: &str,
    codec_version: &str,
    settings: &str,
    packet_savings_observation: Option<(u32, EncodeMode)>,
    warmups: u32,
    iterations: u32,
    mut trial: F,
) -> Result<BenchmarkResult>
where
    F: FnMut() -> Result<Trial>,
{
    for _ in 0..warmups {
        let warmup = trial()?;
        ensure!(warmup.decoded == data, "{codec} warm-up round trip failed");
    }

    let mut encode_samples = Vec::with_capacity(iterations as usize);
    let mut decode_samples = Vec::with_capacity(iterations as usize);
    let mut compressed_bytes = None;
    let mut decoded_hash = None;
    for _ in 0..iterations {
        let result = trial()?;
        ensure!(result.decoded == data, "{codec} round trip failed");
        let current_compressed = result.encoded.len() as u64;
        if let Some(expected) = compressed_bytes {
            ensure!(
                expected == current_compressed,
                "{codec} emitted nondeterministic output lengths"
            );
        }
        compressed_bytes = Some(current_compressed);
        decoded_hash = Some(sha256_hex(&result.decoded));
        encode_samples.push(result.encode_elapsed.as_nanos());
        decode_samples.push(result.decode_elapsed.as_nanos());
    }

    let encode_median = median(&encode_samples);
    let decode_median = median(&decode_samples);
    let compressed_bytes = compressed_bytes.context("missing compressed size")?;
    let original_bytes = data.len() as u64;
    let compression_ratio = if original_bytes == 0 {
        0.0
    } else {
        compressed_bytes as f64 / original_bytes as f64
    };
    let bits_per_byte = if original_bytes == 0 {
        0.0
    } else {
        8.0 * compressed_bytes as f64 / original_bytes as f64
    };
    let decoded_sha256 = decoded_hash.context("missing decoded hash")?;
    let verified = decoded_sha256 == source_hash;
    ensure!(verified, "{codec} SHA-256 verification failed");
    // Keep experimental telemetry outside every timed sample. For a single
    // block, this reproduces the gate invocation made by the selected mode;
    // a scalar observation is intentionally absent for multi-block inputs.
    let packet_savings = packet_savings_observation
        .and_then(|(block_size, mode)| observe_packet_savings(data, block_size, mode));

    Ok(BenchmarkResult {
        run_id: run_id.to_owned(),
        dataset_path: dataset_path.to_owned(),
        dataset_sha256: source_hash.to_owned(),
        original_bytes,
        codec: codec.to_owned(),
        codec_version: codec_version.to_owned(),
        settings: settings.to_owned(),
        compressed_bytes,
        compression_ratio,
        bits_per_byte,
        encode_nanoseconds_median: encode_median,
        decode_nanoseconds_median: decode_median,
        encode_mib_per_second: throughput_mib(original_bytes, encode_median),
        decode_mib_per_second: throughput_mib(original_bytes, decode_median),
        encode_samples_nanoseconds: encode_samples,
        decode_samples_nanoseconds: decode_samples,
        original_sha256: source_hash.to_owned(),
        decoded_sha256,
        roundtrip_verified: verified,
        packet_savings_evaluated: packet_savings.map(|value| value.evaluated),
        packet_savings_accepted: packet_savings.map(|value| value.accepted),
        packet_savings_signed_bytes: packet_savings.map(|value| value.signed_savings),
        packet_savings_inspected_bytes: packet_savings.map(|value| value.inspected_bytes),
        peak_ram_bytes: None,
        cpu_utilization_percent: None,
        qualification_identity: None,
    })
}

fn piper_trial(data: &[u8], block_size: u32, mode: EncodeMode) -> Result<Trial> {
    let mut encoded = Vec::with_capacity(data.len().saturating_add(128));
    let encode_started = Instant::now();
    piper_core::compress(
        Cursor::new(data),
        &mut encoded,
        EncodeOptions { block_size, mode },
    )?;
    let encode_elapsed = encode_started.elapsed();

    let mut decoded = Vec::with_capacity(data.len());
    let decode_started = Instant::now();
    piper_core::decompress(
        Cursor::new(&encoded),
        &mut decoded,
        DecodeOptions {
            max_output_size: Some(data.len() as u64),
        },
    )?;
    let decode_elapsed = decode_started.elapsed();
    Ok(Trial {
        encoded,
        decoded,
        encode_elapsed,
        decode_elapsed,
    })
}

fn observe_packet_savings(
    data: &[u8],
    block_size: u32,
    mode: EncodeMode,
) -> Option<PacketSavingsDecision> {
    if block_size != piper_format::DEFAULT_BLOCK_SIZE
        || data.is_empty()
        || data.len() > block_size as usize
    {
        return None;
    }

    match mode {
        EncodeMode::PacketSavingsOnly => Some(packet_savings_gate(data)),
        EncodeMode::PacketSavingsRle
            if !(data.len() >= 2 && data[1..].iter().all(|&byte| byte == data[0])) =>
        {
            Some(packet_savings_gate(data))
        }
        _ => None,
    }
}

fn zstd_trial(data: &[u8], level: i32) -> Result<Trial> {
    let encode_started = Instant::now();
    let encoded = zstd::stream::encode_all(Cursor::new(data), level)?;
    let encode_elapsed = encode_started.elapsed();
    let decode_started = Instant::now();
    let decoded = zstd::stream::decode_all(Cursor::new(&encoded))?;
    let decode_elapsed = decode_started.elapsed();
    Ok(Trial {
        encoded,
        decoded,
        encode_elapsed,
        decode_elapsed,
    })
}

fn lz4_trial(data: &[u8]) -> Result<Trial> {
    let encode_started = Instant::now();
    let mut frame_writer = FrameEncoder::new(Vec::new());
    frame_writer.write_all(data)?;
    let compressed = frame_writer.finish()?;
    let encode_elapsed = encode_started.elapsed();

    let decode_started = Instant::now();
    let mut frame_reader = FrameDecoder::new(Cursor::new(&compressed));
    let mut restored = Vec::with_capacity(data.len());
    frame_reader.read_to_end(&mut restored)?;
    let decode_elapsed = decode_started.elapsed();
    Ok(Trial {
        encoded: compressed,
        decoded: restored,
        encode_elapsed,
        decode_elapsed,
    })
}

fn median(values: &[u128]) -> u128 {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let midpoint = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        sorted[midpoint - 1].saturating_add(sorted[midpoint]) / 2
    } else {
        sorted[midpoint]
    }
}

#[allow(clippy::cast_precision_loss)]
fn throughput_mib(bytes: u64, nanoseconds: u128) -> f64 {
    if nanoseconds == 0 {
        return 0.0;
    }
    let mebibytes = bytes as f64 / (1024.0 * 1024.0);
    mebibytes / (nanoseconds as f64 / 1_000_000_000.0)
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn write_reports(prefix: &Path, report: &BenchmarkReport, force: bool) -> Result<()> {
    let json_path = append_suffix(prefix, ".json");
    let csv_path = append_suffix(prefix, ".csv");
    if !force && (json_path.exists() || csv_path.exists()) {
        bail!("report exists; pass --force to replace it");
    }
    if let Some(parent) = prefix.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    let json_file = File::create(&json_path)?;
    serde_json::to_writer_pretty(json_file, report)?;

    let mut csv_writer = csv::Writer::from_path(&csv_path)?;
    let mut header = vec![
        "run_id",
        "dataset_path",
        "dataset_sha256",
        "original_bytes",
        "codec",
        "codec_version",
        "settings",
        "compressed_bytes",
        "compression_ratio",
        "bits_per_byte",
        "encode_nanoseconds_median",
        "decode_nanoseconds_median",
        "encode_mib_per_second",
        "decode_mib_per_second",
        "encode_samples_nanoseconds",
        "decode_samples_nanoseconds",
        "original_sha256",
        "decoded_sha256",
        "roundtrip_verified",
        "peak_ram_bytes",
        "cpu_utilization_percent",
    ];
    if report.qualification_schema_version.is_some() {
        header.extend([
            "qualification_schema_version",
            "qualification_identity_json",
        ]);
    }
    csv_writer.write_record(header)?;
    for result in &report.results {
        let mut record = vec![
            result.run_id.clone(),
            result.dataset_path.clone(),
            result.dataset_sha256.clone(),
            result.original_bytes.to_string(),
            result.codec.clone(),
            result.codec_version.clone(),
            result.settings.clone(),
            result.compressed_bytes.to_string(),
            result.compression_ratio.to_string(),
            result.bits_per_byte.to_string(),
            result.encode_nanoseconds_median.to_string(),
            result.decode_nanoseconds_median.to_string(),
            result.encode_mib_per_second.to_string(),
            result.decode_mib_per_second.to_string(),
            sample_list(&result.encode_samples_nanoseconds),
            sample_list(&result.decode_samples_nanoseconds),
            result.original_sha256.clone(),
            result.decoded_sha256.clone(),
            result.roundtrip_verified.to_string(),
            result
                .peak_ram_bytes
                .map(|value| value.to_string())
                .unwrap_or_default(),
            result
                .cpu_utilization_percent
                .map(|value| value.to_string())
                .unwrap_or_default(),
        ];
        if let Some(version) = report.qualification_schema_version {
            record.push(version.to_string());
            record.push(serde_json::to_string(
                result
                    .qualification_identity
                    .as_ref()
                    .context("missing qualification identity")?,
            )?);
        }
        csv_writer.write_record(record)?;
    }
    csv_writer.flush()?;
    Ok(())
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

fn sample_list(values: &[u128]) -> String {
    values
        .iter()
        .map(u128::to_string)
        .collect::<Vec<_>>()
        .join(";")
}

fn git_metadata() -> GitMetadata {
    let commit = command_output("git", &["rev-parse", "HEAD"]).filter(|value| !value.is_empty());
    let dirty = command_output("git", &["status", "--porcelain"]).map(|output| !output.is_empty());
    if commit.is_none() {
        warn!("no Git commit is available; commit metadata will be null");
    }
    GitMetadata { commit, dirty }
}

fn host_metadata() -> HostMetadata {
    let mut system = System::new_all();
    system.refresh_all();
    HostMetadata {
        os: System::name().unwrap_or_else(|| std::env::consts::OS.to_owned()),
        os_version: System::os_version(),
        architecture: System::cpu_arch(),
        cpu: system
            .cpus()
            .first()
            .map(|cpu| cpu.brand().trim().to_owned())
            .filter(|brand| !brand.is_empty()),
        logical_threads: system.cpus().len(),
        physical_cores: System::physical_core_count(),
        total_memory_bytes: system.total_memory(),
        rustc: command_output("rustc", &["--version"]).filter(|value| !value.is_empty()),
    }
}

fn command_output(program: &str, arguments: &[&str]) -> Option<String> {
    let output = Command::new(program).args(arguments).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?;
    Some(value.trim().to_owned())
}

#[cfg(feature = "benchmark-ablation")]
mod qualification {
    use super::{
        Args, BenchmarkReport, BufferLimit, DecodeOptions, EncodeMode, EncodeOptions, FrameDecoder,
        FrameEncoder, QUALIFICATION_BLOCK, REPORT_SCHEMA_VERSION, RunConfiguration, Trial,
        append_suffix, benchmark_case, git_metadata, host_metadata, lz4_hc, qualified_capacity,
        sha256_hex, timed_buffer, write_reports,
    };
    use anyhow::{Context, Result, ensure};
    use chrono::Utc;
    use clap::ValueEnum;
    use lz4_flex::frame::{BlockMode, BlockSize, FrameInfo};
    use piper_core::LzSearch;
    use serde_json::{Value, json};
    use std::fs::{self, File};
    use std::io::{Cursor, Read, Write};
    use tracing_subscriber::layer::SubscriberExt;

    const BLOCK: u32 = 1 << 20;
    const MAX_INPUT: u64 = 64 << 20;

    #[derive(Debug, Clone, Copy, ValueEnum, Eq, PartialEq)]
    pub(super) enum QualifiedCodec {
        #[value(name = "piper-lz")]
        P16,
        #[value(name = "piper-lz-p1")]
        P1,
        #[value(name = "piper-stored")]
        Stored,
        #[value(name = "piper-rle")]
        SelectiveRle,
        #[value(name = "lz4-flex")]
        Flex,
        #[value(name = "zstd-fast3")]
        ZstdFast3,
        #[value(name = "zstd-1")]
        Zstd1,
        #[value(name = "zstd-3")]
        Zstd3,
        #[value(name = "lz4-hc9")]
        Hc9,
    }

    impl QualifiedCodec {
        pub(super) fn id(self) -> &'static str {
            match self {
                Self::P16 => "piper-lz",
                Self::P1 => "piper-lz-p1",
                Self::Stored => "piper-stored",
                Self::SelectiveRle => "piper-rle",
                Self::Flex => "lz4-flex",
                Self::Hc9 => "lz4-hc9",
                Self::ZstdFast3 => "zstd-fast3",
                Self::Zstd1 => "zstd-1",
                Self::Zstd3 => "zstd-3",
            }
        }

        fn level(self) -> Option<i32> {
            match self {
                Self::ZstdFast3 => Some(-3),
                Self::Zstd1 => Some(1),
                Self::Zstd3 => Some(3),
                _ => None,
            }
        }

        fn version(self) -> &'static str {
            match self {
                Self::P16 | Self::P1 | Self::Stored | Self::SelectiveRle => {
                    env!("CARGO_PKG_VERSION")
                }
                Self::Flex => "lz4_flex 0.14.0",
                Self::Hc9 => "lz4 1.28.1 / liblz4 1.10.0",
                Self::ZstdFast3 | Self::Zstd1 | Self::Zstd3 => "zstd 0.13.3 / libzstd 1.5.7",
            }
        }

        pub(super) fn settings(self) -> Value {
            match self {
                Self::P16 | Self::P1 => {
                    json!({"mode":"selective-lz","probes":if self==Self::P16 {16} else {1},"block_bytes":BLOCK,"overrides":false})
                }
                Self::Stored | Self::SelectiveRle => {
                    json!({"mode":if self==Self::Stored {"stored"} else {"selective-rle"},"block_bytes":BLOCK})
                }
                Self::Flex | Self::Hc9 => {
                    json!({"block_bytes":BLOCK,"block_mode":if self==Self::Flex {"independent"} else {"linked"},
                    "content_checksum":true,"block_checksum":false,"dictionary":false,"legacy":false,
                    "content_size":if self==Self::Flex {"absent"} else {"N; absent for empty"},
                    "level":if self==Self::Hc9 {Some(9)} else {None},"auto_flush":if self==Self::Hc9 {Some(false)} else {None},
                    "favor_dec_speed":if self==Self::Hc9 {Some(false)} else {None},"feed":"one write_all; finish"})
                }
                Self::ZstdFast3 | Self::Zstd1 | Self::Zstd3 => {
                    json!({"level":self.level(),"workers":0,
                    "checksum":true,"dictionary":false,"pledged_size":null,"window_override":null,"feed":"one write_all; finish"})
                }
            }
        }

        fn encode(self, data: &[u8], out: &mut [u8]) -> Result<usize> {
            let mut sink = Cursor::new(out);
            match self {
                Self::P16 | Self::P1 => {
                    let search = if self == Self::P16 {
                        LzSearch::Primary16
                    } else {
                        LzSearch::Ablation1
                    };
                    piper_core::compress_lz_benchmark(data, &mut sink, BLOCK, search)?;
                }
                Self::Stored | Self::SelectiveRle => {
                    let mode = if self == Self::Stored {
                        EncodeMode::Stored
                    } else {
                        EncodeMode::SelectiveRle
                    };
                    piper_core::compress(
                        data,
                        &mut sink,
                        EncodeOptions {
                            block_size: BLOCK,
                            mode,
                        },
                    )?;
                }
                Self::Flex => {
                    let info = FrameInfo::new()
                        .block_size(BlockSize::Max1MB)
                        .block_mode(BlockMode::Independent)
                        .content_checksum(true)
                        .block_checksums(false)
                        .content_size(None)
                        .legacy_frame(false);
                    let mut encoder = FrameEncoder::with_frame_info(info, &mut sink);
                    encoder.write_all(data)?;
                    encoder.finish()?;
                }
                Self::Hc9 => return lz4_hc::encode(data, sink.into_inner()),
                Self::ZstdFast3 | Self::Zstd1 | Self::Zstd3 => {
                    let mut encoder = zstd::stream::write::Encoder::new(
                        &mut sink,
                        self.level().context("missing zstd level")?,
                    )?;
                    encoder.include_checksum(true)?;
                    encoder.set_parameter(zstd::zstd_safe::CParameter::NbWorkers(0))?;
                    encoder.write_all(data)?;
                    encoder.finish()?;
                }
            }
            Ok(usize::try_from(sink.position())?)
        }

        fn observe(self, encoded: &[u8], n: usize) -> Result<Value> {
            match self {
                Self::P16 | Self::P1 | Self::Stored | Self::SelectiveRle => {
                    let header = encoded.get(..20).context("short Piper header")?;
                    ensure!(
                        header[..8] == piper_format::MAGIC
                            && header[8..10] == piper_format::FORMAT_VERSION.to_le_bytes()
                            && header[10..12] == [0; 2]
                            && header[12..16] == BLOCK.to_le_bytes()
                            && header[16..20] == [0; 4],
                        "unexpected Piper header"
                    );
                    let mut frames = Vec::new();
                    let mut remaining = n;
                    let mut input = &encoded[20..];
                    let mut resets = 0;
                    while remaining > 0 {
                        let (frame, rest) = input
                            .split_first_chunk::<12>()
                            .context("missing Piper data frame")?;
                        ensure!(
                            frame[0] == 1 && frame[2..4] == [0; 2],
                            "unexpected data frame"
                        );
                        let raw = u32::from_le_bytes(frame[4..8].try_into()?) as usize;
                        let stored = u32::from_le_bytes(frame[8..12].try_into()?) as usize;
                        ensure!(
                            raw == remaining.min(QUALIFICATION_BLOCK),
                            "unexpected whole-file block boundary"
                        );
                        remaining -= raw;
                        input = rest.get(stored..).context("incomplete frame payload")?;
                        let code = piper_format::CodecId::try_from(frame[1])?;
                        let label = match code {
                            piper_format::CodecId::Stored => "stored",
                            piper_format::CodecId::Lz => "lz",
                            piper_format::CodecId::Rle => "rle",
                        };
                        frames.push(json!({"codec":label,"raw_bytes":raw,"payload_bytes":stored}));
                        if matches!(self, Self::P16 | Self::P1) && raw >= 13 {
                            resets += 1;
                        }
                    }
                    ensure!(
                        input.len() == 41 && input[0] == 0xff,
                        "incomplete or trailing Piper stream"
                    );
                    Ok(
                        json!({"magic":hex::encode(&header[..8]),"version":piper_format::FORMAT_VERSION,"block_size":BLOCK,
                        "flags":0,"reserved":0,"frames":frames,"table_resets":resets,"derived_table_entry_writes":131_072*resets}),
                    )
                }
                Self::Flex | Self::Hc9 => {
                    let blocks = lz4_hc::inspect(encoded, n, self == Self::Flex)?;
                    Ok(json!({"flg":encoded[4],"bd":encoded[5],"blocks":blocks,
                        "content_size":if encoded[4]&8!=0 {Some(n)} else {None}}))
                }
                Self::ZstdFast3 | Self::Zstd1 | Self::Zstd3 => {
                    ensure!(
                        encoded.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]),
                        "wrong zstd frame magic"
                    );
                    let fhd = *encoded.get(4).context("missing zstd descriptor")?;
                    let size = zstd::zstd_safe::get_frame_content_size(encoded)
                        .map_err(|_| anyhow::anyhow!("invalid zstd size"))?;
                    ensure!(
                        fhd == if n == 0 { 0x24 } else { 0x04 }
                            && size == if n == 0 { Some(0) } else { None },
                        "unexpected zstd descriptor"
                    );
                    ensure!(
                        zstd::zstd_safe::find_frame_compressed_size(encoded) == Ok(encoded.len()),
                        "incomplete or trailing zstd frame"
                    );
                    Ok(
                        json!({"descriptor":fhd,"content_size":size,"window_descriptor":if n==0 {None} else {encoded.get(5).copied()}}),
                    )
                }
            }
        }

        fn decode(self, encoded: &[u8], out: &mut [u8]) -> Result<usize> {
            let n = out.len();
            let mut input = Cursor::new(encoded);
            match self {
                Self::P16 | Self::P1 | Self::Stored | Self::SelectiveRle => {
                    let mut sink = Cursor::new(out);
                    let result = piper_core::decompress(
                        &mut input,
                        &mut sink,
                        DecodeOptions {
                            max_output_size: Some(n as u64),
                        },
                    )?;
                    ensure!(
                        result.original_size == n as u64 && sink.position() == n as u64,
                        "incorrect Piper output length"
                    );
                }
                Self::Flex => {
                    let mut decoder = FrameDecoder::new(input);
                    decoder.read_exact(out)?;
                    ensure!(decoder.read(&mut [0])? == 0, "extra flex output");
                    input = decoder.into_inner();
                }
                Self::Hc9 => return lz4_hc::decode(encoded, out),
                Self::ZstdFast3 | Self::Zstd1 | Self::Zstd3 => {
                    let mut decoder =
                        zstd::stream::read::Decoder::with_buffer(input)?.single_frame();
                    decoder.read_exact(out)?;
                    ensure!(decoder.read(&mut [0])? == 0, "extra zstd output");
                    input = decoder.finish();
                }
            }
            ensure!(
                input.position() == encoded.len() as u64,
                "unconsumed frame bytes"
            );
            Ok(n)
        }
    }

    fn runtime() -> Result<Value> {
        let lz4 = lz4::version();
        let zstd = zstd::zstd_safe::version_number();
        let version = zstd::zstd_safe::version_string();
        ensure!(
            lz4 == 11000 && zstd == 10507 && version == "1.5.7",
            "unexpected linked codec version"
        );
        Ok(json!({"lz4":lz4,"zstd_number":zstd,"zstd_version":version}))
    }

    #[derive(Clone, Copy, Default, serde::Serialize)]
    struct SearchWork {
        blocks: u64,
        comparisons: u64,
        chain_visits: u64,
        searches: u64,
        reset_writes: u64,
    }

    impl tracing::field::Visit for SearchWork {
        fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
        fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
            match field.name() {
                "comparisons" => self.comparisons += value,
                "chain_visits" => self.chain_visits += value,
                "searches" => self.searches += value,
                "reset_writes" => self.reset_writes += value,
                _ => (),
            }
        }
    }

    thread_local! { static WORK:std::cell::Cell<SearchWork>=std::cell::Cell::default(); }
    struct CountWork;
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CountWork {
        fn enabled(
            &self,
            meta: &tracing::Metadata<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) -> bool {
            meta.target() == "piper_core::lz_work"
        }
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            WORK.with(|cell| {
                let mut work = cell.get();
                work.blocks += 1;
                event.record(&mut work);
                cell.set(work);
            });
        }
    }

    pub(super) fn qualified_trial(data: &[u8], codec: QualifiedCodec) -> Result<(Trial, Value)> {
        static COUNTER: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        runtime()?;
        let capacity = qualified_capacity(data.len())?;
        let counter = COUNTER
            .get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry().with(CountWork)));
        WORK.with(|cell| cell.set(SearchWork::default()));
        let (encoded, encode_elapsed) = tracing::dispatcher::with_default(counter, || {
            timed_buffer(BufferLimit::AtMost(capacity), |out| codec.encode(data, out))
        })?;
        let mut observation = codec.observe(&encoded, data.len())?;
        if matches!(codec, QualifiedCodec::P1 | QualifiedCodec::P16) {
            let work = WORK.with(std::cell::Cell::get);
            ensure!(
                work.blocks == data.len().div_ceil(QUALIFICATION_BLOCK) as u64
                    && Some(work.reset_writes)
                        == observation["derived_table_entry_writes"].as_u64(),
                "search counters disagree with encoded frame boundaries"
            );
            observation["search_work"] = serde_json::to_value(work)?;
        }
        let (decoded, decode_elapsed) = timed_buffer(BufferLimit::Exactly(data.len()), |out| {
            codec.decode(&encoded, out)
        })?;
        Ok((
            Trial {
                encoded,
                decoded,
                encode_elapsed,
                decode_elapsed,
            },
            observation,
        ))
    }

    fn identity(codec: QualifiedCodec, cap: u64, observed: &Value, native: &Value) -> Value {
        json!({"configuration_schema_version":1,"configuration_id":codec.id(),"settings":codec.settings(),
            "crate_versions":{"piper":env!("CARGO_PKG_VERSION"),"lz4_flex":"0.14.0","lz4":"1.28.1","lz4-sys":"1.11.1+lz4-1.10.0",
                "zstd":"0.13.3","zstd-safe":"7.2.4","zstd-sys":"2.0.16+zstd.1.5.7"},
            "native_versions":native,"timing_policy":"alloc-init-v1","feature_state":{"benchmark-ablation":true,"zstdmt":false},
            "block_size":BLOCK,"effective_input_cap":cap,"frame_observation":observed,
            "frame_admission":{"scanner":codec.id(),"version":1,"passed":true}})
    }

    fn read_input(args: &Args) -> Result<(u64, Vec<u8>)> {
        ensure!(
            args.block_size == BLOCK && args.warmups == 3 && args.iterations == 15,
            "qualification requires 1 MiB blocks and 3+15 trials"
        );
        let cap = args.max_input_bytes.min(MAX_INPUT);
        ensure!(cap > 0, "zero effective input cap");
        let file = File::open(&args.input)?;
        let info = file.metadata()?;
        ensure!(
            info.is_file() && info.len() <= cap,
            "qualification needs one bounded regular file"
        );
        let mut data = Vec::new();
        file.take(cap + 1).read_to_end(&mut data)?;
        ensure!(data.len() as u64 <= cap, "input grew beyond its cap");
        qualified_capacity(data.len())?;
        Ok((cap, data))
    }

    fn validate_identity(
        actual: &Value,
        codec: QualifiedCodec,
        cap: u64,
        observed: &Value,
        native: &Value,
    ) -> Result<()> {
        ensure!(
            *actual == identity(codec, cap, observed, native),
            "qualification identity differs from the selected configuration or observation"
        );
        Ok(())
    }

    fn retained_frame_path(
        args: &Args,
        codec: QualifiedCodec,
    ) -> Result<Option<std::path::PathBuf>> {
        if !args.retain_frame {
            return Ok(None);
        }
        ensure!(
            matches!(codec, QualifiedCodec::P16 | QualifiedCodec::P1),
            "frame retention requires P16 or P1"
        );
        let path = append_suffix(&args.output, ".frame");
        ensure!(!path.try_exists()?, "retained frame already exists");
        Ok(Some(path))
    }

    fn publish_frame(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        temp.write_all(bytes)?;
        temp.as_file().sync_all()?;
        temp.persist_noclobber(path)
            .context("publish retained frame")?;
        Ok(())
    }

    pub(super) fn run_qualification(args: &Args, codec: QualifiedCodec) -> Result<()> {
        let frame_path = retained_frame_path(args, codec)?;
        let (cap, data) = read_input(args)?;
        let native = runtime()?;
        let source = sha256_hex(&data);
        let start = Utc::now();
        let run_id = start.format("%Y%m%dT%H%M%SZ").to_string();
        let path = args.input.display().to_string();
        let trial_path = append_suffix(&args.output, ".trials.jsonl");
        if !args.force {
            ensure!(
                !append_suffix(&args.output, ".json").exists()
                    && !append_suffix(&args.output, ".csv").exists(),
                "report already exists"
            );
        }
        if let Some(parent) = trial_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut log = File::options()
            .write(true)
            .create_new(!args.force)
            .create(args.force)
            .truncate(args.force)
            .open(trial_path)?;
        let mut first = None;
        let mut row_identity = None;
        let mut index = 0;
        let mut result = benchmark_case(
            &run_id,
            &path,
            &source,
            &data,
            codec.id(),
            codec.version(),
            &codec.settings().to_string(),
            None,
            args.warmups,
            args.iterations,
            || {
                let (trial, observed) = qualified_trial(&data, codec)?;
                let encoded = sha256_hex(&trial.encoded);
                let decoded = sha256_hex(&trial.decoded);
                ensure!(
                    trial.decoded == data && decoded == source,
                    "incorrect qualification round trip"
                );
                ensure!(
                    first.get_or_insert_with(|| encoded.clone()) == &encoded,
                    "unstable encoded identity"
                );
                let id = identity(codec, cap, &observed, &native);
                validate_identity(&id, codec, cap, &observed, &native)?;
                ensure!(
                    row_identity.get_or_insert_with(|| id.clone()) == &id,
                    "inconsistent trial identity"
                );
                let mut record = json!({"run_id":run_id,"index":index,"warmup":index<args.warmups,"configuration_id":codec.id(),
                    "source_sha256":source,"original_bytes":data.len(),"encoded_sha256":encoded,"encoded_bytes":trial.encoded.len(),
                    "decoded_sha256":decoded,"decoded_bytes":trial.decoded.len(),"encode_ns":trial.encode_elapsed.as_nanos(),
                    "decode_ns":trial.decode_elapsed.as_nanos(),"qualification_identity":id,"status":"verified"});
                if let Some(path) = &frame_path
                    && index + 1 == args.warmups + args.iterations
                {
                    publish_frame(path, &trial.encoded)?;
                    record["retained_frame"] = json!(true);
                }
                serde_json::to_writer(&mut log, &record)?;
                log.write_all(b"\n")?;
                log.flush()?;
                index += 1;
                Ok(trial)
            },
        )?;
        result.qualification_identity = row_identity;
        let report = BenchmarkReport {
            schema_version: REPORT_SCHEMA_VERSION,
            qualification_schema_version: Some(1),
            run_id,
            started_at: start,
            harness_version: env!("CARGO_PKG_VERSION").into(),
            git: git_metadata(),
            host: host_metadata(),
            configuration: RunConfiguration {
                input: path,
                codecs: vec![codec.id().into()],
                zstd_levels: codec.level().into_iter().collect(),
                iterations: args.iterations,
                warmups: args.warmups,
                piper_block_size: BLOCK,
                max_input_bytes: cap,
                timing_statistic: "median of retained allocation-inclusive wall-clock samples",
                throughput_unit: "MiB/s (1 MiB = 1,048,576 bytes)",
            },
            limitations: vec!["Native peak memory is measured by the supervising process.".into()],
            results: vec![result],
        };
        write_reports(&args.output, &report, args.force)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::{Codec, validate_args};
        use anyhow::bail;
        use clap::Parser;

        fn cycle(n: usize) -> Vec<u8> {
            b"abcd".iter().copied().cycle().take(n).collect()
        }
        fn saved_fixtures() -> Vec<Vec<u8>> {
            let mut mixed = cycle(QUALIFICATION_BLOCK);
            let mut state = 0x9e37_79b9_7f4a_7c15_u64;
            mixed.extend((0..QUALIFICATION_BLOCK).map(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                state.to_be_bytes()[0]
            }));
            mixed.extend(cycle(QUALIFICATION_BLOCK));
            vec![
                vec![],
                vec![b'A'],
                cycle(QUALIFICATION_BLOCK),
                cycle(QUALIFICATION_BLOCK + 1),
                mixed,
            ]
        }

        fn decode_attempt(codec: QualifiedCodec, frame: &[u8], n: usize) -> Result<()> {
            codec.observe(frame, n)?;
            timed_buffer(BufferLimit::Exactly(n), |out| codec.decode(frame, out))?;
            Ok(())
        }

        fn assert_frozen_settings(codec: QualifiedCodec) {
            use QualifiedCodec::{
                Flex, Hc9, P1, P16, SelectiveRle, Stored, Zstd1, Zstd3, ZstdFast3,
            };
            let (name, version, expected) = match codec {
                P16 => (
                    "piper-lz",
                    "0.0.1",
                    json!({"mode":"selective-lz","probes":16,"block_bytes":1_048_576,"overrides":false}),
                ),
                P1 => (
                    "piper-lz-p1",
                    "0.0.1",
                    json!({"mode":"selective-lz","probes":1,"block_bytes":1_048_576,"overrides":false}),
                ),
                Stored => (
                    "piper-stored",
                    "0.0.1",
                    json!({"mode":"stored","block_bytes":1_048_576}),
                ),
                SelectiveRle => (
                    "piper-rle",
                    "0.0.1",
                    json!({"mode":"selective-rle","block_bytes":1_048_576}),
                ),
                Flex => (
                    "lz4-flex",
                    "lz4_flex 0.14.0",
                    json!({"block_bytes":1_048_576,"block_mode":"independent","content_checksum":true,
                    "block_checksum":false,"dictionary":false,"legacy":false,"content_size":"absent","level":null,"auto_flush":null,
                    "favor_dec_speed":null,"feed":"one write_all; finish"}),
                ),
                Hc9 => (
                    "lz4-hc9",
                    "lz4 1.28.1 / liblz4 1.10.0",
                    json!({"block_bytes":1_048_576,"block_mode":"linked","content_checksum":true,
                    "block_checksum":false,"dictionary":false,"legacy":false,"content_size":"N; absent for empty","level":9,"auto_flush":false,
                    "favor_dec_speed":false,"feed":"one write_all; finish"}),
                ),
                ZstdFast3 | Zstd1 | Zstd3 => {
                    let (name, level) = match codec {
                        ZstdFast3 => ("zstd-fast3", -3),
                        Zstd1 => ("zstd-1", 1),
                        _ => ("zstd-3", 3),
                    };
                    (
                        name,
                        "zstd 0.13.3 / libzstd 1.5.7",
                        json!({"level":level,"workers":0,"checksum":true,
                        "dictionary":false,"pledged_size":null,"window_override":null,"feed":"one write_all; finish"}),
                    )
                }
            };
            assert_eq!(
                (codec.id(), codec.version(), codec.settings()),
                (name, version, expected)
            );
        }

        fn assert_frame_facts(codec: QualifiedCodec, encoded: &[u8], n: usize, row: &Value) {
            assert_eq!(
                row["native_versions"],
                json!({"zstd_number":10507,"zstd_version":"1.5.7","lz4":11000})
            );
            assert_eq!(row["timing_policy"], "alloc-init-v1");
            let frame = &row["frame_observation"];
            match codec {
                QualifiedCodec::Hc9 | QualifiedCodec::Flex => {
                    let flags = if codec == QualifiedCodec::Flex {
                        0x64
                    } else if n == 0 {
                        0x44
                    } else {
                        0x4c
                    };
                    assert_eq!(&encoded[..6], &[4, 34, 77, 24, flags, 0x60]);
                    assert_eq!(frame["flg"], flags);
                    assert_eq!(frame["bd"], 0x60);
                    assert_eq!(frame["blocks"], n.div_ceil(QUALIFICATION_BLOCK));
                    assert_eq!(
                        frame["content_size"],
                        if flags == 0x4c { json!(n) } else { Value::Null }
                    );
                }
                QualifiedCodec::Zstd1 | QualifiedCodec::Zstd3 | QualifiedCodec::ZstdFast3 => {
                    assert_eq!(&encoded[..4], &[0x28, 0xb5, 0x2f, 0xfd]);
                    assert_eq!(encoded[4], if n == 0 { 0x24 } else { 4 });
                    assert_eq!(frame["descriptor"], encoded[4]);
                    assert_eq!(
                        frame["content_size"],
                        if n == 0 { json!(0) } else { Value::Null }
                    );
                    assert_eq!(
                        frame["window_descriptor"],
                        if n == 0 {
                            Value::Null
                        } else {
                            json!(encoded[5])
                        }
                    );
                }
                _ => {
                    assert_eq!(&encoded[..8], b"PIPER\r\n\x1a");
                    let count = n.div_ceil(QUALIFICATION_BLOCK);
                    let resets = if matches!(codec, QualifiedCodec::P16 | QualifiedCodec::P1) {
                        n / QUALIFICATION_BLOCK + usize::from(n % QUALIFICATION_BLOCK >= 13)
                    } else {
                        0
                    };
                    assert_eq!(frame["frames"].as_array().unwrap().len(), count);
                    assert_eq!(frame["table_resets"], resets);
                    assert_eq!(frame["derived_table_entry_writes"], 131_072 * resets);
                }
            }
        }

        #[test]
        fn bounded_adapter_campaign() {
            let fixtures = saved_fixtures();
            let native = runtime().unwrap();
            for &codec in QualifiedCodec::value_variants() {
                let mut saved = Vec::new();
                for (i, input) in fixtures.iter().enumerate() {
                    let (trial, observed) = qualified_trial(input, codec).unwrap();
                    assert_eq!(&trial.decoded, input);
                    assert_eq!(sha256_hex(&trial.decoded), sha256_hex(input));
                    assert!(trial.encoded.capacity() >= input.len() + QUALIFICATION_BLOCK);
                    assert!(trial.decoded.capacity() >= input.len());
                    let row = identity(codec, MAX_INPUT, &observed, &native);
                    assert_frame_facts(codec, &trial.encoded, input.len(), &row);
                    validate_identity(&row, codec, MAX_INPUT, &observed, &native).unwrap();
                    if i == 2 {
                        saved = trial.encoded;
                    }
                }
                let b = QUALIFICATION_BLOCK;
                assert!(
                    timed_buffer(BufferLimit::AtMost(0), |out| codec
                        .encode(&fixtures[2], out))
                    .is_err()
                );
                assert!(decode_attempt(codec, &saved, b - 1).is_err());
                assert!(decode_attempt(codec, &saved, b + 1).is_err());
                let appended = [saved.as_slice(), &[0]].concat();
                assert!(decode_attempt(codec, &appended, b).is_err());
                let flip = |index: usize, bit: u8| {
                    let mut copy = saved.clone();
                    copy[index] ^= bit;
                    copy
                };
                if codec == QualifiedCodec::Flex {
                    for frame in [
                        saved[..saved.len() - 8].to_vec(),
                        saved[..saved.len() - 1].to_vec(),
                        appended,
                        flip(4, 0x20),
                        flip(5, 0x10),
                        flip(4, 8),
                        flip(4, 0x10),
                        flip(4, 2),
                    ] {
                        assert!(codec.observe(&frame, b).is_err());
                    }
                    assert!(codec.observe(&flip(4, 4), b).is_err());
                } else if codec == QualifiedCodec::Zstd1 {
                    for frame in [
                        flip(4, 4),
                        flip(0, 1),
                        flip(4, 1),
                        flip(4, 0x40),
                        flip(4, 8),
                        saved[..saved.len() - 1].to_vec(),
                        appended,
                    ] {
                        assert!(codec.observe(&frame, b).is_err());
                    }
                }
            }
            assert_eq!(
                timed_buffer(BufferLimit::AtMost(8), |out| {
                    assert_eq!(out, &[0; 8]);
                    out[..3].copy_from_slice(b"abc");
                    Ok(3)
                })
                .unwrap()
                .0,
                b"abc"
            );
            assert_eq!(
                timed_buffer(BufferLimit::Exactly(8), |out| Ok(out.len()))
                    .unwrap()
                    .0,
                [0; 8]
            );
            assert!(timed_buffer(BufferLimit::Exactly(8), |_| Ok(7)).is_err());
            assert!(timed_buffer(BufferLimit::AtMost(8), |_| Ok(9)).is_err());
            assert!(
                timed_buffer(BufferLimit::AtMost(0), |_| Ok(0))
                    .unwrap()
                    .0
                    .is_empty()
            );
            assert!(qualified_capacity((64 << 20) + 1).is_err());
            assert!(timed_buffer(BufferLimit::Exactly(0), |_| bail!("injected failure")).is_err());
            let args = Args::try_parse_from([
                "bench",
                "--input",
                "unused",
                "--output",
                "unused",
                "--codecs",
                "piper-lz-p1",
                "--block-size",
                "524288",
            ])
            .unwrap();
            assert!(validate_args(&args).is_err());
        }

        fn parse(path: &str, extras: &[&str]) -> std::result::Result<Args, clap::Error> {
            Args::try_parse_from(
                ["bench", "--input", path, "--output", "unused"]
                    .into_iter()
                    .chain(extras.iter().copied()),
            )
        }

        fn check_report_shapes(dir: &std::path::Path, id: &Value) {
            let data = b"abc";
            let source = sha256_hex(data);
            let result = benchmark_case(
                "fixture",
                "sample",
                &source,
                data,
                "fixture",
                "1",
                "",
                None,
                0,
                1,
                || {
                    Ok(Trial {
                        encoded: data.to_vec(),
                        decoded: data.to_vec(),
                        encode_elapsed: std::time::Duration::from_nanos(10),
                        decode_elapsed: std::time::Duration::from_nanos(10),
                    })
                },
            )
            .unwrap();
            let mut report = BenchmarkReport {
                schema_version: 1,
                qualification_schema_version: None,
                run_id: "fixture".into(),
                started_at: Utc::now(),
                harness_version: "fixture".into(),
                git: crate::GitMetadata {
                    commit: None,
                    dirty: None,
                },
                host: crate::HostMetadata {
                    os: "fixture".into(),
                    os_version: None,
                    architecture: String::new(),
                    cpu: None,
                    logical_threads: 1,
                    physical_cores: None,
                    total_memory_bytes: 0,
                    rustc: None,
                },
                configuration: RunConfiguration {
                    input: "sample".into(),
                    codecs: vec!["fixture".into()],
                    zstd_levels: vec![],
                    iterations: 1,
                    warmups: 0,
                    piper_block_size: BLOCK,
                    max_input_bytes: MAX_INPUT,
                    timing_statistic: "median",
                    throughput_unit: "MiB/s",
                },
                limitations: vec![],
                results: vec![result],
            };
            for qualified in [false, true] {
                let prefix = dir.join(if qualified { "qualified" } else { "legacy" });
                if qualified {
                    report.qualification_schema_version = Some(1);
                    report.results[0].qualification_identity = Some(id.clone());
                }
                write_reports(&prefix, &report, false).unwrap();
                let jp = append_suffix(&prefix, ".json");
                let cp = append_suffix(&prefix, ".csv");
                let j: Value = serde_json::from_slice(&fs::read(&jp).unwrap()).unwrap();
                let mut r = csv::Reader::from_path(&cp).unwrap();
                if qualified {
                    assert_eq!(&j["results"][0]["qualification_identity"], id);
                    let i = r
                        .headers()
                        .unwrap()
                        .iter()
                        .position(|h| h == "qualification_identity_json")
                        .unwrap();
                    let row = r.records().next().unwrap().unwrap();
                    assert_eq!(serde_json::from_str::<Value>(&row[i]).unwrap(), *id);
                } else {
                    assert!(j.get("qualification_schema_version").is_none());
                    assert!(j["results"][0].get("qualification_identity").is_none());
                    assert_eq!(r.headers().unwrap().len(), 21);
                    assert_eq!(
                        r.headers().unwrap().get(20),
                        Some("cpu_utilization_percent")
                    );
                }
                drop(r);
                fs::remove_file(jp).unwrap();
                fs::remove_file(cp).unwrap();
            }
        }

        fn check_conflicting_options(path: &str) {
            for extra in [
                vec!["--qualification", "none"],
                vec!["--qualification", "piper-lz", "--qualification", "piper-lz"],
                vec!["--qualification", "piper-lz,lz4-flex"],
                vec!["--qualification", "piper-lz", "--codecs", "piper,zstd,lz4"],
                vec!["--qualification", "piper-lz", "--zstd-levels", "1,3,9"],
            ] {
                assert!(parse(path, &extra).is_err());
            }
        }

        #[test]
        fn configuration_and_identity_controls() {
            let root = std::env::temp_dir().join(format!(
                "piper-bench-{}-{}",
                std::process::id(),
                Utc::now().format("%s%f")
            ));
            fs::create_dir(&root).unwrap();
            let file = root.join("sample");
            fs::write(&file, b"abc").unwrap();
            let path = file.to_str().unwrap();
            let native = json!({"lz4":11000,"zstd_number":10507,"zstd_version":"1.5.7"});
            let observed = json!({"fixture":"injected frame facts"});
            for &codec in QualifiedCodec::value_variants() {
                assert_frozen_settings(codec);
                let args = parse(
                    path,
                    &[
                        "--qualification",
                        codec.id(),
                        "--warmups",
                        "3",
                        "--iterations",
                        "15",
                    ],
                )
                .unwrap();
                assert_eq!(args.qualification, Some(codec));
                assert_eq!(read_input(&args).unwrap(), (MAX_INPUT, b"abc".to_vec()));
                let row = identity(codec, MAX_INPUT, &observed, &native);
                validate_identity(&row, codec, MAX_INPUT, &observed, &native).unwrap();
                assert_eq!(row["configuration_id"], codec.id());
            }
            check_conflicting_options(path);
            let base = [
                "--qualification",
                "piper-lz",
                "--warmups",
                "3",
                "--iterations",
                "15",
            ];
            let args = || parse(path, &base).unwrap();
            let mut bad = args();
            bad.block_size = BLOCK / 2;
            assert!(read_input(&bad).is_err());
            let mut bad = args();
            bad.warmups = 1;
            assert!(read_input(&bad).is_err());
            let mut bad = args();
            bad.iterations = 3;
            assert!(read_input(&bad).is_err());
            let mut bad = args();
            bad.max_input_bytes = 0;
            assert!(read_input(&bad).is_err());
            let mut bad = args();
            bad.input = root.clone();
            assert!(read_input(&bad).is_err());
            let mut bad = args();
            bad.input = root.join("absent");
            assert!(read_input(&bad).is_err());
            let mut bad = args();
            bad.max_input_bytes = 2;
            assert!(read_input(&bad).is_err());
            let explicit = parse(
                path,
                &[base.as_slice(), &["--block-size", "1048576"]].concat(),
            )
            .unwrap();
            assert_eq!(read_input(&explicit).unwrap().0, MAX_INPUT);
            let default = parse(path, &[]).unwrap();
            assert_eq!(default.codecs, [Codec::Piper, Codec::Zstd, Codec::Lz4]);
            assert!(default.qualification.is_none());
            let good = identity(QualifiedCodec::P16, MAX_INPUT, &observed, &native);
            check_report_shapes(&root, &good);
            assert_eq!(good.as_object().unwrap().len(), 11);
            for key in good.as_object().unwrap().keys() {
                let mut row = good.clone();
                row.as_object_mut().unwrap().remove(key);
                assert!(
                    validate_identity(&row, QualifiedCodec::P16, MAX_INPUT, &observed, &native)
                        .is_err()
                );
                row = good.clone();
                row[key] = Value::Null;
                assert!(
                    validate_identity(&row, QualifiedCodec::P16, MAX_INPUT, &observed, &native)
                        .is_err()
                );
            }
            let p1 = parse(path, &["--codecs", "piper-lz-p1,piper-lz"]).unwrap();
            assert_eq!(p1.codecs, [Codec::PiperLzP1, Codec::PiperLz]);
            assert_eq!(QualifiedCodec::P1.settings()["probes"], 1);
            assert_eq!(QualifiedCodec::P16.settings()["probes"], 16);
            fs::remove_file(file).unwrap();
            fs::remove_dir(root).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(feature = "benchmark-ablation"))]
    #[test]
    fn default_parser_excludes_qualification() {
        assert!(
            Args::try_parse_from([
                "bench",
                "--input",
                "unused",
                "--output",
                "unused",
                "--qualification",
                "piper-lz"
            ])
            .is_err()
        );
        assert!(
            Args::try_parse_from([
                "bench",
                "--input",
                "unused",
                "--output",
                "unused",
                "--codecs",
                "piper-lz-p1"
            ])
            .is_err()
        );
    }
    use super::*;

    #[test]
    fn median_handles_odd_and_even_samples() {
        assert_eq!(median(&[9, 1, 5]), 5);
        assert_eq!(median(&[10, 2, 6, 4]), 5);
    }

    #[test]
    fn report_suffix_does_not_replace_dotted_name() {
        assert_eq!(
            append_suffix(Path::new("foundation-v0.0.1"), ".json"),
            PathBuf::from("foundation-v0.0.1.json")
        );
    }

    #[test]
    fn every_baseline_trial_round_trips() {
        let data = b"repeat repeat repeat repeat";
        for mode in [
            EncodeMode::Stored,
            EncodeMode::UniformOnly,
            EncodeMode::PacketOnly,
            EncodeMode::RleUnselected,
            EncodeMode::SelectiveRle,
            EncodeMode::ScoutOnly,
            EncodeMode::ScoutRle,
            EncodeMode::PacketSavingsOnly,
            EncodeMode::PacketSavingsRle,
        ] {
            assert_eq!(piper_trial(data, 8, mode).unwrap().decoded, data);
        }
        assert_eq!(zstd_trial(data, 3).unwrap().decoded, data);
        assert_eq!(lz4_trial(data).unwrap().decoded, data);
    }

    fn frame_codecs(encoded: &[u8]) -> Vec<piper_format::CodecId> {
        let mut reader = piper_format::ContainerReader::new(encoded).unwrap();
        let mut codecs = Vec::new();
        while let piper_format::Record::Data { codec, .. } = reader.next_record().unwrap() {
            codecs.push(codec);
        }
        codecs
    }

    #[test]
    fn piper_lz_trial_emits_lz_frames_and_round_trips() {
        let data: Vec<u8> = b"bounded lz finds this phrase again; "
            .iter()
            .copied()
            .cycle()
            .take(16_384)
            .collect();
        let trial = piper_trial(&data, 4096, EncodeMode::SelectiveLz).unwrap();
        assert_eq!(trial.encoded[21], piper_format::CodecId::Lz as u8);
        assert_eq!(frame_codecs(&trial.encoded), [piper_format::CodecId::Lz; 4]);
        assert!(trial.encoded.len() < data.len());
        assert_eq!(trial.decoded, data);
    }

    #[test]
    fn piper_lz_keeps_short_blocks_stored() {
        let data = [b'z'; 256];
        let trial = piper_trial(&data, 12, EncodeMode::SelectiveLz).unwrap();
        let codecs = frame_codecs(&trial.encoded);
        assert_eq!(codecs.len(), data.len().div_ceil(12));
        assert!(
            codecs
                .iter()
                .all(|&codec| codec == piper_format::CodecId::Stored)
        );
        assert_eq!(trial.decoded, data);
    }

    #[test]
    fn packet_savings_observation_matches_single_block_execution() {
        let mut nonuniform = vec![0_u8; piper_format::DEFAULT_BLOCK_SIZE as usize];
        nonuniform[1] = 1;
        assert_eq!(
            observe_packet_savings(
                &nonuniform,
                piper_format::DEFAULT_BLOCK_SIZE,
                EncodeMode::PacketSavingsRle,
            ),
            Some(packet_savings_gate(&nonuniform))
        );
        assert_eq!(
            observe_packet_savings(
                &vec![7; piper_format::DEFAULT_BLOCK_SIZE as usize],
                piper_format::DEFAULT_BLOCK_SIZE,
                EncodeMode::PacketSavingsRle,
            ),
            None
        );
        assert!(
            observe_packet_savings(
                &nonuniform,
                piper_format::DEFAULT_BLOCK_SIZE,
                EncodeMode::PacketSavingsOnly,
            )
            .is_some()
        );
    }

    #[test]
    fn packet_savings_observation_omits_inapplicable_shapes() {
        let multiblock = vec![0_u8; piper_format::DEFAULT_BLOCK_SIZE as usize + 1];
        assert_eq!(
            observe_packet_savings(
                &multiblock,
                piper_format::DEFAULT_BLOCK_SIZE,
                EncodeMode::PacketSavingsRle,
            ),
            None
        );
        assert_eq!(
            observe_packet_savings(&[0; 4096], 4096, EncodeMode::PacketSavingsRle),
            None
        );
        assert_eq!(
            observe_packet_savings(
                &[],
                piper_format::DEFAULT_BLOCK_SIZE,
                EncodeMode::PacketSavingsOnly,
            ),
            None
        );
    }
}

//! Reproducible benchmark runner for Piper and external baselines.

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

#[derive(Debug, Parser)]
#[command(
    name = "piper-bench",
    version,
    about = "Reproducible Piper benchmark harness"
)]
struct Args {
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
    Zstd,
    Lz4,
}

#[derive(Debug, Serialize)]
struct BenchmarkReport {
    schema_version: u32,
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
    csv_writer.write_record([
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
    ])?;
    for result in &report.results {
        csv_writer.write_record([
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
        ])?;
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
    let commit = command_output("git", &["rev-parse", "HEAD"]);
    let dirty =
        command_output("git", &["status", "--porcelain"]).map(|output| !output.trim().is_empty());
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
        rustc: command_output("rustc", &["--version"]),
    }
}

fn command_output(program: &str, arguments: &[&str]) -> Option<String> {
    let output = Command::new(program).args(arguments).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?;
    Some(value.trim().to_owned()).filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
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

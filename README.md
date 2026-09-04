# Piper Core

Piper Core is an experimental universal lossless compression engine. The
long-term research goal is to explore adaptive structural modeling, prediction,
and entropy coding for heterogeneous byte streams while keeping throughput,
memory use, latency, and deployment practical.

Version 0.0.1 is intentionally a foundation. Piper currently stores blocks
verbatim inside its own streaming container. It does not yet claim a novel
compression algorithm or an advantage over Zstandard, LZ4, or any other codec.

## Current capabilities

- Four-crate Rust workspace: format, core, command-line interface, and benchmark
  harness.
- Bounded-block experimental `.piper` container.
- Streaming `Read`/`Write` encode and decode interfaces.
- Whole-stream original-size and SHA-256 verification.
- Rejection of malformed headers, invalid frame lengths, unsupported codecs,
  truncated payloads, trailing bytes, and checksum mismatches.
- Staged command-line destination publication so a failed decode does not leave
  a partial output file.
- Zstd and LZ4 Frame benchmark baselines.
- JSON and CSV benchmark reports with raw timing samples, settings, hashes,
  toolchain details, hardware metadata, and explicit unmeasured fields.
- Text or JSON diagnostics on stderr, separate from machine-readable output.

## Quick start on Windows

```powershell
./scripts/setup.ps1
./scripts/verify.ps1

cargo run --bin piper -- compress datasets/fixtures/repetitions.txt sample.piper
cargo run --bin piper -- verify sample.piper --json
cargo run --bin piper -- decompress sample.piper restored.txt

./scripts/benchmark-fixtures.ps1
```

Use `-v` or `-vv` for additional diagnostics. Set `RUST_LOG` for fine-grained
filtering, or pass `--log-format json` to `piper` and `--json-logs` to
`piper-bench`. Diagnostic logs go to stderr; operation JSON goes to stdout.

## Crates

| Crate | Responsibility |
|---|---|
| `piper-format` | Versioned header, data frames, trailer, and parser bounds |
| `piper-core` | Streaming stored-block encode/decode and SHA-256 verification |
| `piper-cli` | Filesystem workflow and human/JSON operation reports |
| `piper-bench` | Comparable Piper/Zstd/LZ4 measurements and JSON/CSV reports |

## Container overview

The experimental v1 stream consists of:

1. A 20-byte header containing magic bytes, version, flags, and block size.
2. Zero or more bounded data records with an explicit codec identifier.
3. A 41-byte end record containing total original size and SHA-256.

The complete byte-level definition is in [`docs/format.md`](docs/format.md), and
the crate boundaries are described in
[`docs/architecture.md`](docs/architecture.md).

## Benchmarking

Run the deterministic smoke fixtures with:

```powershell
./scripts/benchmark-fixtures.ps1 `
    -Output artifacts/benchmarks/fixtures `
    -Iterations 7 `
    -Warmups 2
```

The command writes `<prefix>.json` and `<prefix>.csv`. Every measured iteration
is decoded and compared with the input, and the resulting report records both
SHA-256 values. The included fixtures validate benchmark plumbing only; they are
too small for meaningful performance claims.

## Current limits

- The Piper codec is stored-block framing and is expected to be larger than the
  original input.
- The v0 benchmark harness reads each individual input into memory; the Piper
  core itself streams.
- Peak memory and processor utilization are not yet sampled. Their report fields
  remain empty rather than using estimates.
- The format is experimental and may change before compatibility is declared.
- Neural predictors, media adapters, cross-file models, and distributed systems
  are outside the v0.0.1 scope.

See `LICENSE` for the current private-development terms.

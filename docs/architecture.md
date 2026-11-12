# Architecture

## v0.0.1 data path

```text
Read stream
  -> fixed-size block buffer
  -> Stored by default (codec id 0)
  -> optional fixed Scout-RLE or signed packet-savings admission probe
  -> optional exact selector -> bounded RLE (codec id 1) or Stored
  -> or opt-in selective LZ -> bounded LZ (codec id 2) or Stored
  -> Piper container writer
  -> end trailer (original size + SHA-256)

Piper container reader
  -> validate header and frame lengths before allocation
  -> stored, bounded streaming RLE, or whole-frame LZ decoder
  -> update size + SHA-256
  -> Write stream
  -> verify trailer before caller publishes output
```

`piper-format` owns bytes on the wire and allocation limits. `piper-core` owns
the codec pipeline and whole-stream integrity. `piper-cli` owns path safety,
temporary files, publication, and user reports. `piper-bench` owns measurement
and external baselines; baseline code must not leak into the Piper codec.

The CLI decodes to a temporary file in the destination directory and persists
it only after length and SHA-256 verification. Library callers receive streamed
bytes before the final trailer is known, so the API documentation tells
persistent callers to use the same stage-then-publish pattern.

Scout-RLE is encoder-only. It inspects at most 32 deterministic stratified
anchors with radius 3, then either skips packet construction or invokes the
unchanged exact selector. Its fixed state does not cross the container or
decoder boundary.

The signed packet-savings gate is also encoder-only. On an eligible one-MiB
block, it prices one deterministic 64-byte window in each of 64 strata and
admits exact packet construction only when the 4,096 inspected bytes have
positive total local savings. Uniform blocks retain the exact one-byte
shortcut, other block lengths bypass the gate, and no gate state crosses the
container or decoder boundary.

Selective LZ is opt-in (`--mode selective-lz`) and requires a block size of at
most 1 MiB, rejected before the header is written. One encoder is reused across
the stream; its two 65,536-entry `u32` match tables are cleared for every block
of 13 bytes or more, and no match history crosses a block. Every compared
position is charged against a fixed scalar-comparison budget of 32 per input
byte with 16 chain probes. Encoder backing storage is one input buffer of the
block size, one candidate buffer of at most the block size, 512 KiB of tables
and a 16 KiB allowance: at most 2,637,824 bytes at 1 MiB. A short read still
holds the full input buffer, so the bound is charged on block size, not on the
bytes read. The encoder checks actual capacities against this plan and fails
rather than exceed it.

The LZ decoder allocates an exact output buffer for each frame after the output
limit check, decodes the whole frame, then writes and hashes it. The buffer is
dropped before the next record is read. The reader allocates the next payload
before its codec is known, so this ordering keeps LZ storage from adding to a
later stored or RLE frame. Payload plus output plus the 16 KiB allowance stays
within 2,113,536 bytes. These figures count codec backing storage, not process
RSS, allocator overhead or writer buffers.

Reads still frame one block per `read` call. Input arriving in small pieces
therefore produces many small frames, and each one of 13 bytes or more clears
the 512 KiB of tables. For example, 1 MiB arriving in 4 KiB reads clears tables
256 times. Alternating short and full blocks also reallocates the candidate
buffer. These are known costs of the bounded design, not measured slowdowns.

## Intended experimental growth

```text
Analyzer -> reversible transforms -> predictor bank -> selector/mixer
         -> entropy coder -> framed blocks
```

Each arrow is a seam, not a promise to implement everything. An experiment is
introduced behind a codec/model identifier, measured independently, and
removed or disabled if it fails its pre-registered bar. The decoder remains
small, deterministic, bounded, and able to reject unsupported identifiers.

## Logging boundary

- `tracing` diagnostics go to stderr and may be text or newline-delimited JSON.
- Command result JSON goes to stdout.
- Benchmark evidence goes to JSON/CSV files.

This separation prevents diagnostics from corrupting pipes and prevents noisy
runtime logs from being mistaken for benchmark results.

## Known limitations

- Stored remains the default because the first selective-RLE experiment missed
  its anti-case encode-time requirement. The optional RLE mode is a measured
  baseline, not a general performance claim.
- Selective LZ is verified for correctness and bounded storage only. It carries
  no speed, memory-peak or real-data compression claim yet.
- The benchmark harness currently loads one file at a time into memory because
  it must feed identical bytes to multiple one-shot baselines. Corpus-scale
  streaming measurement is a future benchmark ticket.
- Memory/CPU fields are deliberately null until a trustworthy sampler exists.
- No parallel encode, dictionary, analyzer, transform, predictor, mixer, or
  entropy coder exists yet.

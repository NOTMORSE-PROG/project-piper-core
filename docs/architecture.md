# Architecture

## v0.0.1 data path

```text
Read stream
  -> fixed-size block buffer
  -> stored frame (codec id 0)
  -> Piper container writer
  -> end trailer (original size + SHA-256)

Piper container reader
  -> validate header and frame lengths before allocation
  -> stored frame decoder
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

- The stored codec provides no compression.
- The benchmark harness currently loads one file at a time into memory because
  it must feed identical bytes to multiple one-shot baselines. Corpus-scale
  streaming measurement is a future benchmark ticket.
- Memory/CPU fields are deliberately null until a trustworthy sampler exists.
- No parallel encode, dictionary, analyzer, transform, predictor, mixer, or
  entropy coder exists yet.

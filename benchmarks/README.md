# Benchmarks

Run the smoke suite:

```powershell
./scripts/benchmark-fixtures.ps1
```

The harness writes `<prefix>.json` and `<prefix>.csv`. JSON is authoritative
because it retains run metadata, limitations, and raw sample arrays. CSV is for
analysis tools. Both include codec settings, byte sizes, ratios, bits per byte,
median encode/decode timing, throughput, source/decoded hashes, and verification.

The v0 fixture suite is not a performance corpus. Any performance claim requires
an experiment-specific, licensed, frozen corpus and protocol.

# Experimental Piper Container Format v1

All integers are unsigned little-endian. Offsets below are decimal. The format
is unstable and not a public compatibility promise.

## Header (20 bytes)

| Offset | Size | Field | v1 rule |
|---:|---:|---|---|
| 0 | 8 | magic | bytes `50 49 50 45 52 0d 0a 1a` |
| 8 | 2 | version | `1` |
| 10 | 2 | flags | `0`; reject otherwise |
| 12 | 4 | block size | `1..=67,108,864` |
| 16 | 4 | reserved | `0`; reject otherwise |

## Data record

| Size | Field | v1 rule |
|---:|---|---|
| 1 | tag | `0x01` |
| 1 | codec | `0` = stored |
| 2 | flags | `0`; reject otherwise |
| 4 | raw length | nonzero and no larger than header block size |
| 4 | encoded length | nonzero and no larger than 64 MiB |
| encoded length | payload | for stored codec, encoded length equals raw length |

The per-record codec field reserves a clean migration path for experimental
models without making the whole stream use one model. Unknown codecs are an
error, never guessed.

## End record

| Size | Field | v1 rule |
|---:|---|---|
| 1 | tag | `0xff` |
| 8 | original size | exact total decoded bytes |
| 32 | SHA-256 | digest of all original bytes in order |

EOF must immediately follow the end record. Missing/truncated fields, size
mismatch, digest mismatch, extra bytes, invalid flags, invalid lengths, and
unsupported identifiers are hard failures.

## Why metadata is a trailer

The writer cannot know stream length or digest before reading to EOF. A trailer
allows compression from a non-seekable input to a non-seekable output without
buffering the full source or seeking back to patch a header. This trades early
knowledge of total output size for genuine streaming.

## Security bounds

The reader validates header and record lengths before allocating. The format
limit is 64 MiB per block, and callers may add a smaller whole-output ceiling.
Checksum verification is integrity/error detection, not authentication. Piper
v1 is not encrypted and must not be described as tamper-proof.

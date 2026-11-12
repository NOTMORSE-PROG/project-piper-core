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
| 1 | codec | `0` = stored; `1` = bounded RLE; `2` = bounded LZ |
| 2 | flags | `0`; reject otherwise |
| 4 | raw length | nonzero and no larger than header block size |
| 4 | encoded length | nonzero and no larger than 64 MiB |
| encoded length | payload | for stored codec, encoded length equals raw length |

Codec `1` has two unambiguous payload forms:

- when encoded length is one and raw length is at least two, the sole payload
  byte is repeated to the declared raw length;
- otherwise, `0x00..0x7f` introduces `control + 1` literal bytes and
  `0x80..0xff` introduces one byte repeated `(control & 0x7f) + 2` times.

An RLE decoder must consume exactly the encoded payload and produce exactly the
declared raw length. Truncation, expansion beyond raw length, trailing packet
bytes, or under-production is a hard failure. The selective encoder mode uses
codec `1` only when its payload is strictly smaller than the stored payload;
experimental ablation streams may retain a larger codec-1 payload and remain
valid so long as all general frame bounds and exact-exhaustion rules hold.
Before allocating, the reader also requires an RLE encoded length no greater
than `raw_len + ceil(raw_len / 128)`, the packed-literal encoder bound enforced
by this container. This is a format restriction, not the largest representation
possible from arbitrary packet sequences: many short literal packets could be
larger and are rejected by this bound.

An encoder may apply a deterministic Scout-RLE admission probe before building
codec `1`. The probe emits no bytes and adds no decoder-visible state; accepted
blocks retain the exact payload grammar and strict-size selection above.

An encoder may instead apply the deterministic signed packet-savings gate to
default-size blocks. It emits no bytes, changes no frame fields, and only
decides whether the unchanged exact codec-1 selector runs. Other block sizes
bypass the gate, and Stored still wins every payload-size tie.

### Codec 2: bounded LZ

Codec `2` was added to experimental v1 without a version bump. Readers built
before it reject such frames as an unsupported codec, which is the intended
failure for an unknown identifier. Flags stay `0`.

Before allocating, the reader requires `1 <= raw length <= min(block size,
1,048,576)` and `1 <= encoded length < raw length`. The 1 MiB raw cap applies
even under a 64 MiB header, and a payload that does not save bytes is never a
valid codec-2 frame. The encoder therefore stores any block whose LZ payload
would be equal or larger, and every block shorter than 13 bytes.

The payload is a sequence stream in the LZ4 block grammar, decoded strictly:

- a token's high nibble is the literal count and its low nibble is the match
  length minus 4; a nibble of 15 is extended by bytes added until one is not
  255, with overflow rejected;
- literals follow, then a nonzero two-byte little-endian distance no larger
  than the bytes already produced in this frame (at most 65,535), then any
  match-length extension;
- matches may overlap their own output, so short distances repeat a period;
- the last sequence is literals only and its token's low nibble must be `0`;
- when raw length is at least 5 the last 5 bytes are literals, and the last
  match starts at least 12 bytes before the end;
- the decoder must consume exactly the payload and produce exactly the raw
  length; truncation, overrun, underrun and trailing bytes are hard failures.

History never crosses a frame boundary. Each frame decodes from its own payload
alone, so a damaged frame cannot change how another frame decodes. The decoder
finishes a whole frame before emitting any of its bytes.

The 17-byte input `ABCDABCDABCD12345` encodes as one codec-2 frame with this
13-byte payload: `44 41 42 43 44 04 00 50 31 32 33 34 35`. With the 61-byte
header and end record and the 12-byte frame header, the container is 86 bytes,
against 90 for the stored form.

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
limit is 64 MiB per block, or 1 MiB raw for codec-2 frames, and callers may add
a smaller whole-output ceiling.
Checksum verification is integrity/error detection, not authentication. Piper
v1 is not encrypted and must not be described as tamper-proof.

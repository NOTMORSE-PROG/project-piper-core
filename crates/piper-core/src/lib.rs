//! Piper's bounded-memory streaming encode/decode path.
//!
//! Version 0.0.1 intentionally implements only the `stored` codec. That is a
//! correctness baseline and container laboratory, not a compression claim.

use std::io::{Read, Write};

use piper_format::{
    CodecId, ContainerReader, ContainerWriter, DEFAULT_BLOCK_SIZE, FormatError, Record, Trailer,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tracing::{debug, trace};

/// Encoder configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeOptions {
    /// Maximum uncompressed bytes read into memory for one frame.
    pub block_size: u32,
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Self {
            block_size: DEFAULT_BLOCK_SIZE,
        }
    }
}

/// Decoder safety limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DecodeOptions {
    /// Optional ceiling on the total decoded bytes.
    pub max_output_size: Option<u64>,
}

/// Statistics returned after an encode or verified decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamStats {
    /// Total uncompressed bytes processed.
    pub original_size: u64,
    /// Number of data frames processed.
    pub blocks: u64,
    /// SHA-256 digest of the original bytes.
    pub sha256: [u8; 32],
}

impl StreamStats {
    /// Lowercase hexadecimal SHA-256 digest.
    pub fn sha256_hex(&self) -> String {
        hex::encode(self.sha256)
    }
}

/// Errors from the core encode/decode pipeline.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Container framing or underlying I/O failed.
    #[error(transparent)]
    Format(#[from] FormatError),
    /// Input length overflowed the format's 64-bit counter.
    #[error("input is too large to represent in Piper v1")]
    SizeOverflow,
    /// Decoder limit would be exceeded by the next frame.
    #[error("decoded output would exceed configured limit of {limit} bytes")]
    OutputLimitExceeded {
        /// Caller-supplied output ceiling.
        limit: u64,
    },
    /// Trailer length did not match bytes decoded.
    #[error("size verification failed: trailer={expected}, decoded={actual}")]
    SizeMismatch {
        /// Size recorded in the archive trailer.
        expected: u64,
        /// Number of bytes decoded.
        actual: u64,
    },
    /// Trailer digest did not match decoded content.
    #[error("SHA-256 verification failed")]
    ChecksumMismatch,
    /// Core has no decoder for a frame's codec.
    #[error("codec {0:?} is not implemented by this Piper build")]
    UnsupportedCodec(CodecId),
}

/// Encode bytes from `input` into an experimental Piper stream.
///
/// Memory is bounded by `options.block_size` plus small framing state.
///
/// # Errors
///
/// Returns an error for invalid options, input/output I/O failures, container
/// write failures, or a stream-size counter overflow.
pub fn compress<R: Read, W: Write>(
    mut input: R,
    output: W,
    options: EncodeOptions,
) -> Result<StreamStats, CoreError> {
    let mut container = ContainerWriter::new(output, options.block_size)?;
    let mut buffer = vec![0_u8; options.block_size as usize];
    let mut hasher = Sha256::new();
    let mut original_size = 0_u64;
    let mut blocks = 0_u64;

    loop {
        let read = input.read(&mut buffer).map_err(FormatError::Io)?;
        if read == 0 {
            break;
        }

        let raw_len = u32::try_from(read).map_err(|_| CoreError::SizeOverflow)?;
        original_size = original_size
            .checked_add(read as u64)
            .ok_or(CoreError::SizeOverflow)?;
        hasher.update(&buffer[..read]);
        container.write_data(CodecId::Stored, raw_len, &buffer[..read])?;
        blocks = blocks.checked_add(1).ok_or(CoreError::SizeOverflow)?;
        trace!(block = blocks, bytes = read, "encoded stored block");
    }

    let sha256: [u8; 32] = hasher.finalize().into();
    container.finish(Trailer {
        original_size,
        sha256,
    })?;
    debug!(original_size, blocks, "finished Piper encode");

    Ok(StreamStats {
        original_size,
        blocks,
        sha256,
    })
}

/// Decode and verify a Piper stream into `output`.
///
/// Callers writing to a persistent destination should use a temporary file and
/// publish it only after this function succeeds: checksum failure is detected
/// at the trailer, after decoded bytes have been emitted.
///
/// # Errors
///
/// Returns an error for malformed or unsupported container data, I/O failures,
/// size overflow, output-limit violations, or final size/SHA-256 mismatch.
pub fn decompress<R: Read, W: Write>(
    input: R,
    mut output: W,
    options: DecodeOptions,
) -> Result<StreamStats, CoreError> {
    let mut container = ContainerReader::new(input)?;
    let mut hasher = Sha256::new();
    let mut original_size = 0_u64;
    let mut blocks = 0_u64;

    loop {
        match container.next_record()? {
            Record::Data {
                codec,
                raw_len,
                payload,
            } => {
                let next_size = original_size
                    .checked_add(u64::from(raw_len))
                    .ok_or(CoreError::SizeOverflow)?;
                if let Some(limit) = options.max_output_size
                    && next_size > limit
                {
                    return Err(CoreError::OutputLimitExceeded { limit });
                }

                match codec {
                    CodecId::Stored => output.write_all(&payload).map_err(FormatError::Io)?,
                }
                hasher.update(&payload);
                original_size = next_size;
                blocks = blocks.checked_add(1).ok_or(CoreError::SizeOverflow)?;
                trace!(block = blocks, bytes = raw_len, "decoded stored block");
            }
            Record::End(trailer) => {
                output.flush().map_err(FormatError::Io)?;
                if trailer.original_size != original_size {
                    return Err(CoreError::SizeMismatch {
                        expected: trailer.original_size,
                        actual: original_size,
                    });
                }
                let sha256: [u8; 32] = hasher.finalize().into();
                if trailer.sha256 != sha256 {
                    return Err(CoreError::ChecksumMismatch);
                }
                debug!(original_size, blocks, "finished verified Piper decode");
                return Ok(StreamStats {
                    original_size,
                    blocks,
                    sha256,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn round_trip(data: &[u8], block_size: u32) -> (Vec<u8>, StreamStats, StreamStats) {
        let mut encoded = Vec::new();
        let encode_stats = compress(
            Cursor::new(data),
            &mut encoded,
            EncodeOptions { block_size },
        )
        .unwrap();
        let mut decoded = Vec::new();
        let decode_stats =
            decompress(Cursor::new(encoded), &mut decoded, DecodeOptions::default()).unwrap();
        (decoded, encode_stats, decode_stats)
    }

    #[test]
    fn round_trips_empty_input() {
        let (decoded, encoded, restored) = round_trip(&[], 16);
        assert!(decoded.is_empty());
        assert_eq!(encoded, restored);
        assert_eq!(encoded.blocks, 0);
    }

    #[test]
    fn round_trips_across_block_boundaries() {
        for size in [1_usize, 15, 16, 17, 31, 32, 33, 4097] {
            let data: Vec<u8> = (0..size)
                .map(|index| u8::try_from(index % 251).unwrap())
                .collect();
            let (decoded, encoded, restored) = round_trip(&data, 16);
            assert_eq!(decoded, data, "failed at size {size}");
            assert_eq!(encoded, restored);
        }
    }

    #[test]
    fn rejects_corrupted_payload() {
        let mut encoded = Vec::new();
        compress(
            Cursor::new(b"integrity matters"),
            &mut encoded,
            EncodeOptions { block_size: 64 },
        )
        .unwrap();
        let payload_offset = 20 + 12;
        encoded[payload_offset] ^= 0xff;

        let error =
            decompress(Cursor::new(encoded), Vec::new(), DecodeOptions::default()).unwrap_err();
        assert!(matches!(error, CoreError::ChecksumMismatch));
    }

    #[test]
    fn enforces_total_output_limit() {
        let mut encoded = Vec::new();
        compress(
            Cursor::new(vec![1_u8; 32]),
            &mut encoded,
            EncodeOptions { block_size: 16 },
        )
        .unwrap();

        let error = decompress(
            Cursor::new(encoded),
            Vec::new(),
            DecodeOptions {
                max_output_size: Some(20),
            },
        )
        .unwrap_err();
        assert!(matches!(
            error,
            CoreError::OutputLimitExceeded { limit: 20 }
        ));
    }
}

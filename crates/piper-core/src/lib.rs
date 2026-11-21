//! Piper's bounded-memory streaming encode/decode path.
//!
//! The core selects between bounded stored, run-length and LZ frames. Selection
//! is exact per block, so the production path never expands payload bytes.

use std::io::{Read, Write};

use piper_format::{
    CodecId, ContainerReader, ContainerWriter, DEFAULT_BLOCK_SIZE, FormatError, MAX_LZ_RAW_LEN,
    Record, Trailer,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tracing::{debug, trace};

mod lz;

// The wire cap and the codec's own buffers must describe the same block bound.
const _: () = assert!(lz::MAX_RAW == MAX_LZ_RAW_LEN as usize);

/// Match tables plus the codec's fixed allowance; independent of block size.
const LZ_FIXED_STATE_BYTES: usize = 4 * (lz::HEAD + lz::RING) + lz::FIXED_ALLOWANCE;

const RLE_LITERAL_MAX: usize = 128;
const RLE_RUN_MIN: usize = 3;
const RLE_RUN_MAX: usize = 129;
const RLE_ABLATION_HEADROOM: usize = 64 * 1024;
const RLE_FIXED_STATE_UPPER_BOUND: usize = 4 * 1024;
const SCOUT_RLE_ANCHORS: usize = 32;
const SCOUT_RLE_RADIUS: usize = 3;
const SCOUT_RLE_MIN_OBSERVED_RUN: usize = 4;
const SCOUT_RLE_REQUIRED_HITS: usize = 1;
const SCOUT_RLE_SEED: u64 = 0x4558_5030_3030_3453;
const PACKET_SAVINGS_STRATA: usize = 64;
const PACKET_SAVINGS_WINDOW_BYTES: usize = 64;
const PACKET_SAVINGS_SEED: u64 = 0x4558_5030_3030_3553;

/// Maximum byte reads made by the fixed Scout-RLE probe for one block.
pub const SCOUT_RLE_MAX_INSPECTIONS: usize = SCOUT_RLE_ANCHORS * (2 * SCOUT_RLE_RADIUS + 1);
/// Exact source bytes inspected by the packet-savings gate on an eligible block.
pub const PACKET_SAVINGS_MAX_INSPECTIONS: usize =
    PACKET_SAVINGS_STRATA * PACKET_SAVINGS_WINDOW_BYTES;
/// Conservative fixed-state ceiling for the packet-savings window schedule.
pub const PACKET_SAVINGS_FIXED_STATE_UPPER_BOUND: usize = 1024;

/// Encoder behavior used by the production selector and controlled ablations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EncodeMode {
    /// Emit only stored frames.
    #[default]
    Stored,
    /// Use the one-byte whole-block form for uniform blocks, otherwise store.
    UniformOnly,
    /// Emit packet RLE without a size selector; intended for measurement only.
    PacketOnly,
    /// Emit the uniform form or packet RLE without selection; measurement only.
    RleUnselected,
    /// Select the uniform or packet form only when it is strictly smaller.
    SelectiveRle,
    /// Run the fixed Scout-RLE probe, then always emit Stored for measurement.
    ScoutOnly,
    /// Run the fixed scout before the exact non-expanding RLE selector.
    ScoutRle,
    /// Run the fixed packet-savings gate, then always emit Stored for measurement.
    PacketSavingsOnly,
    /// Run the fixed packet-savings gate before the exact non-expanding selector.
    PacketSavingsRle,
    /// Emit an LZ frame only when its payload is strictly smaller than the
    /// block, otherwise store. Requires a block size of at most 1 MiB.
    SelectiveLz,
}

/// Encoder configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeOptions {
    /// Maximum uncompressed bytes read into memory for one frame.
    pub block_size: u32,
    /// Per-block codec selection behavior.
    pub mode: EncodeMode,
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Self {
            block_size: DEFAULT_BLOCK_SIZE,
            mode: EncodeMode::Stored,
        }
    }
}

/// Conservative accounting for dynamically sized encoder-owned buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncoderCapacity {
    /// Existing input-block allocation.
    pub input_buffer_bytes: usize,
    /// Additional candidate-payload allocation.
    pub candidate_buffer_bytes: usize,
    /// Conservative upper bound for fixed codec state (RLE bookkeeping, or the
    /// LZ match tables plus allowance).
    pub fixed_state_upper_bound_bytes: usize,
}

/// Observable result of the fixed Scout-RLE probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScoutDecision {
    /// Whether the block reaches the unchanged exact RLE selector.
    pub accepted: bool,
    /// Anchors whose bounded neighborhood exposed at least four equal bytes.
    pub qualifying_anchors: u32,
    /// Actual byte reads, including mismatch reads.
    pub inspected_bytes: u32,
}

/// Observable result of the fixed packet-savings admission gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketSavingsDecision {
    /// Whether the block reaches the unchanged exact RLE selector.
    pub accepted: bool,
    /// Whether this block had the exact size required by the frozen gate.
    pub evaluated: bool,
    /// Sum of exact local packet savings over all sampled windows.
    pub signed_savings: i32,
    /// Distinct source bytes inspected by the gate.
    pub inspected_bytes: u32,
}

impl EncoderCapacity {
    /// Candidate buffer plus conservative fixed codec state.
    pub fn algorithm_temporary_bytes(self) -> usize {
        self.candidate_buffer_bytes
            .saturating_add(self.fixed_state_upper_bound_bytes)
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
    /// A measurement-only mode cannot honor its bounded scratch contract.
    #[error("RLE ablation scratch would exceed one block plus 64 KiB")]
    AblationScratchLimit,
    /// An RLE packet requires more encoded bytes than remain.
    #[error("truncated RLE packet at encoded offset {offset}: need {needed}, have {remaining}")]
    RleTruncated {
        /// Packet control-byte offset.
        offset: usize,
        /// Payload bytes required after the control byte.
        needed: usize,
        /// Payload bytes actually remaining.
        remaining: usize,
    },
    /// An RLE packet would expand beyond its declared raw length.
    #[error("RLE output overrun: declared {expected} bytes, attempted {attempted}")]
    RleOutputOverrun {
        /// Declared raw frame length.
        expected: u32,
        /// Output length after the rejected packet.
        attempted: u64,
    },
    /// RLE payload ended before producing its declared raw length.
    #[error("RLE output length mismatch: declared {expected} bytes, produced {actual}")]
    RleOutputLength {
        /// Declared raw frame length.
        expected: u32,
        /// Bytes actually produced.
        actual: u32,
    },
    /// LZ mode was configured with a block larger than its 1 MiB bound.
    #[error("LZ mode supports block sizes 1..={MAX_LZ_RAW_LEN} bytes, got {0}")]
    LzBlockSize(u32),
    /// The LZ encoder reported a broken internal invariant or configuration.
    #[error("LZ encoder failed an internal check: {0}")]
    LzEncoderFault(String),
    /// An LZ frame payload violated the strict block grammar.
    #[error("malformed LZ frame: {0}")]
    LzMalformed(String),
    /// The LZ encoder ran out of its fixed comparison budget on a block.
    #[error("LZ encoder exhausted its comparison budget")]
    LzFuelExhausted,
    /// Allocated LZ backing storage exceeded its frozen bound.
    #[error("LZ backing storage of {actual} bytes exceeds its {limit}-byte bound")]
    LzCapacityExceeded {
        /// Bytes actually allocated.
        actual: usize,
        /// Bound the allocation had to respect.
        limit: usize,
    },
}

/// Return the exact dynamic-buffer capacity plan for an encoder configuration.
///
/// # Errors
///
/// Returns an error for an invalid block size or when a measurement-only
/// unselected mode cannot remain below its additional 64 KiB allowance.
pub fn encoder_capacity(options: EncodeOptions) -> Result<EncoderCapacity, CoreError> {
    if options.block_size == 0 || options.block_size > piper_format::MAX_BLOCK_SIZE {
        return Err(FormatError::InvalidBlockSize(options.block_size).into());
    }
    // Checked here so an oversized LZ request fails before the header is
    // written or any block, candidate or table storage exists.
    if options.mode == EncodeMode::SelectiveLz && options.block_size > MAX_LZ_RAW_LEN {
        return Err(CoreError::LzBlockSize(options.block_size));
    }
    let input_buffer_bytes = options.block_size as usize;
    let candidate_buffer_bytes = match options.mode {
        EncodeMode::Stored | EncodeMode::ScoutOnly | EncodeMode::PacketSavingsOnly => 0,
        EncodeMode::UniformOnly => 1,
        EncodeMode::SelectiveRle
        | EncodeMode::ScoutRle
        | EncodeMode::PacketSavingsRle
        | EncodeMode::SelectiveLz => input_buffer_bytes,
        EncodeMode::PacketOnly | EncodeMode::RleUnselected => {
            let packet_overhead = input_buffer_bytes.div_ceil(RLE_LITERAL_MAX);
            input_buffer_bytes
                .checked_add(packet_overhead)
                .ok_or(CoreError::AblationScratchLimit)?
        }
    };
    let fixed_state_upper_bound_bytes = if options.mode == EncodeMode::SelectiveLz {
        LZ_FIXED_STATE_BYTES
    } else {
        RLE_FIXED_STATE_UPPER_BOUND
    };
    let capacity = EncoderCapacity {
        input_buffer_bytes,
        candidate_buffer_bytes,
        fixed_state_upper_bound_bytes,
    };
    if matches!(
        options.mode,
        EncodeMode::PacketOnly | EncodeMode::RleUnselected
    ) && capacity.algorithm_temporary_bytes()
        >= input_buffer_bytes.saturating_add(RLE_ABLATION_HEADROOM)
    {
        return Err(CoreError::AblationScratchLimit);
    }
    Ok(capacity)
}

fn block_encode_mode(options: EncodeOptions) -> EncodeMode {
    if options.block_size == DEFAULT_BLOCK_SIZE {
        return options.mode;
    }
    match options.mode {
        EncodeMode::PacketSavingsOnly => EncodeMode::Stored,
        EncodeMode::PacketSavingsRle => EncodeMode::SelectiveRle,
        mode => mode,
    }
}

/// Encode bytes from `input` into an experimental Piper stream.
///
/// Encoder memory is bounded by the capacity plan: one input block, up to one
/// candidate block for selected modes, and fixed framing/selection state.
///
/// # Errors
///
/// Returns an error for invalid options, input/output I/O failures, container
/// write failures, or a stream-size counter overflow.
pub fn compress<R: Read, W: Write>(
    input: R,
    output: W,
    options: EncodeOptions,
) -> Result<StreamStats, CoreError> {
    compress_with_lz_config(input, output, options, &lz::EncodeConfig::primary())
}

/// Fixed search depths for complete-container LZ comparisons.
#[cfg(feature = "benchmark-ablation")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzSearch {
    /// Search up to sixteen candidates at each position.
    Primary16,
    /// Inspect only the first candidate at each position.
    Ablation1,
}

#[cfg(feature = "benchmark-ablation")]
impl LzSearch {
    fn config(self) -> lz::EncodeConfig {
        match self {
            Self::Primary16 => lz::EncodeConfig::primary(),
            Self::Ablation1 => lz::EncodeConfig::ablation_p1(),
        }
    }
}

/// Encode a complete selective-LZ stream with a fixed search depth.
///
/// # Errors
///
/// Returns the same configuration, I/O and framing errors as [`compress`].
#[cfg(feature = "benchmark-ablation")]
pub fn compress_lz_benchmark<R: Read, W: Write>(
    input: R,
    output: W,
    block_size: u32,
    search: LzSearch,
) -> Result<StreamStats, CoreError> {
    let options = EncodeOptions {
        block_size,
        mode: EncodeMode::SelectiveLz,
    };
    compress_with_lz_config(input, output, options, &search.config())
}

fn compress_with_lz_config<R: Read, W: Write>(
    mut input: R,
    output: W,
    options: EncodeOptions,
    config: &lz::EncodeConfig,
) -> Result<StreamStats, CoreError> {
    let capacity = encoder_capacity(options)?;
    let block_mode = block_encode_mode(options);
    let lz_mode = block_mode == EncodeMode::SelectiveLz;
    let mut container = ContainerWriter::new(output, options.block_size)?;
    let mut buffer = vec![0_u8; capacity.input_buffer_bytes];
    // The LZ encoder reserves its candidate at each block's exact length, so
    // preallocating one here would hold two candidate blocks at once.
    let mut candidate = if lz_mode {
        Vec::new()
    } else {
        vec![0_u8; capacity.candidate_buffer_bytes]
    };
    let mut lz_encoder = lz::Encoder::new();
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
        if lz_mode {
            write_lz_block(
                &mut container,
                &mut LzBlockEncoder {
                    encoder: &mut lz_encoder,
                    config,
                },
                &mut candidate,
                &buffer[..read],
                raw_len,
                buffer.capacity(),
                capacity,
            )?;
        } else {
            match encode_block(&buffer[..read], block_mode, &mut candidate) {
                BlockEncoding::Stored => {
                    container.write_data(CodecId::Stored, raw_len, &buffer[..read])?;
                    trace!(
                        block = blocks.saturating_add(1),
                        bytes = read,
                        "encoded stored block"
                    );
                }
                BlockEncoding::Rle(encoded_len) => {
                    container.write_data(CodecId::Rle, raw_len, &candidate[..encoded_len])?;
                    trace!(
                        block = blocks.saturating_add(1),
                        raw_bytes = read,
                        encoded_bytes = encoded_len,
                        "encoded RLE block"
                    );
                }
            }
        }
        blocks = blocks.checked_add(1).ok_or(CoreError::SizeOverflow)?;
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
                    CodecId::Stored => {
                        output.write_all(&payload).map_err(FormatError::Io)?;
                        hasher.update(&payload);
                    }
                    CodecId::Rle => {
                        decode_rle(&payload, raw_len, &mut output, &mut hasher)?;
                    }
                    CodecId::Lz => {
                        decode_lz_frame(
                            &payload,
                            payload.capacity(),
                            raw_len,
                            &mut output,
                            &mut hasher,
                        )?;
                    }
                }
                original_size = next_size;
                blocks = blocks.checked_add(1).ok_or(CoreError::SizeOverflow)?;
                trace!(block = blocks, bytes = raw_len, ?codec, "decoded block");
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockEncoding {
    Stored,
    Rle(usize),
}

/// Inspect a fixed set of deterministic, stratified anchors for nearby runs.
///
/// The schedule and thresholds are fixed; changing them changes which blocks
/// are admitted. A non-empty block makes at most [`SCOUT_RLE_MAX_INSPECTIONS`]
/// byte reads and uses fixed-size state.
pub fn scout_rle(data: &[u8]) -> ScoutDecision {
    if data.is_empty() {
        return ScoutDecision {
            accepted: false,
            qualifying_anchors: 0,
            inspected_bytes: 0,
        };
    }

    let (anchors, anchor_count) = scout_anchor_positions(data.len());
    let mut qualifying_anchors = 0_usize;
    let mut inspected_bytes = 0_usize;
    for &anchor in &anchors[..anchor_count] {
        let value = data[anchor];
        inspected_bytes += 1;
        let mut observed_run = 1_usize;

        for distance in 1..=SCOUT_RLE_RADIUS {
            let Some(position) = anchor.checked_sub(distance) else {
                break;
            };
            inspected_bytes += 1;
            if data[position] != value {
                break;
            }
            observed_run += 1;
        }
        for distance in 1..=SCOUT_RLE_RADIUS {
            let Some(position) = anchor.checked_add(distance) else {
                break;
            };
            if position >= data.len() {
                break;
            }
            inspected_bytes += 1;
            if data[position] != value {
                break;
            }
            observed_run += 1;
        }
        if observed_run >= SCOUT_RLE_MIN_OBSERVED_RUN {
            qualifying_anchors += 1;
        }
    }

    debug_assert!(inspected_bytes <= anchor_count * (2 * SCOUT_RLE_RADIUS + 1));
    ScoutDecision {
        accepted: qualifying_anchors >= SCOUT_RLE_REQUIRED_HITS,
        qualifying_anchors: u32::try_from(qualifying_anchors).unwrap_or(u32::MAX),
        inspected_bytes: u32::try_from(inspected_bytes).unwrap_or(u32::MAX),
    }
}

fn scout_anchor_positions(length: usize) -> ([usize; SCOUT_RLE_ANCHORS], usize) {
    let anchor_count = SCOUT_RLE_ANCHORS.min(length);
    let mut anchors = [0_usize; SCOUT_RLE_ANCHORS];
    let mut state = SCOUT_RLE_SEED ^ length as u64 ^ anchor_count as u64;
    let quotient = length / anchor_count;
    let remainder = length % anchor_count;

    for (index, anchor) in anchors[..anchor_count].iter_mut().enumerate() {
        let start = index * quotient + index * remainder / anchor_count;
        let next_index = index + 1;
        let end = next_index * quotient + next_index * remainder / anchor_count;
        let width = end - start;
        let width_u64 = u64::try_from(width).unwrap_or(u64::MAX);
        let offset = usize::try_from(splitmix64_next(&mut state) % width_u64).unwrap_or(0);
        *anchor = start + offset;
    }
    (anchors, anchor_count)
}

fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut value = *state;
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn packet_savings_window_offsets(length: usize) -> Option<[usize; PACKET_SAVINGS_STRATA]> {
    if length != DEFAULT_BLOCK_SIZE as usize {
        return None;
    }

    let mut offsets = [0_usize; PACKET_SAVINGS_STRATA];
    let mut state = PACKET_SAVINGS_SEED
        ^ length as u64
        ^ ((PACKET_SAVINGS_STRATA as u64) << 32)
        ^ PACKET_SAVINGS_WINDOW_BYTES as u64;
    for (index, offset) in offsets.iter_mut().enumerate() {
        let low = index * length / PACKET_SAVINGS_STRATA;
        let high = (index + 1) * length / PACKET_SAVINGS_STRATA;
        let choices = high.checked_sub(low + PACKET_SAVINGS_WINDOW_BYTES)? + 1;
        let choices_u64 = u64::try_from(choices).ok()?;
        let selected = usize::try_from(splitmix64_next(&mut state) % choices_u64).ok()?;
        *offset = low.checked_add(selected)?;
    }
    Some(offsets)
}

fn literal_packet_size(length: usize) -> Option<usize> {
    if length == 0 {
        Some(0)
    } else {
        length.checked_add(length.div_ceil(RLE_LITERAL_MAX))
    }
}

fn packet_payload_size(data: &[u8]) -> Option<usize> {
    let mut cursor = 0_usize;
    let mut literal_start = 0_usize;
    let mut written = 0_usize;

    while cursor < data.len() {
        let mut run_len = 1_usize;
        while cursor + run_len < data.len() && data[cursor + run_len] == data[cursor] {
            run_len += 1;
        }
        if run_len < RLE_RUN_MIN {
            cursor += run_len;
            continue;
        }

        written = written.checked_add(literal_packet_size(cursor - literal_start)?)?;
        let run_end = cursor.checked_add(run_len)?;
        let mut remaining = run_len;
        while remaining >= 2 {
            let chunk = remaining.min(RLE_RUN_MAX);
            written = written.checked_add(2)?;
            cursor = cursor.checked_add(chunk)?;
            remaining -= chunk;
        }
        literal_start = if remaining == 1 {
            run_end.checked_sub(1)?
        } else {
            run_end
        };
        cursor = run_end;
    }

    written.checked_add(literal_packet_size(data.len() - literal_start)?)
}

/// Estimate exact local packet savings at one deterministic window per stratum.
///
/// Only a default-size block is evaluated. Every other length bypasses this
/// admission gate and reaches the existing exact selector.
pub fn packet_savings_gate(data: &[u8]) -> PacketSavingsDecision {
    let Some(offsets) = packet_savings_window_offsets(data.len()) else {
        return PacketSavingsDecision {
            accepted: true,
            evaluated: false,
            signed_savings: 0,
            inspected_bytes: 0,
        };
    };

    let mut signed_savings = 0_i32;
    for offset in offsets {
        let window = &data[offset..offset + PACKET_SAVINGS_WINDOW_BYTES];
        let Some(packet_size) = packet_payload_size(window) else {
            return PacketSavingsDecision {
                accepted: false,
                evaluated: true,
                signed_savings: i32::MIN,
                inspected_bytes: 0,
            };
        };
        let packet_size = i32::try_from(packet_size).unwrap_or(i32::MAX);
        let window_bytes = i32::try_from(PACKET_SAVINGS_WINDOW_BYTES).unwrap_or(i32::MAX);
        let local_savings = window_bytes - packet_size;
        debug_assert!((-1..=window_bytes - 2).contains(&local_savings));
        signed_savings += local_savings;
    }

    PacketSavingsDecision {
        accepted: signed_savings >= 1,
        evaluated: true,
        signed_savings,
        inspected_bytes: u32::try_from(PACKET_SAVINGS_MAX_INSPECTIONS).unwrap_or(u32::MAX),
    }
}

fn encode_block(data: &[u8], mode: EncodeMode, candidate: &mut [u8]) -> BlockEncoding {
    if mode == EncodeMode::Stored {
        return BlockEncoding::Stored;
    }
    if mode == EncodeMode::ScoutOnly {
        let _ = scout_rle(data);
        return BlockEncoding::Stored;
    }
    if mode == EncodeMode::PacketSavingsOnly {
        let _ = packet_savings_gate(data);
        return BlockEncoding::Stored;
    }
    if mode == EncodeMode::ScoutRle && !scout_rle(data).accepted {
        return BlockEncoding::Stored;
    }

    let uniform = data.len() >= 2 && data[1..].iter().all(|&byte| byte == data[0]);
    if uniform && mode != EncodeMode::PacketOnly {
        candidate[0] = data[0];
        return BlockEncoding::Rle(1);
    }
    if mode == EncodeMode::UniformOnly {
        return BlockEncoding::Stored;
    }
    if mode == EncodeMode::PacketSavingsRle && !packet_savings_gate(data).accepted {
        return BlockEncoding::Stored;
    }

    let selected = matches!(
        mode,
        EncodeMode::SelectiveRle | EncodeMode::ScoutRle | EncodeMode::PacketSavingsRle
    );
    let limit = if selected {
        data.len().saturating_sub(1)
    } else {
        candidate.len()
    };
    match encode_packets(data, candidate, limit) {
        Some(encoded_len) => BlockEncoding::Rle(encoded_len),
        None => BlockEncoding::Stored,
    }
}

fn encode_packets(data: &[u8], output: &mut [u8], limit: usize) -> Option<usize> {
    let mut written = 0_usize;
    let mut cursor = 0_usize;
    let mut literal_start = 0_usize;

    while cursor < data.len() {
        let mut run_len = 1_usize;
        while cursor + run_len < data.len() && data[cursor + run_len] == data[cursor] {
            run_len += 1;
        }

        if run_len < RLE_RUN_MIN {
            cursor += run_len;
            continue;
        }

        write_literals(&data[literal_start..cursor], output, &mut written, limit)?;
        let run_end = cursor + run_len;
        let mut remaining = run_len;
        while remaining >= 2 {
            let chunk = remaining.min(RLE_RUN_MAX);
            write_run(data[cursor], chunk, output, &mut written, limit)?;
            cursor += chunk;
            remaining -= chunk;
        }
        literal_start = if remaining == 1 { run_end - 1 } else { run_end };
        cursor = run_end;
    }

    write_literals(&data[literal_start..], output, &mut written, limit)?;
    Some(written)
}

fn write_literals(
    mut data: &[u8],
    output: &mut [u8],
    written: &mut usize,
    limit: usize,
) -> Option<()> {
    while !data.is_empty() {
        let literal_len = data.len().min(RLE_LITERAL_MAX);
        let end = (*written).checked_add(literal_len + 1)?;
        if end > limit || end > output.len() {
            return None;
        }
        output[*written] = u8::try_from(literal_len - 1).ok()?;
        output[*written + 1..end].copy_from_slice(&data[..literal_len]);
        *written = end;
        data = &data[literal_len..];
    }
    Some(())
}

fn write_run(
    byte: u8,
    run_len: usize,
    output: &mut [u8],
    written: &mut usize,
    limit: usize,
) -> Option<()> {
    let end = (*written).checked_add(2)?;
    if end > limit || end > output.len() {
        return None;
    }
    let encoded_len = u8::try_from(run_len - 2).ok()?;
    output[*written] = 0x80 | encoded_len;
    output[*written + 1] = byte;
    *written = end;
    Some(())
}

fn decode_rle<W: Write>(
    payload: &[u8],
    raw_len: u32,
    output: &mut W,
    hasher: &mut Sha256,
) -> Result<(), CoreError> {
    if payload.len() == 1 && raw_len >= 2 {
        let repeated = [payload[0]; RLE_RUN_MAX];
        let mut remaining = raw_len as usize;
        while remaining > 0 {
            let chunk = remaining.min(repeated.len());
            write_and_hash(output, hasher, &repeated[..chunk])?;
            remaining -= chunk;
        }
        return Ok(());
    }

    let expected = raw_len as usize;
    let mut encoded_offset = 0_usize;
    let mut produced = 0_usize;
    while encoded_offset < payload.len() {
        let packet_offset = encoded_offset;
        let control = payload[encoded_offset];
        encoded_offset += 1;
        if control <= 0x7f {
            let literal_len = usize::from(control) + 1;
            let remaining = payload.len() - encoded_offset;
            if remaining < literal_len {
                return Err(CoreError::RleTruncated {
                    offset: packet_offset,
                    needed: literal_len,
                    remaining,
                });
            }
            let next = produced.saturating_add(literal_len);
            if next > expected {
                return Err(CoreError::RleOutputOverrun {
                    expected: raw_len,
                    attempted: next as u64,
                });
            }
            write_and_hash(
                output,
                hasher,
                &payload[encoded_offset..encoded_offset + literal_len],
            )?;
            encoded_offset += literal_len;
            produced = next;
        } else {
            let remaining = payload.len() - encoded_offset;
            if remaining < 1 {
                return Err(CoreError::RleTruncated {
                    offset: packet_offset,
                    needed: 1,
                    remaining,
                });
            }
            let run_len = usize::from(control & 0x7f) + 2;
            let next = produced.saturating_add(run_len);
            if next > expected {
                return Err(CoreError::RleOutputOverrun {
                    expected: raw_len,
                    attempted: next as u64,
                });
            }
            let repeated = [payload[encoded_offset]; RLE_RUN_MAX];
            write_and_hash(output, hasher, &repeated[..run_len])?;
            encoded_offset += 1;
            produced = next;
        }
    }
    if produced != expected {
        return Err(CoreError::RleOutputLength {
            expected: raw_len,
            actual: u32::try_from(produced).unwrap_or(u32::MAX),
        });
    }
    Ok(())
}

struct LzBlockEncoder<'a> {
    encoder: &'a mut lz::Encoder,
    config: &'a lz::EncodeConfig,
}

fn write_lz_block<W: Write>(
    container: &mut ContainerWriter<W>,
    search: &mut LzBlockEncoder<'_>,
    candidate: &mut Vec<u8>,
    block: &[u8],
    raw_len: u32,
    input_capacity: usize,
    capacity: EncoderCapacity,
) -> Result<(), CoreError> {
    let report = search
        .encoder
        .encode(block, search.config, candidate)
        .map_err(|error| CoreError::LzEncoderFault(format!("{error:?}")))?;
    #[cfg(feature = "benchmark-ablation")]
    trace!(
        target: "piper_core::lz_work",
        comparisons = report.counters.comparisons,
        chain_visits = report.counters.chain_visits,
        searches = report.counters.searches,
        reset_writes = report.counters.reset_writes,
    );
    // Each part is held to its own plan entry, so headroom in one cannot hide an
    // overrun in another. A short read still holds the full input buffer, so its
    // capacity is charged rather than the block length.
    let fixed_state = report.capacities.head_bytes
        + report.capacities.chain_bytes
        + report.capacities.fixed_allowance;
    #[cfg(test)]
    lz_observe::record_encoder(input_capacity, candidate.capacity(), fixed_state);
    check_lz_capacity(input_capacity, capacity.input_buffer_bytes)?;
    check_lz_capacity(candidate.capacity(), capacity.candidate_buffer_bytes)?;
    check_lz_capacity(fixed_state, capacity.fixed_state_upper_bound_bytes)?;
    if lz_frame_codec(report.outcome)? == CodecId::Lz {
        container.write_data(CodecId::Lz, raw_len, &candidate[..report.payload_len])?;
        trace!(
            raw_bytes = block.len(),
            encoded_bytes = report.payload_len,
            "encoded LZ block"
        );
    } else {
        container.write_data(CodecId::Stored, raw_len, block)?;
        trace!(bytes = block.len(), outcome = ?report.outcome, "stored LZ-mode block");
    }
    Ok(())
}

// Empty, tiny, candidate-full and non-shrinking blocks are ordinary Stored
// fallbacks. Running out of comparison fuel is not: it would hide a broken
// work bound behind a valid-looking frame, so it fails the stream instead.
fn lz_frame_codec(outcome: lz::Outcome) -> Result<CodecId, CoreError> {
    match outcome {
        lz::Outcome::Lz => Ok(CodecId::Lz),
        lz::Outcome::Stored(lz::StoredReason::FuelExhausted) => Err(CoreError::LzFuelExhausted),
        lz::Outcome::Stored(_) => Ok(CodecId::Stored),
    }
}

fn check_lz_capacity(actual: usize, limit: usize) -> Result<(), CoreError> {
    if actual > limit {
        return Err(CoreError::LzCapacityExceeded { actual, limit });
    }
    Ok(())
}

// Decodes the whole frame before emitting it, so a malformed frame writes
// nothing. The output buffer is dropped on return, before the reader allocates
// the next payload, so it never stacks onto a later Stored or RLE frame.
fn decode_lz_frame<W: Write>(
    payload: &[u8],
    payload_capacity: usize,
    raw_len: u32,
    output: &mut W,
    hasher: &mut Sha256,
) -> Result<(), CoreError> {
    let raw_len = raw_len as usize;
    check_lz_capacity(payload_capacity, lz::MAX_PAYLOAD)?;
    let mut decoded = LzFrameOutput::new(raw_len);
    check_lz_capacity(decoded.bytes.capacity(), raw_len)?;
    check_lz_capacity(
        payload_capacity + decoded.bytes.capacity() + lz::FIXED_ALLOWANCE,
        lz::DECODER_BUDGET,
    )?;
    lz::decode_block(payload, raw_len, &mut decoded.bytes)
        .map_err(|error| CoreError::LzMalformed(format!("{error:?}")))?;
    write_and_hash(output, hasher, &decoded.bytes)
}

// One frame's decoded bytes. Fields drop in declaration order, so in test
// builds the witness runs only after the buffer itself has been freed.
struct LzFrameOutput {
    bytes: Vec<u8>,
    #[cfg(test)]
    _witness: lz_observe::OutputWitness,
}

impl LzFrameOutput {
    fn new(raw_len: usize) -> Self {
        let bytes = vec![0_u8; raw_len];
        Self {
            #[cfg(test)]
            _witness: lz_observe::OutputWitness::new(bytes.capacity()),
            bytes,
        }
    }
}

// Test-only record of LZ backing storage, kept per thread so parallel tests do
// not see each other's buffers.
#[cfg(test)]
mod lz_observe {
    use std::cell::{Cell, RefCell};

    thread_local! {
        static LIVE_OUTPUT: Cell<usize> = const { Cell::new(0) };
        static OUTPUT_CAPACITIES: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
        static ENCODER_BACKING: RefCell<Vec<(usize, usize, usize)>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) struct OutputWitness(usize);

    impl OutputWitness {
        pub(crate) fn new(capacity: usize) -> Self {
            LIVE_OUTPUT.with(|live| live.set(live.get() + capacity));
            OUTPUT_CAPACITIES.with(|seen| seen.borrow_mut().push(capacity));
            Self(capacity)
        }
    }

    impl Drop for OutputWitness {
        fn drop(&mut self) {
            LIVE_OUTPUT.with(|live| live.set(live.get() - self.0));
        }
    }

    pub(crate) fn record_encoder(input: usize, candidate: usize, fixed_state: usize) {
        ENCODER_BACKING.with(|seen| seen.borrow_mut().push((input, candidate, fixed_state)));
    }

    pub(crate) fn live_output() -> usize {
        LIVE_OUTPUT.with(Cell::get)
    }

    pub(crate) fn take() -> (Vec<usize>, Vec<(usize, usize, usize)>) {
        (
            OUTPUT_CAPACITIES.with(RefCell::take),
            ENCODER_BACKING.with(RefCell::take),
        )
    }
}

fn write_and_hash<W: Write>(
    output: &mut W,
    hasher: &mut Sha256,
    bytes: &[u8],
) -> Result<(), CoreError> {
    output.write_all(bytes).map_err(FormatError::Io)?;
    hasher.update(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[cfg(feature = "benchmark-ablation")]
    #[test]
    fn fixed_searches_have_no_test_overrides() {
        for (search, probes) in [(LzSearch::Primary16, 16), (LzSearch::Ablation1, 1)] {
            let config = search.config();
            assert_eq!(config.probes, probes);
            assert!(!config.is_test_injected());
        }
    }

    fn round_trip(data: &[u8], block_size: u32) -> (Vec<u8>, StreamStats, StreamStats) {
        let mut encoded = Vec::new();
        let encode_stats = compress(
            Cursor::new(data),
            &mut encoded,
            EncodeOptions {
                block_size,
                ..EncodeOptions::default()
            },
        )
        .unwrap();
        let mut decoded = Vec::new();
        let decode_stats =
            decompress(Cursor::new(encoded), &mut decoded, DecodeOptions::default()).unwrap();
        (decoded, encode_stats, decode_stats)
    }

    fn encode_bytes(data: &[u8], block_size: u32, mode: EncodeMode) -> Vec<u8> {
        let mut encoded = Vec::new();
        compress(
            Cursor::new(data),
            &mut encoded,
            EncodeOptions { block_size, mode },
        )
        .unwrap();
        encoded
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
            EncodeOptions {
                block_size: 64,
                ..EncodeOptions::default()
            },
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
            EncodeOptions {
                block_size: 16,
                ..EncodeOptions::default()
            },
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

    #[test]
    fn selected_stream_uses_uniform_and_stored_frames() {
        let data = [b'A', b'A', b'A', b'A', 0, 1, 0, 1];
        let encoded = encode_bytes(&data, 4, EncodeMode::SelectiveRle);
        let mut reader = ContainerReader::new(Cursor::new(&encoded)).unwrap();
        assert_eq!(
            reader.next_record().unwrap(),
            Record::Data {
                codec: CodecId::Rle,
                raw_len: 4,
                payload: vec![b'A'],
            }
        );
        assert_eq!(
            reader.next_record().unwrap(),
            Record::Data {
                codec: CodecId::Stored,
                raw_len: 4,
                payload: vec![0, 1, 0, 1],
            }
        );

        let mut decoded = Vec::new();
        decompress(Cursor::new(encoded), &mut decoded, DecodeOptions::default()).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn selected_payload_never_expands_exhaustive_binary_inputs() {
        for mode in [
            EncodeMode::SelectiveRle,
            EncodeMode::ScoutRle,
            EncodeMode::PacketSavingsRle,
        ] {
            for len in 1..=12_usize {
                for bits in 0..(1_usize << len) {
                    let data = (0..len)
                        .map(|index| u8::from(bits & (1 << index) != 0))
                        .collect::<Vec<_>>();
                    let mut candidate = vec![0_u8; len];
                    match encode_block(&data, mode, &mut candidate) {
                        BlockEncoding::Stored => {}
                        BlockEncoding::Rle(encoded_len) => assert!(encoded_len < data.len()),
                    }
                }
            }
        }
    }

    #[test]
    fn no_output_packet_cost_matches_the_emitter() {
        fn emitted_size(data: &[u8]) -> usize {
            let mut output = vec![0_u8; data.len() + data.len().div_ceil(RLE_LITERAL_MAX)];
            let limit = output.len();
            encode_packets(data, &mut output, limit).unwrap()
        }

        for len in 1..=12_usize {
            for bits in 0..(1_usize << len) {
                let data = (0..len)
                    .map(|index| u8::from(bits & (1 << index) != 0))
                    .collect::<Vec<_>>();
                assert_eq!(packet_payload_size(&data), Some(emitted_size(&data)));
            }
        }
        for literal_len in [0_usize, 1, 127, 128, 129] {
            for run_len in [2_usize, 3, 128, 129, 130, 131, 257, 258, 259] {
                let mut data = (0..literal_len)
                    .map(|index| u8::try_from(index & 1).unwrap() + 1)
                    .collect::<Vec<_>>();
                data.extend(std::iter::repeat_n(b'A', run_len));
                data.extend_from_slice(b"yz");
                assert_eq!(packet_payload_size(&data), Some(emitted_size(&data)));
            }
        }
    }

    #[test]
    fn packet_savings_schedule_matches_the_frozen_model() {
        let offsets = packet_savings_window_offsets(DEFAULT_BLOCK_SIZE as usize).unwrap();
        assert_eq!(
            offsets,
            [
                6_585, 24_873, 33_620, 63_747, 77_468, 83_897, 105_377, 119_422, 140_083, 157_808,
                171_626, 181_520, 205_185, 218_614, 230_785, 261_799, 267_236, 289_620, 307_904,
                326_678, 331_046, 346_862, 364_931, 391_004, 395_268, 421_954, 432_920, 450_629,
                466_198, 491_062, 504_431, 509_266, 524_410, 550_871, 572_620, 573_503, 598_921,
                614_683, 634_670, 645_628, 665_268, 681_635, 695_453, 709_898, 730_876, 750_903,
                764_728, 773_383, 796_113, 817_500, 834_212, 841_816, 852_196, 869_285, 894_570,
                912_702, 919_070, 937_809, 960_556, 971_813, 983_504, 1_011_498, 1_029_930,
                1_048_089,
            ]
        );
        for (index, offset) in offsets.into_iter().enumerate() {
            let low = index * DEFAULT_BLOCK_SIZE as usize / PACKET_SAVINGS_STRATA;
            let high = (index + 1) * DEFAULT_BLOCK_SIZE as usize / PACKET_SAVINGS_STRATA;
            assert!(offset >= low);
            assert!(offset + PACKET_SAVINGS_WINDOW_BYTES <= high);
        }
    }

    #[test]
    fn packet_savings_gate_is_bounded_and_bypasses_other_lengths() {
        const { assert!(PACKET_SAVINGS_FIXED_STATE_UPPER_BOUND <= 1024) };
        assert_eq!(
            block_encode_mode(EncodeOptions {
                block_size: DEFAULT_BLOCK_SIZE * 2,
                mode: EncodeMode::PacketSavingsRle,
            }),
            EncodeMode::SelectiveRle
        );
        assert_eq!(
            block_encode_mode(EncodeOptions {
                block_size: DEFAULT_BLOCK_SIZE * 2,
                mode: EncodeMode::PacketSavingsOnly,
            }),
            EncodeMode::Stored
        );
        let nondefault = [vec![b'A'; 4095], vec![b'B']].concat();
        assert_eq!(
            encode_bytes(&nondefault, 4096, EncodeMode::PacketSavingsRle),
            encode_bytes(&nondefault, 4096, EncodeMode::SelectiveRle)
        );
        assert_eq!(
            encode_bytes(&nondefault, 4096, EncodeMode::PacketSavingsOnly),
            encode_bytes(&nondefault, 4096, EncodeMode::Stored)
        );
        for len in [0_usize, 1, 2, 3, 63, 64, 127, 128, 129, (1 << 20) - 1] {
            let data = vec![0x5a; len];
            assert_eq!(
                packet_savings_gate(&data),
                PacketSavingsDecision {
                    accepted: true,
                    evaluated: false,
                    signed_savings: 0,
                    inspected_bytes: 0,
                }
            );
        }

        let alternating = (0..DEFAULT_BLOCK_SIZE as usize)
            .map(|index| u8::try_from(index & 1).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            packet_savings_gate(&alternating),
            PacketSavingsDecision {
                accepted: false,
                evaluated: true,
                signed_savings: -64,
                inspected_bytes: u32::try_from(PACKET_SAVINGS_MAX_INSPECTIONS).unwrap(),
            }
        );
    }

    #[test]
    fn rejected_packet_savings_gate_does_not_write_a_candidate() {
        let data = (0..DEFAULT_BLOCK_SIZE as usize)
            .map(|index| u8::try_from(index & 1).unwrap())
            .collect::<Vec<_>>();
        let mut candidate = vec![0xa5; data.len()];
        assert_eq!(
            encode_block(&data, EncodeMode::PacketSavingsRle, &mut candidate),
            BlockEncoding::Stored
        );
        assert!(candidate.iter().all(|&byte| byte == 0xa5));
    }

    #[test]
    fn accepted_packet_savings_gate_preserves_exact_selector_bytes() {
        let offsets = packet_savings_window_offsets(DEFAULT_BLOCK_SIZE as usize).unwrap();
        let mut data = (0..DEFAULT_BLOCK_SIZE as usize)
            .map(|index| u8::try_from(index & 1).unwrap() + 1)
            .collect::<Vec<_>>();
        for offset in offsets {
            data[offset..offset + PACKET_SAVINGS_WINDOW_BYTES].fill(0);
        }
        let decision = packet_savings_gate(&data);
        assert!(decision.accepted);
        assert_eq!(
            usize::try_from(decision.inspected_bytes).unwrap(),
            PACKET_SAVINGS_MAX_INSPECTIONS
        );

        let selected = encode_bytes(&data, DEFAULT_BLOCK_SIZE, EncodeMode::SelectiveRle);
        let gated = encode_bytes(&data, DEFAULT_BLOCK_SIZE, EncodeMode::PacketSavingsRle);
        assert_eq!(gated, selected);

        let uniform = vec![0x5a; DEFAULT_BLOCK_SIZE as usize];
        let selected = encode_bytes(&uniform, DEFAULT_BLOCK_SIZE, EncodeMode::SelectiveRle);
        let gated = encode_bytes(&uniform, DEFAULT_BLOCK_SIZE, EncodeMode::PacketSavingsRle);
        assert_eq!(gated, selected);
    }

    #[test]
    fn schedule_aware_savings_between_windows_remain_a_known_miss() {
        let length = DEFAULT_BLOCK_SIZE as usize;
        let offsets = packet_savings_window_offsets(length).unwrap();
        let mut data = (0..length)
            .map(|index| u8::try_from(index & 1).unwrap() + 1)
            .collect::<Vec<_>>();
        for (stratum, sampled) in offsets.into_iter().enumerate() {
            let low = stratum * length / PACKET_SAVINGS_STRATA;
            let high = (stratum + 1) * length / PACKET_SAVINGS_STRATA;
            let zero_length = (high - low) / 4;
            let left_space = sampled - low;
            let right_start = sampled + PACKET_SAVINGS_WINDOW_BYTES;
            let right_space = high - right_start;
            let zero_start = if left_space >= right_space {
                low
            } else {
                high - zero_length
            };
            assert!(
                zero_start + zero_length <= sampled
                    || zero_start >= sampled + PACKET_SAVINGS_WINDOW_BYTES
            );
            data[zero_start..zero_start + zero_length].fill(0);
        }

        assert!(packet_payload_size(&data).unwrap() < data.len());
        assert_eq!(packet_savings_gate(&data).signed_savings, -64);
        assert!(!packet_savings_gate(&data).accepted);
    }

    #[test]
    fn scout_anchor_schedule_matches_frozen_model() {
        let (anchors, count) = scout_anchor_positions(1 << 20);
        assert_eq!(count, 32);
        assert_eq!(
            &anchors[..count],
            &[
                11_501, 53_959, 94_255, 120_628, 148_345, 177_531, 210_659, 238_475, 293_136,
                298_116, 330_896, 369_078, 424_568, 437_573, 462_085, 498_510, 532_281, 587_096,
                593_070, 640_068, 656_133, 715_558, 727_891, 785_258, 794_261, 819_873, 852_267,
                893_869, 938_209, 978_569, 1_006_348, 1_044_119,
            ]
        );

        let (short, short_count) = scout_anchor_positions(16);
        assert_eq!(short_count, 16);
        assert_eq!(&short[..short_count], &(0..16).collect::<Vec<_>>());
    }

    #[test]
    fn scout_obeys_tail_and_inspection_bounds() {
        assert_eq!(
            scout_rle(&[]),
            ScoutDecision {
                accepted: false,
                qualifying_anchors: 0,
                inspected_bytes: 0,
            }
        );
        assert!(!scout_rle(b"AAA").accepted);
        assert!(scout_rle(b"AAAA").accepted);

        for len in [1_usize, 3, 4, 31, 32, 33, 4096, 1 << 20] {
            let data = vec![b'A'; len];
            let decision = scout_rle(&data);
            let effective_anchors = SCOUT_RLE_ANCHORS.min(len);
            let inspected = usize::try_from(decision.inspected_bytes).unwrap();
            assert!(inspected <= effective_anchors * (2 * SCOUT_RLE_RADIUS + 1));
            assert!(inspected <= SCOUT_RLE_MAX_INSPECTIONS);
        }
    }

    #[test]
    fn scout_rejection_skips_packet_construction() {
        let data = (0..4096)
            .map(|index| u8::try_from(index & 1).unwrap())
            .collect::<Vec<_>>();
        let mut candidate = vec![0xa5; data.len()];
        assert!(!scout_rle(&data).accepted);
        assert_eq!(
            encode_block(&data, EncodeMode::ScoutRle, &mut candidate),
            BlockEncoding::Stored
        );
        assert!(candidate.iter().all(|&byte| byte == 0xa5));
    }

    #[test]
    fn deterministic_scout_can_miss_runs_between_anchors() {
        let len = 4096_usize;
        let (anchors, count) = scout_anchor_positions(len);
        let mut data = (0..len)
            .map(|index| u8::try_from(index & 1).unwrap())
            .collect::<Vec<_>>();
        let start = (0..len - 16)
            .find(|start| {
                (*start..*start + 16).all(|position| {
                    anchors[..count]
                        .iter()
                        .all(|anchor| anchor.abs_diff(position) > SCOUT_RLE_RADIUS)
                })
            })
            .expect("the fixed schedule leaves an unobserved interval");
        data[start..start + 16].fill(0xff);
        assert!(!scout_rle(&data).accepted);
    }

    #[test]
    fn accepted_scout_preserves_exact_selector_bytes() {
        let data = vec![b'A'; 4096];
        let selected = encode_bytes(&data, 4096, EncodeMode::SelectiveRle);
        let scouted = encode_bytes(&data, 4096, EncodeMode::ScoutRle);
        assert_eq!(scouted, selected);
    }

    #[test]
    fn packet_boundaries_round_trip() {
        let mut cases = Vec::new();
        for len in [2_usize, 3, 4, 127, 128, 129, 130, 258, 259, 260] {
            let mut data = vec![b'A'; len];
            data.push(b'B');
            cases.push(data);
        }
        for len in [1_usize, 2, 127, 128, 129, 255, 256, 257] {
            cases.push(
                (0..len)
                    .map(|index| u8::try_from(index & 1).unwrap())
                    .collect(),
            );
        }

        for data in cases {
            let encoded = encode_bytes(
                &data,
                u32::try_from(data.len()).unwrap(),
                EncodeMode::PacketOnly,
            );
            let mut decoded = Vec::new();
            decompress(Cursor::new(encoded), &mut decoded, DecodeOptions::default()).unwrap();
            assert_eq!(
                decoded,
                data,
                "failed packet boundary at {} bytes",
                data.len()
            );
        }
    }

    #[test]
    fn malformed_packets_fail_without_panicking() {
        let cases = [
            (vec![0x02, b'A'], 3, "truncated literal", "truncated"),
            (vec![0x00, b'A', 0x80], 3, "truncated run", "truncated"),
            (vec![0x82, b'A'], 3, "output overrun", "overrun"),
            (vec![0x81, b'A'], 4, "output underrun", "underrun"),
            (
                vec![0x80, b'A', 0x00, b'B'],
                2,
                "trailing packet",
                "overrun",
            ),
        ];

        for (payload, raw_len, label, expected) in cases {
            let mut output = Vec::new();
            let error = decode_rle(&payload, raw_len, &mut output, &mut Sha256::new()).unwrap_err();
            let matches = match expected {
                "truncated" => matches!(error, CoreError::RleTruncated { .. }),
                "overrun" => matches!(error, CoreError::RleOutputOverrun { .. }),
                "underrun" => matches!(error, CoreError::RleOutputLength { .. }),
                _ => false,
            };
            assert!(matches, "unexpected {label} error: {error}");
        }
    }

    #[test]
    fn exact_packet_exhaustion_succeeds() {
        let payload = [0x01, b'A', b'B', 0x82, b'C'];
        let mut output = Vec::new();
        decode_rle(&payload, 6, &mut output, &mut Sha256::new()).unwrap();
        assert_eq!(output, b"ABCCCC");
    }

    #[test]
    fn production_capacity_stays_below_one_block_plus_headroom() {
        for mode in [
            EncodeMode::SelectiveRle,
            EncodeMode::ScoutRle,
            EncodeMode::PacketSavingsRle,
        ] {
            let capacity = encoder_capacity(EncodeOptions {
                block_size: 1024 * 1024,
                mode,
            })
            .unwrap();
            assert_eq!(capacity.input_buffer_bytes, 1024 * 1024);
            assert_eq!(capacity.candidate_buffer_bytes, 1024 * 1024);
            assert!(capacity.algorithm_temporary_bytes() < 1024 * 1024 + 64 * 1024);
        }
    }

    #[test]
    fn oversized_unselected_ablation_is_rejected() {
        let error = encoder_capacity(EncodeOptions {
            block_size: piper_format::MAX_BLOCK_SIZE,
            mode: EncodeMode::PacketOnly,
        })
        .unwrap_err();
        assert!(matches!(error, CoreError::AblationScratchLimit));
    }

    #[test]
    fn lz_encoder_rejects_input_backing_above_its_own_bound() {
        let options = EncodeOptions {
            block_size: 64,
            mode: EncodeMode::SelectiveLz,
        };
        let plan = encoder_capacity(options).unwrap();
        // A 32-byte block leaves candidate headroom, so the total stays under
        // the plan while the input buffer alone is one byte over its entry.
        let block = vec![b'a'; 32];
        let mut container = ContainerWriter::new(Vec::new(), 64).unwrap();
        let error = write_lz_block(
            &mut container,
            &mut LzBlockEncoder {
                encoder: &mut lz::Encoder::new(),
                config: &lz::EncodeConfig::primary(),
            },
            &mut Vec::new(),
            &block,
            32,
            plan.input_buffer_bytes + 1,
            plan,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            CoreError::LzCapacityExceeded {
                actual: 65,
                limit: 64
            }
        ));
    }

    #[test]
    fn lz_decoder_rejects_payload_backing_above_its_own_bound() {
        // One byte over the payload cap, but far under the combined budget.
        let mut output = Vec::new();
        let error = decode_lz_frame(
            &[0x10, b'x'],
            lz::MAX_PAYLOAD + 1,
            1,
            &mut output,
            &mut Sha256::new(),
        )
        .unwrap_err();
        assert!(matches!(error, CoreError::LzCapacityExceeded { .. }));
        assert!(output.is_empty());
    }

    #[test]
    fn lz_fuel_exhaustion_is_an_error_not_a_stored_frame() {
        assert!(matches!(
            lz_frame_codec(lz::Outcome::Stored(lz::StoredReason::FuelExhausted)),
            Err(CoreError::LzFuelExhausted)
        ));
        assert!(matches!(
            lz_frame_codec(lz::Outcome::Stored(lz::StoredReason::NotSmaller)),
            Ok(CodecId::Stored)
        ));
    }

    fn lz_options(block_size: u32) -> EncodeOptions {
        EncodeOptions {
            block_size,
            mode: EncodeMode::SelectiveLz,
        }
    }

    fn phrase(len: usize) -> Vec<u8> {
        b"the quick brown fox jumps over the lazy dog; "
            .iter()
            .copied()
            .cycle()
            .take(len)
            .collect()
    }

    fn noise(len: usize) -> Vec<u8> {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        (0..len)
            .map(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                state.to_le_bytes()[7]
            })
            .collect()
    }

    // Records how much LZ output is live each time the decoder pulls bytes. All
    // reads happen inside next_record, including the one that sizes and fills
    // the next payload.
    struct ObservingReader<'a> {
        inner: &'a [u8],
        live_at_reads: Vec<usize>,
    }

    impl Read for ObservingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.live_at_reads.push(lz_observe::live_output());
            self.inner.read(buf)
        }
    }

    struct ObservingWriter {
        live_at_writes: Vec<(usize, usize)>,
        bytes: Vec<u8>,
    }

    impl Write for ObservingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.live_at_writes
                .push((buf.len(), lz_observe::live_output()));
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct ShortReader<'a> {
        data: &'a [u8],
        max_read: usize,
    }

    impl Read for ShortReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let take = self.max_read.min(buf.len()).min(self.data.len());
            buf[..take].copy_from_slice(&self.data[..take]);
            self.data = &self.data[take..];
            Ok(take)
        }
    }

    #[test]
    fn lz_output_is_freed_before_the_next_record_is_read() {
        let data = [phrase(64), noise(64), phrase(64)].concat();
        let mut container = Vec::new();
        compress(Cursor::new(&data), &mut container, lz_options(64)).unwrap();
        lz_observe::take();

        let mut reader = ObservingReader {
            inner: &container,
            live_at_reads: Vec::new(),
        };
        let mut writer = ObservingWriter {
            live_at_writes: Vec::new(),
            bytes: Vec::new(),
        };
        decompress(&mut reader, &mut writer, DecodeOptions::default()).unwrap();

        assert_eq!(writer.bytes, data);
        assert!(!reader.live_at_reads.is_empty());
        assert!(reader.live_at_reads.iter().all(|&live| live == 0));
        // Each LZ frame is written while its own exact-size output is live; the
        // stored frame between them is written with none.
        assert_eq!(writer.live_at_writes, [(64, 64), (64, 0), (64, 64)]);
        assert_eq!(lz_observe::take().0, [64, 64]);
        assert_eq!(lz_observe::live_output(), 0);
    }

    #[test]
    fn lz_encoder_backing_is_observed_on_full_smaller_and_short_blocks() {
        let full = phrase(1 << 20);
        lz_observe::take();
        compress(Cursor::new(&full), Vec::new(), lz_options(1 << 20)).unwrap();
        let seen = lz_observe::take().1;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, 1 << 20);
        assert!(seen[0].1 > 0);
        assert!(seen[0].1 <= 1 << 20);
        assert_eq!(seen[0].2, LZ_FIXED_STATE_BYTES);

        let smaller = phrase(8192);
        compress(Cursor::new(&smaller), Vec::new(), lz_options(4096)).unwrap();
        let seen = lz_observe::take().1;
        assert_eq!(seen.len(), 2);
        for (input, candidate, fixed_state) in seen {
            assert_eq!(input, 4096);
            assert!(candidate > 0);
            assert!(candidate <= 4096);
            assert_eq!(fixed_state, LZ_FIXED_STATE_BYTES);
        }

        // Short reads leave most of the buffer unused, but its full capacity is
        // what the encoder holds, so that is what gets charged.
        let short = ShortReader {
            data: &smaller,
            max_read: 4096,
        };
        compress(short, Vec::new(), lz_options(1 << 20)).unwrap();
        let seen = lz_observe::take().1;
        assert_eq!(seen.len(), 2);
        for (input, candidate, fixed_state) in seen {
            assert_eq!(input, 1 << 20);
            assert!(candidate > 0);
            assert!(candidate <= 4096);
            assert_eq!(fixed_state, LZ_FIXED_STATE_BYTES);
        }
    }
}

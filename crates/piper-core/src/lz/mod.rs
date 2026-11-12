//! Bounded hash-chain LZ codec behind codec 2.
//!
//! Emits and admits the LZ4 block grammar under a strict greedy parse with
//! fixed tables, a fixed comparison budget and caps checked before allocation.

// Instrumentation counters, the strict grammar validator and the ablation
// config are exercised only by the unit controls.
#![cfg_attr(not(test), allow(dead_code))]

mod cost;
mod decoder;
mod encoder;
mod grammar;

// The container path names only part of this surface; the unit controls use all of it.
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use decoder::{DecodeError, decode_block};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use encoder::{EncodeConfig, EncodeError, EncodeReport, Encoder, Outcome, StoredReason};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use grammar::{GrammarError, validate_strict};

/// Largest raw block either side accepts; checked before any allocation.
pub(crate) const MAX_RAW: usize = 1 << 20;
/// Largest compressed payload the decoder accepts.
pub(crate) const MAX_PAYLOAD: usize = 1 << 20;
/// Maximum match distance; a two-byte offset cannot express more.
pub(crate) const WINDOW: usize = 65_535;
/// Chain ring entries (u32 each).
pub(crate) const RING: usize = 65_536;
/// Head table entries (u32 each).
pub(crate) const HEAD: usize = 65_536;
pub(crate) const MIN_MATCH: usize = 4;
/// Searches happen only while `i <= n - MF_LIMIT`.
pub(crate) const MF_LIMIT: usize = 12;
pub(crate) const LAST_LITERALS: usize = 5;
/// Inputs shorter than this take the tiny Stored path without tables.
pub(crate) const TINY_LIMIT: usize = 13;
pub(crate) const FUEL_PER_BYTE: u64 = 32;
pub(crate) const PRIMARY_PROBES: u32 = 16;
pub(crate) const ABLATION_PROBES: u32 = 1;
pub(crate) const HASH_MUL: u32 = 2_654_435_761;
/// Fixed logical allowance charged on top of the counted buffers.
pub(crate) const FIXED_ALLOWANCE: usize = 16_384;
/// Frozen encoder logical budget at 1 MiB: n + n + 4H + 4R + allowance.
pub(crate) const ENCODER_BUDGET_AT_MAX: usize = 2 * MAX_RAW + 4 * HEAD + 4 * RING + FIXED_ALLOWANCE;
/// Frozen decoder logical budget: payload + output + allowance.
pub(crate) const DECODER_BUDGET: usize = MAX_PAYLOAD + MAX_RAW + FIXED_ALLOWANCE;

/// Bucket for the four bytes at `pos`, read little-endian.
#[inline]
pub(crate) fn hash4(bytes: &[u8], pos: usize) -> usize {
    let word = u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
    (word.wrapping_mul(HASH_MUL) >> 16) as usize
}

#[cfg(test)]
mod tests;

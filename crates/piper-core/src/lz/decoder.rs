//! Strict block decoder with fixed caps checked before allocation.

// One linear pass over the sequence grammar; splitting it would scatter the
// bounds checks that guard each copy.
#![allow(clippy::too_many_lines)]

use super::{LAST_LITERALS, MAX_PAYLOAD, MAX_RAW, MF_LIMIT, MIN_MATCH, WINDOW};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DecodeError {
    RawTooLarge {
        raw_len: usize,
    },
    PayloadTooLarge {
        payload_len: usize,
    },
    /// `out.len()` must equal `raw_len`.
    OutputSizeMismatch,
    Truncated,
    ZeroDistance,
    DistanceBeyondHistory {
        distance: usize,
        produced: usize,
    },
    DistanceBeyondWindow {
        distance: usize,
    },
    OutputOverrun,
    OutputUnderrun {
        produced: usize,
        raw_len: usize,
    },
    // Never produced: bytes after the final literals parse as a match and fail
    // its offset or end rules instead.
    #[allow(dead_code)]
    TrailingInput,
    /// Terminal rule violated (last literals / last match position / empty block form).
    EndRule(&'static str),
    /// The final sequence has no match, so its token's low nibble must be zero.
    NonzeroFinalNibble,
    LengthOverflow,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DecodeStats {
    pub(crate) sequences: u64,
    pub(crate) matches: u64,
    pub(crate) literal_bytes: u64,
    pub(crate) match_bytes: u64,
}

/// Decodes `payload` into `out`, which must be exactly `raw_len` bytes.
pub(crate) fn decode_block(
    payload: &[u8],
    raw_len: usize,
    out: &mut [u8],
) -> Result<DecodeStats, DecodeError> {
    if raw_len > MAX_RAW {
        return Err(DecodeError::RawTooLarge { raw_len });
    }
    if payload.len() > MAX_PAYLOAD {
        return Err(DecodeError::PayloadTooLarge {
            payload_len: payload.len(),
        });
    }
    if out.len() != raw_len {
        return Err(DecodeError::OutputSizeMismatch);
    }
    let mut stats = DecodeStats::default();
    if raw_len == 0 {
        if payload == [0x00] {
            stats.sequences = 1;
            return Ok(stats);
        }
        return Err(DecodeError::EndRule(
            "empty block must be the single token 00",
        ));
    }

    let mut ip = 0usize;
    let mut op = 0usize;
    let mut last_match_start: Option<usize> = None;
    loop {
        let token = *payload.get(ip).ok_or(DecodeError::Truncated)?;
        ip += 1;

        let mut lit = usize::from(token >> 4);
        if lit == 15 {
            lit = read_extension(payload, &mut ip, lit)?;
        }
        let lit_end = ip.checked_add(lit).ok_or(DecodeError::LengthOverflow)?;
        if lit_end > payload.len() {
            return Err(DecodeError::Truncated);
        }
        if lit > raw_len - op {
            return Err(DecodeError::OutputOverrun);
        }
        out[op..op + lit].copy_from_slice(&payload[ip..lit_end]);
        op += lit;
        ip = lit_end;
        stats.sequences += 1;
        stats.literal_bytes += lit as u64;

        if ip == payload.len() {
            // Final sequence: the strict grammar requires its unused low
            // nibble to be zero, so a nonzero one is rejected, not ignored.
            if token & 15 != 0 {
                return Err(DecodeError::NonzeroFinalNibble);
            }
            if op != raw_len {
                return Err(DecodeError::OutputUnderrun {
                    produced: op,
                    raw_len,
                });
            }
            if raw_len >= LAST_LITERALS {
                if lit < LAST_LITERALS {
                    return Err(DecodeError::EndRule(
                        "final literals shorter than LAST_LITERALS",
                    ));
                }
            } else if stats.matches > 0 {
                return Err(DecodeError::EndRule("short block must be literal-only"));
            }
            if let Some(start) = last_match_start
                && raw_len - start < MF_LIMIT
            {
                return Err(DecodeError::EndRule(
                    "last match starts within MF_LIMIT of end",
                ));
            }
            return Ok(stats);
        }

        if payload.len() - ip < 2 {
            return Err(DecodeError::Truncated);
        }
        let distance = usize::from(u16::from_le_bytes([payload[ip], payload[ip + 1]]));
        ip += 2;
        if distance == 0 {
            return Err(DecodeError::ZeroDistance);
        }
        if distance > op {
            return Err(DecodeError::DistanceBeyondHistory {
                distance,
                produced: op,
            });
        }
        if distance > WINDOW {
            return Err(DecodeError::DistanceBeyondWindow { distance });
        }

        let mut mlen = usize::from(token & 15) + MIN_MATCH;
        if token & 15 == 15 {
            mlen = read_extension(payload, &mut ip, mlen)?;
        }
        if mlen > raw_len - op {
            return Err(DecodeError::OutputOverrun);
        }
        if op + mlen + LAST_LITERALS > raw_len {
            return Err(DecodeError::EndRule("match ends inside the last literals"));
        }
        last_match_start = Some(op);

        // Chunks never exceed the distance, so each source range is fully
        // produced before it is read; overlap repeats the period forward.
        let mut src = op - distance;
        let mut dst = op;
        let end = op + mlen;
        while dst < end {
            let chunk = distance.min(end - dst);
            out.copy_within(src..src + chunk, dst);
            src += chunk;
            dst += chunk;
        }
        op = end;
        stats.matches += 1;
        stats.match_bytes += mlen as u64;

        if ip == payload.len() {
            return Err(DecodeError::EndRule("missing final literals"));
        }
    }
}

fn read_extension(payload: &[u8], ip: &mut usize, base: usize) -> Result<usize, DecodeError> {
    let mut value = base;
    loop {
        let b = *payload.get(*ip).ok_or(DecodeError::Truncated)?;
        *ip += 1;
        value = value
            .checked_add(usize::from(b))
            .ok_or(DecodeError::LengthOverflow)?;
        if b != 255 {
            return Ok(value);
        }
    }
}

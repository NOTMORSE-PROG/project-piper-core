//! Independent strict grammar check and cost recomputation. Deliberately does
//! not share parsing code with the decoder.

// Literal and produced counts are bounded by raw_len <= MAX_RAW before they are
// cast back to usize, so the u64 -> usize casts cannot truncate.
#![allow(clippy::cast_possible_truncation)]

use super::cost::{final_cost, sequence_cost};
use super::{LAST_LITERALS, MAX_PAYLOAD, MAX_RAW, MF_LIMIT, MIN_MATCH, WINDOW};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GrammarError {
    RawTooLarge,
    PayloadTooLarge,
    Truncated,
    ZeroDistance,
    DistanceBeyondHistory,
    MatchPastEnd,
    LiteralsPastEnd,
    // Never produced: trailing bytes are parsed as a sequence and fail its rules.
    #[allow(dead_code)]
    TrailingInput,
    EndRule(&'static str),
    CostMismatch {
        computed: u64,
        actual: u64,
    },
    LengthOverflow,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParseSummary {
    pub(crate) sequences: u64,
    pub(crate) matches: u64,
    pub(crate) literal_bytes: u64,
    pub(crate) match_bytes: u64,
    /// Cost recomputed from the parsed lengths with the `cost` module.
    pub(crate) cost: u64,
    pub(crate) last_match_start: Option<usize>,
    pub(crate) final_literals: usize,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn at_end(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn byte(&mut self) -> Result<u8, GrammarError> {
        let b = *self.bytes.get(self.pos).ok_or(GrammarError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn skip(&mut self, count: usize) -> Result<(), GrammarError> {
        let end = self
            .pos
            .checked_add(count)
            .ok_or(GrammarError::LengthOverflow)?;
        if end > self.bytes.len() {
            return Err(GrammarError::Truncated);
        }
        self.pos = end;
        Ok(())
    }

    /// Nibble field plus its 255-run extension when the nibble is saturated.
    fn length(&mut self, nibble: u8) -> Result<u64, GrammarError> {
        let mut total = u64::from(nibble);
        if nibble != 15 {
            return Ok(total);
        }
        loop {
            let b = self.byte()?;
            total = total
                .checked_add(u64::from(b))
                .ok_or(GrammarError::LengthOverflow)?;
            if b < 255 {
                return Ok(total);
            }
        }
    }
}

/// Parses `payload` structurally for a block of `raw_len` bytes and checks
/// every terminal rule plus `cost == payload.len()`.
pub(crate) fn validate_strict(
    payload: &[u8],
    raw_len: usize,
) -> Result<ParseSummary, GrammarError> {
    if raw_len > MAX_RAW {
        return Err(GrammarError::RawTooLarge);
    }
    if payload.len() > MAX_PAYLOAD {
        return Err(GrammarError::PayloadTooLarge);
    }
    if raw_len == 0 && payload != [0x00] {
        return Err(GrammarError::EndRule(
            "empty block must be the single token 00",
        ));
    }

    let raw = raw_len as u64;
    let mut cur = Cursor {
        bytes: payload,
        pos: 0,
    };
    let mut sum = ParseSummary::default();
    let mut produced = 0u64;

    loop {
        let token = cur.byte()?;
        let literals = cur.length(token >> 4)?;
        if literals > raw - produced {
            return Err(GrammarError::LiteralsPastEnd);
        }
        cur.skip(literals as usize)?;
        produced += literals;
        sum.sequences += 1;
        sum.literal_bytes += literals;

        if cur.at_end() {
            if token & 0x0f != 0 {
                return Err(GrammarError::EndRule("final token low nibble must be zero"));
            }
            if produced != raw {
                return Err(GrammarError::EndRule("block ends before raw_len"));
            }
            if raw_len < LAST_LITERALS {
                if sum.matches != 0 {
                    return Err(GrammarError::EndRule("short block must be literal-only"));
                }
            } else if literals < LAST_LITERALS as u64 {
                return Err(GrammarError::EndRule(
                    "final literals shorter than LAST_LITERALS",
                ));
            }
            if let Some(start) = sum.last_match_start
                && raw_len - start < MF_LIMIT
            {
                return Err(GrammarError::EndRule(
                    "last match starts within MF_LIMIT of end",
                ));
            }
            sum.cost += final_cost(literals);
            sum.final_literals = literals as usize;
            break;
        }

        let lo = cur.byte()?;
        let hi = cur.byte()?;
        let distance = u64::from(u16::from_le_bytes([lo, hi]));
        if distance == 0 {
            return Err(GrammarError::ZeroDistance);
        }
        if distance > produced.min(WINDOW as u64) {
            return Err(GrammarError::DistanceBeyondHistory);
        }
        let match_len = cur.length(token & 0x0f)? + MIN_MATCH as u64;
        if match_len > raw - produced {
            return Err(GrammarError::MatchPastEnd);
        }
        if produced + match_len + LAST_LITERALS as u64 > raw {
            return Err(GrammarError::EndRule("match ends inside the last literals"));
        }
        sum.last_match_start = Some(produced as usize);
        sum.cost += sequence_cost(literals, match_len);
        produced += match_len;
        sum.matches += 1;
        sum.match_bytes += match_len;

        if cur.at_end() {
            return Err(GrammarError::EndRule("missing final literals"));
        }
    }

    let actual = payload.len() as u64;
    if sum.cost != actual {
        return Err(GrammarError::CostMismatch {
            computed: sum.cost,
            actual,
        });
    }
    Ok(sum)
}

//! Strict greedy hash-chain encoder.

// Casts to u8 act on values clamped to 15 or reduced below 255, distances are
// <= WINDOW and positions are < MAX_RAW, so none of the casts can truncate.
#![allow(clippy::cast_possible_truncation)]
// The parse keeps the format's conventional names: n, i, j, h, m and the counters c.
#![allow(clippy::many_single_char_names)]

use super::{
    FIXED_ALLOWANCE, FUEL_PER_BYTE, HEAD, LAST_LITERALS, MAX_RAW, MF_LIMIT, MIN_MATCH, RING,
    TINY_LIMIT, WINDOW, cost, hash4,
};

/// Encoder settings. Only `primary()` and `ablation_p1()` are evidence configs;
/// the overrides exist for labelled branch-control tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EncodeConfig {
    pub(crate) probes: u32,
    /// Test-only: replaces the 32n equality fuel.
    pub(crate) fuel_override: Option<u64>,
    /// Test-only: replaces the n-byte candidate capacity.
    pub(crate) candidate_cap_override: Option<usize>,
}

impl EncodeConfig {
    pub(crate) fn primary() -> Self {
        Self {
            probes: super::PRIMARY_PROBES,
            fuel_override: None,
            candidate_cap_override: None,
        }
    }

    pub(crate) fn ablation_p1() -> Self {
        Self {
            probes: super::ABLATION_PROBES,
            fuel_override: None,
            candidate_cap_override: None,
        }
    }

    pub(crate) fn is_test_injected(&self) -> bool {
        self.fuel_override.is_some() || self.candidate_cap_override.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoredReason {
    Empty,
    Tiny,
    CandidateOverflow,
    NotSmaller,
    FuelExhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Lz,
    Stored(StoredReason),
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Counters {
    /// Scalar byte-equality attempts, failing ones included. Charged to fuel.
    pub(crate) comparisons: u64,
    pub(crate) searches: u64,
    /// Chain-loop attempts consumed, terminating ones included (<= P per search).
    pub(crate) chain_visits: u64,
    /// Attempts that reached a valid in-window candidate and compared bytes.
    pub(crate) candidates_compared: u64,
    pub(crate) empty_terminations: u64,
    pub(crate) expired_terminations: u64,
    pub(crate) hashes: u64,
    pub(crate) insertions: u64,
    pub(crate) reset_writes: u64,
    pub(crate) matches: u64,
    pub(crate) literal_bytes: u64,
    pub(crate) match_bytes: u64,
}

/// Actual allocated capacities in bytes, not lengths.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Capacities {
    pub(crate) input_bytes: usize,
    pub(crate) candidate_bytes: usize,
    pub(crate) head_bytes: usize,
    pub(crate) chain_bytes: usize,
    pub(crate) fixed_allowance: usize,
}

impl Capacities {
    pub(crate) fn total(&self) -> usize {
        self.input_bytes
            + self.candidate_bytes
            + self.head_bytes
            + self.chain_bytes
            + self.fixed_allowance
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EncodeReport {
    pub(crate) outcome: Outcome,
    /// Bytes written to the candidate when `outcome == Lz`, else 0.
    pub(crate) payload_len: usize,
    /// Independently accumulated grammar cost of the completed parse; 0 if abandoned.
    pub(crate) parse_cost: u64,
    pub(crate) counters: Counters,
    pub(crate) capacities: Capacities,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EncodeError {
    InputTooLarge {
        len: usize,
    },
    /// A broken internal invariant (future link, impossible distance, ...).
    Invariant(&'static str),
    /// Chain depth other than P16/P1, or an override that widens a frozen limit.
    InvalidConfig(&'static str),
}

/// Reusable encoder state. Tables are allocated once at exact capacity on the
/// first non-tiny input and reset on every call.
#[derive(Debug, Default)]
pub(crate) struct Encoder {
    head: Vec<u32>,
    chain: Vec<u32>,
}

impl Encoder {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Encodes one independent block. On `Outcome::Lz` the payload is in
    /// `candidate[..payload_len]`; on Stored the caller keeps the input bytes.
    pub(crate) fn encode(
        &mut self,
        input: &[u8],
        cfg: &EncodeConfig,
        candidate: &mut Vec<u8>,
    ) -> Result<EncodeReport, EncodeError> {
        let n = input.len();
        if n > MAX_RAW {
            return Err(EncodeError::InputTooLarge { len: n });
        }
        if cfg.probes != super::PRIMARY_PROBES && cfg.probes != super::ABLATION_PROBES {
            return Err(EncodeError::InvalidConfig("probes must be 16 or 1"));
        }
        // Overrides may only lower the frozen limits, never widen them.
        if cfg.candidate_cap_override.is_some_and(|c| c > n) {
            return Err(EncodeError::InvalidConfig("candidate cap above n"));
        }
        if cfg
            .fuel_override
            .is_some_and(|f| f > FUEL_PER_BYTE * n as u64)
        {
            return Err(EncodeError::InvalidConfig("fuel above 32n"));
        }
        let mut counters = Counters::default();
        let cap = cfg.candidate_cap_override.unwrap_or(n);
        // A reused caller buffer must not carry capacity beyond this block's cap.
        if candidate.capacity() > cap {
            *candidate = Vec::new();
        }
        candidate.clear();
        if n < TINY_LIMIT {
            let reason = if n == 0 {
                StoredReason::Empty
            } else {
                StoredReason::Tiny
            };
            return Ok(self.report(
                Outcome::Stored(reason),
                0,
                0,
                counters,
                n,
                candidate.capacity(),
            ));
        }

        if self.head.is_empty() {
            self.head = vec![0u32; HEAD];
            self.chain = vec![0u32; RING];
        } else {
            self.head.fill(0);
            self.chain.fill(0);
        }
        counters.reset_writes += (HEAD + RING) as u64;

        candidate.reserve_exact(cap);
        if candidate.capacity() > cap {
            return Err(EncodeError::Invariant("candidate capacity above cap"));
        }

        let parsed = self.parse(input, cfg, cap, candidate, &mut counters)?;
        let (outcome, payload_len, parse_cost) = match parsed {
            Ok(parse_cost) => {
                if candidate.len() as u64 != parse_cost {
                    return Err(EncodeError::Invariant(
                        "emitted length differs from parse cost",
                    ));
                }
                if candidate.len() >= n {
                    candidate.clear();
                    (Outcome::Stored(StoredReason::NotSmaller), 0, parse_cost)
                } else {
                    (Outcome::Lz, candidate.len(), parse_cost)
                }
            }
            Err(reason) => {
                candidate.clear();
                (Outcome::Stored(reason), 0, 0)
            }
        };
        Ok(self.report(
            outcome,
            payload_len,
            parse_cost,
            counters,
            n,
            candidate.capacity(),
        ))
    }

    fn report(
        &self,
        outcome: Outcome,
        payload_len: usize,
        parse_cost: u64,
        counters: Counters,
        n: usize,
        candidate_capacity: usize,
    ) -> EncodeReport {
        EncodeReport {
            outcome,
            payload_len,
            parse_cost,
            counters,
            capacities: Capacities {
                input_bytes: n,
                candidate_bytes: candidate_capacity,
                head_bytes: self.head.capacity() * 4,
                chain_bytes: self.chain.capacity() * 4,
                fixed_allowance: FIXED_ALLOWANCE,
            },
        }
    }

    /// Strict greedy parse. The inner `Err` is an abandoned candidate (fuel or
    /// overflow); the outer one is a broken invariant.
    fn parse(
        &mut self,
        input: &[u8],
        cfg: &EncodeConfig,
        cap: usize,
        out: &mut Vec<u8>,
        c: &mut Counters,
    ) -> Result<Result<u64, StoredReason>, EncodeError> {
        let n = input.len();
        let fuel = cfg.fuel_override.unwrap_or(FUEL_PER_BYTE * n as u64);
        let head = &mut self.head;
        let chain = &mut self.chain;
        let mut sink = Sink { buf: out, cap };
        let mut parse_cost = 0u64;
        let mut next_insert = 0usize;
        let mut anchor = 0usize;
        let mut i = 0usize;

        while i + MF_LIMIT <= n {
            // Lazy chronological insertion of skipped positions; every p < i
            // has four source bytes because i + MF_LIMIT <= n.
            while next_insert < i {
                insert(input, next_insert, head, chain, c);
                next_insert += 1;
            }
            // One hash per position: the bucket serves the lookup and the insert.
            let h = hash4(input, i);
            let mut cand = head[h];
            insert_hashed(i, h, head, chain, c);
            next_insert = i + 1;
            c.searches += 1;

            let maxlen = n - i - LAST_LITERALS;
            let mut best_len = 0usize;
            let mut best_j = 0usize;
            for _ in 0..cfg.probes {
                c.chain_visits += 1;
                if cand == 0 {
                    c.empty_terminations += 1;
                    break;
                }
                let j = cand as usize - 1;
                if j >= i {
                    return Err(EncodeError::Invariant("future link"));
                }
                // Expired history: its ring slot may already be overwritten.
                if i - j > WINDOW {
                    c.expired_terminations += 1;
                    break;
                }
                c.candidates_compared += 1;
                let mut len = 0usize;
                while len < maxlen {
                    if c.comparisons == fuel {
                        return Ok(Err(StoredReason::FuelExhausted));
                    }
                    c.comparisons += 1;
                    if input[j + len] != input[i + len] {
                        break;
                    }
                    len += 1;
                }
                // Strictly longer only, so the newest candidate keeps ties.
                if len >= MIN_MATCH && len > best_len {
                    best_len = len;
                    best_j = j;
                }
                let nxt = chain[j & (RING - 1)];
                // Stored links are index + 1, so a valid predecessor is <= j.
                if nxt as usize > j {
                    return Err(EncodeError::Invariant("nondecreasing link"));
                }
                cand = nxt;
            }

            if best_len == 0 {
                i += 1;
                continue;
            }
            let dist = i - best_j;
            if dist == 0 || dist > WINDOW {
                return Err(EncodeError::Invariant("distance outside 1..=WINDOW"));
            }
            let lit = i - anchor;
            let m = best_len;
            let token = ((lit.min(15) as u8) << 4) | (m - MIN_MATCH).min(15) as u8;
            let written = sink.put(&[token])
                && sink.put_ext(lit)
                && sink.put(&input[anchor..i])
                && sink.put(&(dist as u16).to_le_bytes())
                && sink.put_ext(m - MIN_MATCH);
            if !written {
                return Ok(Err(StoredReason::CandidateOverflow));
            }
            parse_cost += cost::sequence_cost(lit as u64, m as u64);
            c.matches += 1;
            c.literal_bytes += lit as u64;
            c.match_bytes += m as u64;
            i += m;
            anchor = i;
        }

        let tail = n - anchor;
        let token = (tail.min(15) as u8) << 4;
        if !(sink.put(&[token]) && sink.put_ext(tail) && sink.put(&input[anchor..n])) {
            return Ok(Err(StoredReason::CandidateOverflow));
        }
        parse_cost += cost::final_cost(tail as u64);
        c.literal_bytes += tail as u64;
        Ok(Ok(parse_cost))
    }
}

fn insert(input: &[u8], p: usize, head: &mut [u32], chain: &mut [u32], c: &mut Counters) {
    insert_hashed(p, hash4(input, p), head, chain, c);
}

fn insert_hashed(p: usize, h: usize, head: &mut [u32], chain: &mut [u32], c: &mut Counters) {
    c.hashes += 1;
    chain[p & (RING - 1)] = head[h];
    head[h] = (p + 1) as u32;
    c.insertions += 1;
}

/// Candidate writer that never grows past the logical cap, so the reserved
/// buffer is never reallocated.
struct Sink<'a> {
    buf: &'a mut Vec<u8>,
    cap: usize,
}

impl Sink<'_> {
    fn put(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() > self.cap - self.buf.len() {
            return false;
        }
        self.buf.extend_from_slice(bytes);
        true
    }

    /// Extension bytes for a nibble field holding `v`; the terminal byte is
    /// written even when it is zero.
    fn put_ext(&mut self, v: usize) -> bool {
        if v < 15 {
            return true;
        }
        let mut rest = v - 15;
        while rest >= 255 {
            if !self.put(&[255]) {
                return false;
            }
            rest -= 255;
        }
        self.put(&[rest as u8])
    }
}

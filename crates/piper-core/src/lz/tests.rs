// Finite unit controls: 106 distinct cases, counting each loop iteration as its
// own case.
//
// Payloads here are built by hand from the LZ4 block grammar, not from the
// encoder, so decoder/grammar controls stay meaningful if the encoder is wrong.

// Fixture builders keep the grammar's byte-level casts; every narrowing cast acts
// on a value already clamped or bounded below the target width by the case table.
#![allow(clippy::cast_possible_truncation)]
// Widening casts are kept in the same `as` form as the narrowing ones beside them.
#![allow(clippy::cast_lossless)]
// `1..1 + len` mirrors the token-then-extension byte layout being checked.
#![allow(clippy::range_plus_one)]
// The catch-all arm reports any unexpected outcome, including future ones.
#![allow(clippy::match_wildcard_for_single_variants)]

use super::cost::{ext_len, final_cost, sequence_cost};
use super::{
    DecodeError, ENCODER_BUDGET_AT_MAX, EncodeConfig, EncodeError, EncodeReport, Encoder,
    FIXED_ALLOWANCE, GrammarError, HEAD, MAX_PAYLOAD, MAX_RAW, Outcome, RING, StoredReason, WINDOW,
    decode_block, validate_strict,
};

const GOLDEN_RAW: &[u8] = b"ABCDABCDABCD12345";
const GOLDEN_PAYLOAD: [u8; 13] = [
    0x44, 0x41, 0x42, 0x43, 0x44, 0x04, 0x00, 0x50, 0x31, 0x32, 0x33, 0x34, 0x35,
];

fn noise(n: usize, seed: u32) -> Vec<u8> {
    let mut s = seed | 1;
    (0..n)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            (s >> 24) as u8
        })
        .collect()
}

fn push_ext(out: &mut Vec<u8>, x: usize) {
    if x < 15 {
        return;
    }
    let mut r = x - 15;
    while r >= 255 {
        out.push(255);
        r -= 255;
    }
    out.push(r as u8);
}

/// Hand-built block plus the raw bytes it should decode to.
#[derive(Default)]
struct Block {
    payload: Vec<u8>,
    raw: Vec<u8>,
}

impl Block {
    fn seq(mut self, lits: &[u8], mlen: usize, dist: usize) -> Self {
        let m = mlen - 4;
        self.payload
            .push(((lits.len().min(15) as u8) << 4) | m.min(15) as u8);
        push_ext(&mut self.payload, lits.len());
        self.payload.extend_from_slice(lits);
        self.payload.extend_from_slice(&(dist as u16).to_le_bytes());
        push_ext(&mut self.payload, m);
        self.raw.extend_from_slice(lits);
        if dist == 0 || dist > self.raw.len() {
            // Invalid on purpose; raw only supplies a length.
            self.raw.resize(self.raw.len() + mlen, 0);
        } else {
            for _ in 0..mlen {
                self.raw.push(self.raw[self.raw.len() - dist]);
            }
        }
        self
    }

    fn last(mut self, lits: &[u8]) -> Self {
        self.payload.push((lits.len().min(15) as u8) << 4);
        push_ext(&mut self.payload, lits.len());
        self.payload.extend_from_slice(lits);
        self.raw.extend_from_slice(lits);
        self
    }
}

fn decode(payload: &[u8], raw_len: usize) -> Result<Vec<u8>, DecodeError> {
    let mut out = vec![0u8; raw_len];
    decode_block(payload, raw_len, &mut out).map(|_| out)
}

fn assert_valid(payload: &[u8], raw: &[u8]) {
    assert_eq!(decode(payload, raw.len()).expect("decode_block"), raw);
    let s = validate_strict(payload, raw.len()).expect("validate_strict");
    assert_eq!(s.cost, payload.len() as u64);
    assert_eq!(s.literal_bytes + s.match_bytes, raw.len() as u64);
    let mut out = vec![0u8; raw.len()];
    let got = lz4_flex::block::decompress_into(payload, &mut out).expect("lz4_flex oracle");
    assert_eq!(got, raw.len());
    assert_eq!(out, raw);
}

fn assert_block(b: &Block) {
    assert_valid(&b.payload, &b.raw);
}

fn assert_rejected(payload: &[u8], raw_len: usize) -> (DecodeError, GrammarError) {
    let d = decode(payload, raw_len).expect_err("decode_block accepted");
    let g = validate_strict(payload, raw_len).expect_err("validate_strict accepted");
    (d, g)
}

/// Minimal independent walk of a payload, returning match distances.
fn distances(p: &[u8]) -> Vec<usize> {
    let read_len = |p: &[u8], i: &mut usize, nib: usize| {
        let mut n = nib;
        if nib == 15 {
            loop {
                let b = p[*i];
                *i += 1;
                n += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        n
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < p.len() {
        let t = p[i] as usize;
        i += 1;
        i += read_len(p, &mut i, t >> 4);
        if i >= p.len() {
            break;
        }
        out.push(u16::from_le_bytes([p[i], p[i + 1]]) as usize);
        i += 2;
        read_len(p, &mut i, t & 15);
    }
    out
}

fn encode_with(enc: &mut Encoder, input: &[u8], cfg: EncodeConfig) -> (EncodeReport, Vec<u8>) {
    let mut cand = Vec::new();
    let r = enc.encode(input, &cfg, &mut cand).expect("encode");
    let payload = match r.outcome {
        Outcome::Lz => cand[..r.payload_len].to_vec(),
        Outcome::Stored(_) => Vec::new(),
    };
    (r, payload)
}

/// Encodes, requires Lz, and checks the payload with all three readers plus
/// the frozen work and capacity bounds.
fn encode_lz(input: &[u8], cfg: EncodeConfig) -> (EncodeReport, Vec<u8>) {
    let (r, p) = encode_with(&mut Encoder::new(), input, cfg);
    let n = input.len() as u64;
    assert_eq!(r.outcome, Outcome::Lz);
    assert!(r.payload_len < input.len());
    assert_eq!(r.parse_cost, r.payload_len as u64);
    assert_valid(&p, input);
    let c = &r.counters;
    assert!(
        c.comparisons <= 32 * n,
        "comparisons {} > 32n",
        c.comparisons
    );
    assert!(c.chain_visits <= cfg.probes as u64 * c.searches);
    assert!(c.chain_visits <= cfg.probes as u64 * n);
    assert!(c.hashes <= n - 3);
    assert!(c.insertions <= n - 3);
    assert_eq!(c.reset_writes, (HEAD + RING) as u64);
    assert_eq!(c.literal_bytes + c.match_bytes, n);
    let cap = &r.capacities;
    assert!(cap.candidate_bytes <= input.len());
    assert!(cap.input_bytes <= input.len());
    assert_eq!(cap.head_bytes, 4 * HEAD);
    assert_eq!(cap.chain_bytes, 4 * RING);
    assert_eq!(cap.fixed_allowance, FIXED_ALLOWANCE);
    assert!(cap.total() <= ENCODER_BUDGET_AT_MAX);
    (r, p)
}

fn repeated(n: usize) -> Vec<u8> {
    b"the quick brown fox jumps; "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

// ---- cost ----

#[test]
fn ext_len_thresholds() {
    for (x, e) in [
        (0, 0),
        (14, 0),
        (15, 1),
        (269, 1),
        (270, 2),
        (524, 2),
        (525, 3),
    ] {
        assert_eq!(ext_len(x), e, "E({x})");
    }
}

#[test]
fn sequence_and_final_costs() {
    assert_eq!(sequence_cost(0, 4), 3);
    assert_eq!(sequence_cost(4, 8), 7);
    assert_eq!(sequence_cost(14, 18), 17);
    assert_eq!(sequence_cost(15, 19), 20);
    assert_eq!(sequence_cost(270, 274), 270 + 3 + 2 + 2);
    assert_eq!(final_cost(0), 1);
    assert_eq!(final_cost(5), 6);
    assert_eq!(final_cost(15), 17);
    assert_eq!(
        sequence_cost(4, 8) + final_cost(5),
        GOLDEN_PAYLOAD.len() as u64
    );
}

// ---- golden ----

#[test]
fn golden_payload_decodes_everywhere() {
    assert_valid(&GOLDEN_PAYLOAD, GOLDEN_RAW);
    let s = validate_strict(&GOLDEN_PAYLOAD, GOLDEN_RAW.len()).unwrap();
    assert_eq!(
        (s.sequences, s.matches, s.literal_bytes, s.match_bytes),
        (2, 1, 9, 8)
    );
    assert_eq!(s.last_match_start, Some(4));
    assert_eq!(s.final_literals, 5);
    let mut out = [0u8; 17];
    let d = decode_block(&GOLDEN_PAYLOAD, 17, &mut out).unwrap();
    assert_eq!(
        (d.sequences, d.matches, d.literal_bytes, d.match_bytes),
        (2, 1, 9, 8)
    );
}

#[test]
fn golden_encoding_is_exact() {
    let (r, p) = encode_lz(GOLDEN_RAW, EncodeConfig::primary());
    assert_eq!(p, GOLDEN_PAYLOAD);
    assert_eq!(r.payload_len, 13);
    assert_eq!(r.counters.matches, 1);
}

#[test]
fn builder_matches_golden_bytes() {
    // Guards the hand builder itself against drifting from the grammar.
    let b = Block::default().seq(b"ABCD", 8, 4).last(b"12345");
    assert_eq!(b.payload, GOLDEN_PAYLOAD);
    assert_eq!(b.raw, GOLDEN_RAW);
}

// ---- match lengths ----

#[test]
fn match_lengths_at_nibble_and_extension_edges() {
    // 8-byte tail keeps a 4-byte match exactly 12 from the end.
    let tail = b"stuvwxyz";
    for (m, ext) in [
        (4usize, &[][..]),
        (18, &[]),
        (19, &[0]),
        (273, &[254]),
        (274, &[255, 0]),
    ] {
        let b = Block::default().seq(b"abcd", m, 4).last(tail);
        // token, 4 literals, 2 offset bytes, then the match extension
        assert_eq!(&b.payload[7..7 + ext.len()], ext, "m={m}");
        assert_eq!(
            b.payload.len() as u64,
            sequence_cost(4, m as u64) + final_cost(8)
        );
        assert_block(&b);
    }
}

#[test]
fn match_extension_with_multiple_255_bytes() {
    let m = 4 + 15 + 2 * 255; // exact threshold: terminator must be an explicit 0
    let b = Block::default().seq(b"abcd", m, 4).last(b"vwxyz");
    assert_eq!(&b.payload[7..10], &[255, 255, 0]);
    assert_block(&b);
}

#[test]
fn three_byte_match_is_not_expressible() {
    // Low nibble 0 means 4. A decoder told the match was 3 bytes must not
    // reach the declared length exactly.
    let b = Block::default().seq(b"abcd", 4, 4).last(b"12345678");
    assert_eq!(b.payload[0] & 0x0f, 0);
    assert_block(&b);
    assert_rejected(&b.payload, b.raw.len() - 1);
}

// ---- literal lengths ----

#[test]
fn literal_lengths_in_match_sequences() {
    for (l, ext) in [
        (14usize, &[][..]),
        (15, &[0]),
        (269, &[254]),
        (270, &[255, 0]),
    ] {
        let lits = noise(l, 7 + l as u32);
        let b = Block::default().seq(&lits, 4, 1).last(b"12345678");
        assert_eq!(b.payload[0] >> 4, l.min(15) as u8);
        assert_eq!(&b.payload[1..1 + ext.len()], ext, "l={l}");
        assert_eq!(
            b.payload.len() as u64,
            sequence_cost(l as u64, 4) + final_cost(8)
        );
        assert_block(&b);
    }
}

#[test]
fn literal_lengths_in_final_sequence() {
    for (l, ext) in [
        (14usize, &[][..]),
        (15, &[0]),
        (269, &[254]),
        (270, &[255, 0]),
    ] {
        let lits = noise(l, 99 + l as u32);
        let b = Block::default().last(&lits);
        assert_eq!(&b.payload[1..1 + ext.len()], ext, "l={l}");
        assert_eq!(b.payload.len() as u64, final_cost(l as u64));
        assert_block(&b);
    }
}

#[test]
fn literal_extension_with_multiple_255_bytes() {
    let l = 15 + 2 * 255 + 3;
    let b = Block::default().seq(&noise(l, 5), 8, 2).last(b"12345");
    assert_eq!(&b.payload[1..4], &[255, 255, 3]);
    assert_block(&b);
}

// ---- distances ----

#[test]
fn small_distances_overlap_forward() {
    for d in [1usize, 2, 255] {
        let lits = noise(d, 31 + d as u32);
        let b = Block::default().seq(&lits, 40, d).last(b"12345");
        assert_eq!(distances(&b.payload), vec![d]);
        assert_block(&b);
    }
}

#[test]
fn large_distances_up_to_window() {
    for d in [65_534usize, WINDOW] {
        let lits = noise(d, d as u32);
        let b = Block::default().seq(&lits, 8, d).last(b"12345678");
        assert_eq!(distances(&b.payload), vec![d]);
        assert_block(&b);
    }
}

#[test]
fn zero_distance_rejected() {
    let b = Block::default().seq(b"abcd", 4, 0).last(b"12345678");
    let (d, g) = assert_rejected(&b.payload, b.raw.len());
    assert_eq!(d, DecodeError::ZeroDistance);
    assert_eq!(g, GrammarError::ZeroDistance);
}

#[test]
fn zero_distance_is_not_65536() {
    // With 65,536 bytes of history a wrapping reader could treat 0 as 65,536.
    let b = Block::default()
        .seq(&noise(65_536, 3), 4, 0)
        .last(b"12345678");
    let (d, g) = assert_rejected(&b.payload, b.raw.len());
    assert_eq!(d, DecodeError::ZeroDistance);
    assert_eq!(g, GrammarError::ZeroDistance);
}

#[test]
fn distance_beyond_history_rejected() {
    let b = Block::default().seq(b"abcd", 4, 5).last(b"12345678");
    let (d, g) = assert_rejected(&b.payload, b.raw.len());
    assert!(
        matches!(
            d,
            DecodeError::DistanceBeyondHistory {
                distance: 5,
                produced: 4
            }
        ),
        "{d:?}"
    );
    assert_eq!(g, GrammarError::DistanceBeyondHistory);
}

#[test]
fn distance_beyond_history_after_a_match() {
    // History counts produced bytes, literals and matches alike.
    let b = Block::default()
        .seq(b"abcd", 4, 4)
        .seq(b"", 4, 9)
        .last(b"1234567890ab");
    let (d, _) = assert_rejected(&b.payload, b.raw.len());
    assert!(
        matches!(
            d,
            DecodeError::DistanceBeyondHistory {
                distance: 9,
                produced: 8
            }
        ),
        "{d:?}"
    );
    let ok = Block::default()
        .seq(b"abcd", 4, 4)
        .seq(b"", 4, 8)
        .last(b"1234567890ab");
    assert_block(&ok);
}

// ---- terminal rules ----

#[test]
fn last_match_twelve_from_end_accepted() {
    let b = Block::default().seq(b"abcd", 4, 4).last(b"12345678");
    assert_eq!(b.raw.len() - 4, 12);
    assert_block(&b);
}

#[test]
fn last_match_eleven_from_end_rejected() {
    let b = Block::default().seq(b"abcd", 4, 4).last(b"1234567");
    assert_eq!(b.raw.len() - 4, 11);
    let (d, g) = assert_rejected(&b.payload, b.raw.len());
    assert!(matches!(d, DecodeError::EndRule(_)), "{d:?}");
    assert!(matches!(g, GrammarError::EndRule(_)), "{g:?}");
}

#[test]
fn final_literals_five_accepted() {
    assert_block(&Block::default().seq(b"abcd", 7, 4).last(b"12345"));
}

#[test]
fn final_literals_four_rejected() {
    // Match start is still 12 from the end; only the tail rule is broken.
    let b = Block::default().seq(b"abcd", 8, 4).last(b"1234");
    assert_eq!(b.raw.len() - 4, 12);
    let (d, g) = assert_rejected(&b.payload, b.raw.len());
    assert!(matches!(d, DecodeError::EndRule(_)), "{d:?}");
    assert!(matches!(g, GrammarError::EndRule(_)), "{g:?}");
}

#[test]
fn short_all_literal_blocks_accepted() {
    for n in 1..=4usize {
        assert_block(&Block::default().last(&b"wxyz"[..n]));
    }
}

#[test]
fn all_literal_five_bytes_accepted() {
    assert_block(&Block::default().last(b"vwxyz"));
}

#[test]
fn raw_zero_accepts_only_single_zero_token() {
    assert_valid(&[0x00], &[]);
    for bad in [&[][..], &[0x00, 0x00], &[0x01], &[0x10, b'a']] {
        assert_rejected(bad, 0);
    }
}

#[test]
fn payload_ending_after_match_rejected() {
    let b = Block::default().seq(b"abcdefgh", 12, 8);
    assert_rejected(&b.payload, b.raw.len());
    assert_rejected(&b.payload, b.raw.len() + 5);
}

#[test]
fn final_token_low_nibble_rejected_by_decoder_and_grammar() {
    // The qualified private decoder ignored this nibble; production admission
    // matches the strict grammar and rejects it.
    let mut p = GOLDEN_PAYLOAD;
    p[7] = 0x53;
    assert_eq!(
        decode(&p, GOLDEN_RAW.len()),
        Err(DecodeError::NonzeroFinalNibble)
    );
    assert!(validate_strict(&p, GOLDEN_RAW.len()).is_err());
    let mut q = [0x51, b'a', b'b', b'c', b'd', b'e'];
    assert_eq!(decode(&q, 5), Err(DecodeError::NonzeroFinalNibble));
    assert!(validate_strict(&q, 5).is_err());
    q[0] = 0x50;
    assert_valid(&q, b"abcde");
}

// ---- truncation ----

#[test]
fn truncated_literal_extension() {
    let (d, g) = assert_rejected(&[0xf0, 255], 300);
    assert_eq!(d, DecodeError::Truncated);
    assert_eq!(g, GrammarError::Truncated);
    let (d, _) = assert_rejected(&[0xf0], 20);
    assert_eq!(d, DecodeError::Truncated);
}

#[test]
fn truncated_literals() {
    let b = Block::default().last(b"abcdefgh");
    let p = &b.payload[..b.payload.len() - 3];
    let (d, g) = assert_rejected(p, b.raw.len());
    assert_eq!(d, DecodeError::Truncated);
    assert_eq!(g, GrammarError::Truncated);
}

#[test]
fn truncated_offset() {
    let b = Block::default().seq(b"abcd", 4, 4).last(b"12345678");
    let p = &b.payload[..6]; // token, 4 literals, one offset byte
    let (d, g) = assert_rejected(p, b.raw.len());
    assert_eq!(d, DecodeError::Truncated);
    assert_eq!(g, GrammarError::Truncated);
}

#[test]
fn truncated_match_extension() {
    let b = Block::default()
        .seq(b"abcd", 4 + 15 + 300, 4)
        .last(b"12345678");
    assert_eq!(&b.payload[7..9], &[255, 45]);
    for cut in [7usize, 8] {
        let (d, g) = assert_rejected(&b.payload[..cut], b.raw.len());
        assert_eq!(d, DecodeError::Truncated, "cut={cut}");
        assert_eq!(g, GrammarError::Truncated, "cut={cut}");
    }
}

// ---- overrun / underrun / trailing ----

#[test]
fn match_overrun_rejected() {
    let b = Block::default().seq(b"abcd", 20, 4).last(b"12345678");
    let (d, g) = assert_rejected(&b.payload, 20);
    assert_eq!(d, DecodeError::OutputOverrun);
    assert_eq!(g, GrammarError::MatchPastEnd);
}

#[test]
fn literal_overrun_rejected() {
    let b = Block::default().last(b"abcdefghij");
    let (d, g) = assert_rejected(&b.payload, 8);
    assert_eq!(d, DecodeError::OutputOverrun);
    assert_eq!(g, GrammarError::LiteralsPastEnd);
}

#[test]
fn underrun_rejected() {
    let b = Block::default().seq(b"abcd", 20, 4).last(b"12345678");
    let n = b.raw.len();
    let (d, _) = assert_rejected(&b.payload, n + 8);
    assert_eq!(
        d,
        DecodeError::OutputUnderrun {
            produced: n,
            raw_len: n + 8
        }
    );
    let (d, _) = assert_rejected(&[0x50, 1, 2, 3, 4, 5], 6);
    assert_eq!(
        d,
        DecodeError::OutputUnderrun {
            produced: 5,
            raw_len: 6
        }
    );
}

#[test]
fn trailing_bytes_after_final_sequence_rejected() {
    let base = Block::default().seq(b"abcd", 4, 4).last(b"12345678");
    let n = base.raw.len();
    let trailers: [&[u8]; 4] = [&[0x00], &[0x01, 0x00], &[0x10, b'x'], &[0x00, 0x04, 0x00]];
    for t in trailers {
        let mut p = base.payload.clone();
        p.extend_from_slice(t);
        assert_rejected(&p, n);
    }
    let mut p = GOLDEN_PAYLOAD.to_vec();
    p.push(0x00);
    assert_rejected(&p, GOLDEN_RAW.len());
}

// ---- caps ----

#[test]
fn decoder_raw_cap_before_allocation() {
    assert_eq!(
        decode_block(&[0x00], MAX_RAW + 1, &mut []),
        Err(DecodeError::RawTooLarge {
            raw_len: MAX_RAW + 1
        })
    );
    assert_eq!(
        validate_strict(&[0x00], MAX_RAW + 1),
        Err(GrammarError::RawTooLarge)
    );
}

#[test]
fn decoder_payload_cap_before_allocation() {
    let big = vec![0u8; MAX_PAYLOAD + 1];
    let mut out = [0u8; 16];
    assert_eq!(
        decode_block(&big, 16, &mut out),
        Err(DecodeError::PayloadTooLarge {
            payload_len: MAX_PAYLOAD + 1
        })
    );
    assert_eq!(
        validate_strict(&big, 16),
        Err(GrammarError::PayloadTooLarge)
    );
}

#[test]
fn decoder_requires_exact_output_buffer() {
    let p = [0x50, b'a', b'b', b'c', b'd', b'e'];
    assert_eq!(
        decode_block(&p, 5, &mut [0u8; 6]),
        Err(DecodeError::OutputSizeMismatch)
    );
    assert_eq!(
        decode_block(&p, 5, &mut [0u8; 4]),
        Err(DecodeError::OutputSizeMismatch)
    );
    assert_eq!(decode_block(&p, 5, &mut [0u8; 5]).unwrap().literal_bytes, 5);
}

#[test]
fn reference_encoder_output_decodes() {
    let raw = repeated(5000);
    let p = lz4_flex::block::compress(&raw);
    assert_eq!(
        decode(&p, raw.len()).expect("decode_block on lz4_flex output"),
        raw
    );
}

// ---- encoder ----

#[test]
fn empty_input_is_stored_empty() {
    let (r, _) = encode_with(&mut Encoder::new(), &[], EncodeConfig::primary());
    assert_eq!(r.outcome, Outcome::Stored(StoredReason::Empty));
    assert_eq!(r.payload_len, 0);
}

#[test]
fn tiny_inputs_skip_tables() {
    for n in 1..=12usize {
        let input = vec![b'a'; n];
        let (r, _) = encode_with(&mut Encoder::new(), &input, EncodeConfig::primary());
        assert_eq!(r.outcome, Outcome::Stored(StoredReason::Tiny), "n={n}");
        assert_eq!(r.payload_len, 0);
        assert_eq!(r.capacities.head_bytes, 0, "n={n}");
        assert_eq!(r.capacities.chain_bytes, 0, "n={n}");
    }
}

#[test]
fn oversized_input_rejected() {
    let input = vec![0u8; MAX_RAW + 1];
    let mut cand = Vec::new();
    let r = Encoder::new().encode(&input, &EncodeConfig::primary(), &mut cand);
    assert_eq!(r, Err(EncodeError::InputTooLarge { len: MAX_RAW + 1 }));
}

#[test]
fn incompressible_small_inputs_stored() {
    for n in [13usize, 20, 64] {
        let input: Vec<u8> = (0..n as u8).collect();
        let (r, _) = encode_with(&mut Encoder::new(), &input, EncodeConfig::primary());
        // No repeats means an all-literal parse costing n+1+E(n) > n, so the
        // bounded candidate must overflow before the parse completes.
        assert_eq!(
            r.outcome,
            Outcome::Stored(StoredReason::CandidateOverflow),
            "n={n}"
        );
        assert_eq!(r.payload_len, 0);
    }
}

#[test]
fn equal_cost_parse_is_stored_not_smaller() {
    // One literal, a 4-byte match at distance 1 (only i=1 is searchable when
    // n=13 or 14), then the tail: 1+3 + t+1 == n exactly. Stored wins ties.
    for tail in [&b"bcdefghi"[..], b"bcdefghij"] {
        let mut input = b"aaaaa".to_vec();
        input.extend_from_slice(tail);
        let (r, _) = encode_with(&mut Encoder::new(), &input, EncodeConfig::primary());
        assert_eq!(
            r.outcome,
            Outcome::Stored(StoredReason::NotSmaller),
            "n={}",
            input.len()
        );
        assert_eq!(r.payload_len, 0);
    }
}

#[test]
fn one_byte_saving_is_lz() {
    let input = b"aaaaaabcdefghi"; // match of 5 instead of 4: cost 13 < 14
    let (r, p) = encode_lz(input, EncodeConfig::primary());
    assert_eq!(r.payload_len, 13);
    assert_eq!(distances(&p), vec![1]);
}

#[test]
fn repeated_input_primary_round_trips() {
    let (r, _) = encode_lz(&repeated(4096), EncodeConfig::primary());
    assert!(r.counters.matches >= 1);
}

#[test]
fn repeated_input_p1_round_trips() {
    let cfg = EncodeConfig::ablation_p1();
    assert_eq!(cfg.probes, 1);
    encode_lz(&repeated(4096), cfg);
}

#[test]
fn mixed_input_round_trips_both_configs() {
    // Repeats interleaved with noise force literal runs and several matches.
    let mut input = Vec::new();
    for k in 0..8u32 {
        input.extend_from_slice(&noise(37 + k as usize * 11, k + 1));
        input.extend_from_slice(&repeated(90 + k as usize * 3));
    }
    for cfg in [EncodeConfig::primary(), EncodeConfig::ablation_p1()] {
        let (r, _) = encode_lz(&input, cfg);
        assert!(r.counters.matches >= 2);
    }
}

#[test]
fn encoder_state_resets_between_calls() {
    let a = repeated(3000);
    let mut b = noise(5000, 77);
    b.extend_from_slice(&b.clone());
    let mut enc = Encoder::new();
    let first = encode_with(&mut enc, &a, EncodeConfig::primary());
    let _ = encode_with(&mut enc, &b, EncodeConfig::primary());
    let again = encode_with(&mut enc, &a, EncodeConfig::primary());
    let fresh = encode_with(&mut Encoder::new(), &a, EncodeConfig::primary());
    assert_eq!(again, fresh);
    assert_eq!(first, fresh);
    // The B block's history must not leak into a tiny call either.
    let tiny = encode_with(&mut enc, b"abcabc", EncodeConfig::primary());
    assert_eq!(tiny.0.outcome, Outcome::Stored(StoredReason::Tiny));
}

#[test]
fn period_65536_never_emits_distance_65536() {
    let period = noise(65_536, 0x5eed);
    let input: Vec<u8> = period
        .iter()
        .copied()
        .cycle()
        .take(2 * 65_536 + 64)
        .collect();
    let (r, p) = encode_with(&mut Encoder::new(), &input, EncodeConfig::primary());
    match r.outcome {
        Outcome::Lz => {
            assert_valid(&p, &input);
            assert!(distances(&p).iter().all(|&d| (1..=WINDOW).contains(&d)));
        }
        other => assert!(
            matches!(
                other,
                Outcome::Stored(StoredReason::NotSmaller | StoredReason::CandidateOverflow)
            ),
            "{other:?}"
        ),
    }
}

#[test]
fn period_65535_matches_at_window_edge() {
    let period = noise(65_535, 0xabcd);
    let input: Vec<u8> = period
        .iter()
        .copied()
        .cycle()
        .take(2 * 65_535 + 64)
        .collect();
    let (_, p) = encode_lz(&input, EncodeConfig::primary());
    let ds = distances(&p);
    assert!(ds.contains(&WINDOW), "{ds:?}");
    assert!(ds.iter().all(|&d| (1..=WINDOW).contains(&d)));
}

#[test]
fn lowered_fuel_abandons_candidate() {
    let cfg = EncodeConfig {
        fuel_override: Some(8),
        ..EncodeConfig::primary()
    };
    assert!(cfg.is_test_injected());
    let (r, _) = encode_with(&mut Encoder::new(), &repeated(4096), cfg);
    assert_eq!(r.outcome, Outcome::Stored(StoredReason::FuelExhausted));
    assert_eq!(r.payload_len, 0);
    assert_eq!(r.parse_cost, 0);
    assert!(r.counters.comparisons <= 8);
}

#[test]
fn lowered_candidate_cap_abandons_candidate() {
    let cfg = EncodeConfig {
        candidate_cap_override: Some(4),
        ..EncodeConfig::primary()
    };
    assert!(cfg.is_test_injected());
    let (r, _) = encode_with(&mut Encoder::new(), &repeated(4096), cfg);
    assert_eq!(r.outcome, Outcome::Stored(StoredReason::CandidateOverflow));
    assert_eq!(r.payload_len, 0);
    assert_eq!(r.parse_cost, 0);
}

#[test]
fn evidence_configs_are_not_injected() {
    assert!(!EncodeConfig::primary().is_test_injected());
    assert!(!EncodeConfig::ablation_p1().is_test_injected());
}

#[test]
fn one_mebibyte_input_within_budget() {
    let input: Vec<u8> = b"wxyz".iter().copied().cycle().take(MAX_RAW).collect();
    let (r, p) = encode_lz(&input, EncodeConfig::primary());
    assert!(r.capacities.total() <= ENCODER_BUDGET_AT_MAX);
    assert!(2 * p.len() <= input.len());
}

// Correction controls: six cases.
#[test]
fn config_that_widens_frozen_limits_is_rejected_before_allocation() {
    let input = repeated(4096);
    let n = input.len();
    let bad = [
        EncodeConfig {
            probes: 8,
            ..EncodeConfig::primary()
        },
        EncodeConfig {
            candidate_cap_override: Some(n + 1),
            ..EncodeConfig::primary()
        },
        EncodeConfig {
            candidate_cap_override: Some(usize::MAX),
            ..EncodeConfig::primary()
        },
        EncodeConfig {
            fuel_override: Some(32 * n as u64 + 1),
            ..EncodeConfig::primary()
        },
    ];
    for cfg in bad {
        let mut cand = Vec::new();
        let r = Encoder::new().encode(&input, &cfg, &mut cand);
        assert!(
            matches!(r, Err(EncodeError::InvalidConfig(_))),
            "{cfg:?}: {r:?}"
        );
        assert_eq!(cand.capacity(), 0);
    }
}

#[test]
fn reused_large_candidate_never_exceeds_block_cap() {
    let mut enc = Encoder::new();
    let mut cand = Vec::new();
    enc.encode(&repeated(65_536), &EncodeConfig::primary(), &mut cand)
        .unwrap();
    let small = repeated(300);
    let r = enc
        .encode(&small, &EncodeConfig::primary(), &mut cand)
        .unwrap();
    assert!(cand.capacity() <= small.len());
    assert_eq!(r.capacities.candidate_bytes, cand.capacity());
    let tiny = enc
        .encode(b"abc", &EncodeConfig::primary(), &mut cand)
        .unwrap();
    assert!(cand.capacity() <= 3);
    assert_eq!(tiny.capacities.candidate_bytes, cand.capacity());
}

#[test]
fn each_inserted_position_is_hashed_once() {
    let input = repeated(5000);
    let (r, _) = encode_with(&mut Encoder::new(), &input, EncodeConfig::primary());
    assert_eq!(r.counters.hashes, r.counters.insertions);
}

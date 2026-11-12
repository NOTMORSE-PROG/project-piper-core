//! Container-level behaviour of the selective LZ mode.

use std::io::{Cursor, Read};

use piper_core::{
    CoreError, DecodeOptions, EncodeMode, EncodeOptions, compress, decompress, encoder_capacity,
};
use piper_format::{
    CodecId, ContainerReader, DEFAULT_BLOCK_SIZE, FORMAT_VERSION, FormatError, MAGIC,
    MAX_BLOCK_SIZE, MAX_LZ_RAW_LEN, Record,
};
use sha2::{Digest, Sha256};

const GOLDEN_INPUT: &[u8] = b"ABCDABCDABCD12345";
// Four literals, an 8-byte match at distance 4, then the five trailing literals.
const GOLDEN_PAYLOAD: [u8; 13] = [
    0x44, b'A', b'B', b'C', b'D', 0x04, 0x00, 0x50, b'1', b'2', b'3', b'4', b'5',
];

fn lz_options(block_size: u32) -> EncodeOptions {
    EncodeOptions {
        block_size,
        mode: EncodeMode::SelectiveLz,
    }
}

fn encode_with(input: impl Read, block_size: u32) -> Vec<u8> {
    let mut encoded = Vec::new();
    compress(input, &mut encoded, lz_options(block_size)).unwrap();
    encoded
}

fn encode(data: &[u8], block_size: u32) -> Vec<u8> {
    encode_with(Cursor::new(data), block_size)
}

fn decode(container: &[u8], max_output_size: Option<u64>) -> (Result<(), CoreError>, Vec<u8>) {
    let mut output = Vec::new();
    let result = decompress(
        Cursor::new(container),
        &mut output,
        DecodeOptions { max_output_size },
    )
    .map(|_| ());
    (result, output)
}

fn frames(container: &[u8]) -> Vec<(CodecId, u32, Vec<u8>)> {
    let mut reader = ContainerReader::new(Cursor::new(container)).unwrap();
    let mut frames = Vec::new();
    while let Record::Data {
        codec,
        raw_len,
        payload,
    } = reader.next_record().unwrap()
    {
        frames.push((codec, raw_len, payload));
    }
    frames
}

fn codecs(container: &[u8]) -> Vec<CodecId> {
    frames(container).into_iter().map(|frame| frame.0).collect()
}

fn round_trips(data: &[u8], container: &[u8]) {
    let (result, output) = decode(container, Some(data.len() as u64));
    result.unwrap();
    assert_eq!(output, data);
}

fn compressible(len: usize) -> Vec<u8> {
    b"the quick brown fox jumps over the lazy dog; "
        .iter()
        .copied()
        .cycle()
        .take(len)
        .collect()
}

fn incompressible(len: usize) -> Vec<u8> {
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

fn header(block_size: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&MAGIC);
    bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&block_size.to_le_bytes());
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes
}

// Data tag 0x01 and end tag 0xff are fixed by the v1 wire format.
fn lz_frame(raw_len: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x01, CodecId::Lz as u8];
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&raw_len.to_le_bytes());
    bytes.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

fn trailer(original: &[u8]) -> Vec<u8> {
    let digest: [u8; 32] = Sha256::digest(original).into();
    let mut bytes = vec![0xff];
    bytes.extend_from_slice(&(original.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&digest);
    bytes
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
fn golden_lz_container_is_exact() {
    let container = encode(GOLDEN_INPUT, DEFAULT_BLOCK_SIZE);

    let mut expected = header(DEFAULT_BLOCK_SIZE);
    expected.extend_from_slice(&lz_frame(17, &GOLDEN_PAYLOAD));
    expected.extend_from_slice(&trailer(GOLDEN_INPUT));
    assert_eq!(container.len(), 86);
    assert_eq!(container, expected);
    round_trips(GOLDEN_INPUT, &container);
}

#[test]
fn golden_input_stored_container_is_four_bytes_larger() {
    let mut stored = Vec::new();
    compress(
        Cursor::new(GOLDEN_INPUT),
        &mut stored,
        EncodeOptions::default(),
    )
    .unwrap();
    assert_eq!(stored.len(), 90);
    assert_eq!(stored[21], CodecId::Stored as u8);
    assert_eq!(
        encode(GOLDEN_INPUT, DEFAULT_BLOCK_SIZE).len() + 4,
        stored.len()
    );
}

#[test]
fn overlapping_matches_at_distances_one_and_two() {
    // The second byte position already repeats the first one or two bytes, so the
    // first match copies from output it is still producing.
    let cases: [(&[u8], usize, [u8; 2]); 2] = [
        (
            b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA0123456789",
            2,
            [1, 0],
        ),
        (
            b"ABABABABABABABABABABABABABABABABABABABAB0123456789",
            3,
            [2, 0],
        ),
    ];
    for (data, offset_at, offset) in cases {
        let container = encode(data, DEFAULT_BLOCK_SIZE);
        let frames = frames(&container);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].0, CodecId::Lz);
        assert_eq!(frames[0].2[offset_at..offset_at + 2], offset);
        round_trips(data, &container);
    }
}

#[test]
fn identical_blocks_encode_identically() {
    // Blocks are independent: tables reset per block and no history crosses a
    // frame boundary, so a repeated block must produce the same payload.
    let block = compressible(4096);
    let data = [block.as_slice(), block.as_slice()].concat();
    let container = encode(&data, 4096);
    let frames = frames(&container);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].0, CodecId::Lz);
    assert_eq!(frames[0], frames[1]);
    round_trips(&data, &container);
}

#[test]
fn mixed_lz_and_stored_frames_round_trip() {
    let data = [compressible(64), incompressible(64), compressible(64)].concat();
    let container = encode(&data, 64);
    assert_eq!(
        codecs(&container),
        [CodecId::Lz, CodecId::Stored, CodecId::Lz]
    );
    round_trips(&data, &container);
}

#[test]
fn final_short_block_is_framed_separately() {
    let data = compressible(65_536 + 100);
    let container = encode(&data, 65_536);
    let frames = frames(&container);
    let raw_lens: Vec<u32> = frames.iter().map(|frame| frame.1).collect();
    assert_eq!(raw_lens, [65_536, 100]);
    assert!(frames.iter().all(|frame| frame.0 == CodecId::Lz));
    round_trips(&data, &container);
}

#[test]
fn fragmented_reads_frame_each_read() {
    let data = compressible(16_384);

    // Seven-byte reads stay under the 13-byte LZ minimum, so every frame is stored.
    let container = encode_with(
        ShortReader {
            data: &data,
            max_read: 7,
        },
        DEFAULT_BLOCK_SIZE,
    );
    let codecs_7 = codecs(&container);
    assert_eq!(codecs_7.len(), data.len().div_ceil(7));
    assert!(codecs_7.iter().all(|&codec| codec == CodecId::Stored));
    round_trips(&data, &container);

    let container = encode_with(
        ShortReader {
            data: &data,
            max_read: 4096,
        },
        DEFAULT_BLOCK_SIZE,
    );
    assert_eq!(codecs(&container), [CodecId::Lz; 4]);
    round_trips(&data, &container);
}

#[test]
fn tiny_and_incompressible_blocks_are_stored() {
    let tiny = b"twelve bytes";
    let container = encode(tiny, DEFAULT_BLOCK_SIZE);
    assert_eq!(codecs(&container), [CodecId::Stored]);
    round_trips(tiny, &container);

    let noise = incompressible(256);
    let container = encode(&noise, DEFAULT_BLOCK_SIZE);
    assert_eq!(codecs(&container), [CodecId::Stored]);
    round_trips(&noise, &container);
}

#[test]
fn lz_capacity_plan_matches_frozen_bounds() {
    let at_max = encoder_capacity(lz_options(MAX_LZ_RAW_LEN)).unwrap();
    assert_eq!(at_max.input_buffer_bytes, 1_048_576);
    assert_eq!(at_max.candidate_buffer_bytes, 1_048_576);
    assert_eq!(at_max.fixed_state_upper_bound_bytes, 540_672);
    assert_eq!(
        at_max.input_buffer_bytes + at_max.algorithm_temporary_bytes(),
        2_637_824
    );

    let small = encoder_capacity(lz_options(4096)).unwrap();
    assert_eq!(small.input_buffer_bytes, 4096);
    assert_eq!(small.candidate_buffer_bytes, 4096);
    assert_eq!(small.fixed_state_upper_bound_bytes, 540_672);

    assert!(matches!(
        encoder_capacity(lz_options(MAX_LZ_RAW_LEN + 1)),
        Err(CoreError::LzBlockSize(1_048_577))
    ));
}

#[test]
fn oversized_lz_block_fails_before_any_output() {
    let mut output = Vec::new();
    let result = compress(
        Cursor::new(GOLDEN_INPUT),
        &mut output,
        lz_options(MAX_LZ_RAW_LEN + 1),
    );
    assert!(matches!(result, Err(CoreError::LzBlockSize(_))));
    assert!(output.is_empty());
}

#[test]
fn malformed_lz_frames_emit_nothing() {
    let p = GOLDEN_PAYLOAD;
    let cases: [(&str, Vec<u8>); 7] = [
        ("zero offset", [&p[..5], &[0x00, 0x00], &p[7..]].concat()),
        (
            "offset beyond history",
            [&p[..5], &[0x05, 0x00], &p[7..]].concat(),
        ),
        ("nonzero final nibble", [&p[..7], &[0x51], &p[8..]].concat()),
        ("truncated offset", p[..6].to_vec()),
        ("missing final literals", p[..7].to_vec()),
        (
            "final literals overrun",
            [&p[..7], &[0x60], b"123456"].concat(),
        ),
        (
            "final literals underrun",
            [&p[..7], &[0x40], b"1234"].concat(),
        ),
    ];
    for (name, payload) in cases {
        let mut container = header(DEFAULT_BLOCK_SIZE);
        container.extend_from_slice(&lz_frame(17, &payload));
        container.extend_from_slice(&trailer(GOLDEN_INPUT));
        let (result, output) = decode(&container, None);
        assert!(matches!(result, Err(CoreError::LzMalformed(_))), "{name}");
        assert!(output.is_empty(), "{name}");
    }
}

#[test]
fn output_limit_is_enforced_on_a_later_frame() {
    let data = compressible(128);
    let container = encode(&data, 64);
    assert_eq!(codecs(&container), [CodecId::Lz, CodecId::Lz]);
    let (result, output) = decode(&container, Some(100));
    assert!(matches!(
        result,
        Err(CoreError::OutputLimitExceeded { limit: 100 })
    ));
    assert_eq!(output, data[..64]);
}

#[test]
fn oversized_lz_declaration_is_rejected_without_an_output_limit() {
    // A 64 MiB header must not let an LZ frame claim more than 1 MiB.
    let mut container = header(MAX_BLOCK_SIZE);
    container.extend_from_slice(&lz_frame(MAX_LZ_RAW_LEN + 1, &GOLDEN_PAYLOAD));
    let (result, output) = decode(&container, None);
    assert!(matches!(
        result,
        Err(CoreError::Format(FormatError::InvalidFrameLength { .. }))
    ));
    assert!(output.is_empty());
}

#[test]
fn corrupted_trailer_digest_is_detected() {
    let mut container = encode(GOLDEN_INPUT, DEFAULT_BLOCK_SIZE);
    let last = container.len() - 1;
    container[last] ^= 0x01;
    let (result, _) = decode(&container, None);
    assert!(matches!(result, Err(CoreError::ChecksumMismatch)));
}

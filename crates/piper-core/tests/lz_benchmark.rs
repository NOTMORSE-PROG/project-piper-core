//! Complete-container checks for the two fixed LZ searches.
#![cfg(feature = "benchmark-ablation")]

use std::io::{self, Read, Write};

use piper_core::{
    CoreError, DecodeOptions, EncodeMode, EncodeOptions, LzSearch, compress, compress_lz_benchmark,
    decompress,
};
use piper_format::{CodecId, ContainerReader, DEFAULT_BLOCK_SIZE, FormatError, Record};
use sha2::{Digest, Sha256};

const B: usize = 1 << 20;
const GOLDEN: &str = concat!(
    "50495045520d0a1a01000000000010000000000001020000110000000d000000",
    "44414243440400503132333435ff1100000000000000",
    "579b747a76692d91c6e142111d1accfd1ff90906ce449d99eb3e124831a04110"
);

fn cycle(n: usize) -> Vec<u8> {
    b"abcd".iter().copied().cycle().take(n).collect()
}

fn fixtures() -> Vec<Vec<u8>> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let random: Vec<u8> = (0..B)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state.to_be_bytes()[0]
        })
        .collect();
    let mut mixed = cycle(B);
    mixed.extend_from_slice(&random);
    mixed.extend(cycle(B));
    vec![
        vec![],
        vec![b'A'],
        cycle(12),
        cycle(13),
        b"ABCDABCDABCD12345".to_vec(),
        cycle(B - 1),
        cycle(B),
        cycle(B + 1),
        mixed,
        random,
    ]
}

fn roundtrip(
    reader: impl Read,
    data: &[u8],
    search: Option<LzSearch>,
    expected: &[usize],
    stored: bool,
) -> Vec<u8> {
    let mut encoded = Vec::new();
    match search {
        None => compress(
            reader,
            &mut encoded,
            EncodeOptions {
                block_size: DEFAULT_BLOCK_SIZE,
                mode: EncodeMode::SelectiveLz,
            },
        ),
        Some(choice) => compress_lz_benchmark(reader, &mut encoded, DEFAULT_BLOCK_SIZE, choice),
    }
    .unwrap();
    let mut restored = Vec::new();
    let result = decompress(
        encoded.as_slice(),
        &mut restored,
        DecodeOptions {
            max_output_size: Some(data.len() as u64),
        },
    )
    .unwrap();
    assert_eq!(restored, data);
    assert_eq!(result.sha256.as_slice(), Sha256::digest(data).as_slice());
    let mut frames = ContainerReader::new(encoded.as_slice()).unwrap();
    let mut lengths = Vec::new();
    let mut total = 61;
    while let Record::Data {
        codec,
        raw_len,
        payload,
    } = frames.next_record().unwrap()
    {
        let n = raw_len as usize;
        lengths.push(n);
        match codec {
            CodecId::Stored => assert_eq!(payload.len(), n),
            CodecId::Lz => assert!(!stored && payload.len() < n),
            CodecId::Rle => panic!("unexpected RLE frame in LZ mode"),
        }
        total += 12 + payload.len();
    }
    assert_eq!(lengths, expected);
    assert_eq!(total, encoded.len());
    encoded
}

#[test]
fn fixed_searches_preserve_framing_and_repeatability() {
    for (i, data) in fixtures().into_iter().enumerate() {
        let lengths: Vec<_> = data.chunks(B).map(<[u8]>::len).collect();
        let run = |choice| roundtrip(data.as_slice(), &data, choice, &lengths, i == 9);
        let production = run(None);
        assert_eq!(run(Some(LzSearch::Primary16)), production);
        let first = run(Some(LzSearch::Ablation1));
        assert_eq!(run(Some(LzSearch::Ablation1)), first);
        if i == 4 {
            assert_eq!(hex::encode(&production), GOLDEN);
        }
    }
}

struct Short<'a>(&'a [u8]);
impl Read for Short<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let bound = out.len().min(7);
        self.0.read(&mut out[..bound])
    }
}

#[test]
fn short_reads_have_identical_boundaries() {
    let data = cycle(21);
    let run = |search| roundtrip(Short(&data), &data, search, &[7, 7, 7], false);
    let production = run(None);
    assert_eq!(run(Some(LzSearch::Primary16)), production);
    run(Some(LzSearch::Ablation1));
}

struct FailedRead(usize);
impl Read for FailedRead {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        self.0 += 1;
        Err(io::Error::other("injected read"))
    }
}

struct InterruptedHeader(Vec<u8>);
impl Write for InterruptedHeader {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let available = 5 - self.0.len();
        if available == 0 {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "injected write"));
        }
        let count = available.min(bytes.len());
        self.0.extend_from_slice(&bytes[..count]);
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn invalid_configuration_and_io_preserve_output_boundaries() {
    let header = hex::decode(&GOLDEN[..40]).unwrap();
    for search in [LzSearch::Primary16, LzSearch::Ablation1] {
        let mut reader = FailedRead(0);
        let mut out = Vec::new();
        let error = compress_lz_benchmark(&mut reader, &mut out, 0, search).unwrap_err();
        assert!(matches!(
            error,
            CoreError::Format(FormatError::InvalidBlockSize(0))
        ));
        let error = compress_lz_benchmark(&mut reader, &mut out, DEFAULT_BLOCK_SIZE + 1, search)
            .unwrap_err();
        assert!(matches!(error, CoreError::LzBlockSize(1_048_577)));
        assert!(out.is_empty() && reader.0 == 0);
        let error =
            compress_lz_benchmark(&mut reader, &mut out, DEFAULT_BLOCK_SIZE, search).unwrap_err();
        assert!(
            matches!(error,CoreError::Format(FormatError::Io(e)) if e.kind()==io::ErrorKind::Other && e.to_string()=="injected read")
        );
        assert_eq!(out, header);
        assert_eq!(reader.0, 1);
        let mut prefix = InterruptedHeader(Vec::new());
        let error = compress_lz_benchmark(&mut reader, &mut prefix, DEFAULT_BLOCK_SIZE, search)
            .unwrap_err();
        assert!(
            matches!(error,CoreError::Format(FormatError::Io(e)) if e.kind()==io::ErrorKind::BrokenPipe && e.to_string()=="injected write")
        );
        assert_eq!(prefix.0, header[..5]);
        assert_eq!(reader.0, 1);
    }
}

//! Integration coverage for fragmented `Read` implementations.

use std::io::{self, Cursor, Read};

use piper_core::{DecodeOptions, EncodeMode, EncodeOptions, compress, decompress};

struct ShortReader<R> {
    inner: R,
    maximum: usize,
}

impl<R: Read> Read for ShortReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let limit = buffer.len().min(self.maximum);
        self.inner.read(&mut buffer[..limit])
    }
}

#[test]
fn works_with_fragmented_stream_reads() {
    let original: Vec<u8> = (0..100_000)
        .map(|index| u8::try_from(index % 239).unwrap())
        .collect();
    for mode in [EncodeMode::Stored, EncodeMode::ScoutRle] {
        let mut archive = Vec::new();
        compress(
            ShortReader {
                inner: Cursor::new(&original),
                maximum: 7,
            },
            &mut archive,
            EncodeOptions {
                block_size: 4096,
                mode,
            },
        )
        .unwrap();

        let mut restored = Vec::new();
        decompress(
            ShortReader {
                inner: Cursor::new(archive),
                maximum: 3,
            },
            &mut restored,
            DecodeOptions::default(),
        )
        .unwrap();

        assert_eq!(restored, original);
    }
}

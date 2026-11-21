//! Fixed level-nine LZ4 frame comparator.

use std::io::{Cursor, Read, Write};

use anyhow::{Context, Result, ensure};
use lz4::{BlockMode, BlockSize, ContentChecksum, Decoder, EncoderBuilder, liblz4::BlockChecksum};

use super::{BufferLimit, QUALIFICATION_BLOCK, Trial, qualified_capacity, timed_buffer};

pub(super) fn encode(data: &[u8], output: &mut [u8]) -> Result<usize> {
    let mut encoder = EncoderBuilder::new()
        .block_size(BlockSize::Max1MB)
        .block_mode(BlockMode::Linked)
        .block_checksum(BlockChecksum::NoBlockChecksum)
        .checksum(ContentChecksum::ChecksumEnabled)
        .level(9)
        .content_size(data.len() as u64)
        .favor_dec_speed(false)
        .auto_flush(false)
        .build(Cursor::new(output))?;
    encoder.write_all(data)?;
    let (sink, status) = encoder.finish();
    status?;
    Ok(usize::try_from(sink.position())?)
}

fn word(input: &mut &[u8]) -> Result<u32> {
    let (value, rest) = input
        .split_first_chunk::<4>()
        .context("incomplete LZ4 frame word")?;
    *input = rest;
    Ok(u32::from_le_bytes(*value))
}

/// Check the frozen framing before giving the immutable bytes to a native reader.
pub(super) fn inspect(encoded: &[u8], length: usize, independent: bool) -> Result<usize> {
    ensure!(
        encoded.len() <= qualified_capacity(length)?,
        "oversize LZ4 frame"
    );
    let mut input = encoded;
    ensure!(word(&mut input)? == 0x184d_2204, "unexpected LZ4 magic");
    let (descriptor, rest) = input
        .split_first_chunk::<2>()
        .context("incomplete LZ4 descriptor")?;
    input = rest;
    let has_size = !independent && length != 0;
    let flags = 0x44 | if independent { 0x20 } else { 0 } | if has_size { 8 } else { 0 };
    ensure!(
        *descriptor == [flags, 0x60],
        "unexpected LZ4 flags or block size"
    );
    if has_size {
        let (size, rest) = input
            .split_first_chunk::<8>()
            .context("missing LZ4 content size")?;
        ensure!(
            u64::from_le_bytes(*size) == length as u64,
            "LZ4 content size differs"
        );
        input = rest;
    }
    let (_, rest) = input.split_first().context("missing LZ4 header checksum")?;
    input = rest;
    let blocks = length.div_ceil(QUALIFICATION_BLOCK);
    for _ in 0..blocks {
        let size = (word(&mut input)? & 0x7fff_ffff) as usize;
        ensure!(
            (1..=QUALIFICATION_BLOCK).contains(&size),
            "invalid LZ4 block length"
        );
        input = input.get(size..).context("truncated LZ4 block")?;
    }
    ensure!(
        word(&mut input)? == 0 && input.len() == 4,
        "incomplete or trailing LZ4 frame"
    );
    Ok(blocks)
}

pub(super) fn decode(encoded: &[u8], output: &mut [u8]) -> Result<usize> {
    let mut decoder = Decoder::new(Cursor::new(encoded))?;
    decoder.read_exact(output)?;
    ensure!(decoder.read(&mut [0])? == 0, "excess decoded LZ4 bytes");
    let (reader, status) = decoder.finish();
    status?;
    ensure!(
        reader.position() == encoded.len() as u64,
        "LZ4 input was not consumed"
    );
    Ok(output.len())
}

pub(super) fn trial(data: &[u8]) -> Result<Trial> {
    ensure!(lz4::version() == 11000, "unexpected linked LZ4 version");
    let limit = qualified_capacity(data.len())?;
    let (encoded, encode_elapsed) =
        timed_buffer(BufferLimit::AtMost(limit), |out| encode(data, out))?;
    inspect(&encoded, data.len(), false)?;
    let (decoded, decode_elapsed) = timed_buffer(BufferLimit::Exactly(data.len()), |out| {
        decode(&encoded, out)
    })?;
    Ok(Trial {
        encoded,
        decoded,
        encode_elapsed,
        decode_elapsed,
    })
}

#[cfg(all(test, not(feature = "benchmark-ablation")))]
mod tests {
    use super::*;
    use std::{fs, io, path::PathBuf};

    const B: usize = QUALIFICATION_BLOCK;

    fn fixtures() -> Vec<Vec<u8>> {
        let cycle = |n| b"abcd".iter().copied().cycle().take(n).collect::<Vec<_>>();
        let mut state = 42_u32;
        let random: Vec<u8> = (0..B)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                state.to_be_bytes()[0]
            })
            .collect();
        let mut mixed = cycle(B);
        mixed.extend_from_slice(&random);
        mixed.extend(cycle(B));
        vec![
            vec![],
            vec![b'A'],
            cycle(B - 1),
            cycle(B),
            cycle(B + 1),
            mixed,
            random,
        ]
    }

    fn checked_decode(frame: &[u8], n: usize) -> Result<Vec<u8>> {
        inspect(frame, n, false)?;
        let mut output = vec![0; n];
        decode(frame, &mut output)?;
        Ok(output)
    }

    struct FailedSource;
    impl Read for FailedSource {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("injected input error"))
        }
    }

    #[test]
    fn level_nine_frames_and_errors() {
        let mut saved = Vec::new();
        for (index, input) in fixtures().into_iter().enumerate() {
            let first = trial(&input).unwrap();
            let second = trial(&input).unwrap();
            assert_eq!(first.decoded, input);
            assert_eq!(second.decoded, input);
            let hash = crate::sha256_hex(&input);
            assert_eq!(crate::sha256_hex(&first.decoded), hash);
            assert_eq!(crate::sha256_hex(&second.decoded), hash);
            assert_eq!(first.encoded, second.encoded);
            if index == 6 {
                assert_eq!(first.encoded.len(), B + 27);
                assert_ne!(first.encoded[18] & 0x80, 0);
            }
            if index == 3 {
                saved = first.encoded;
            }
        }
        let changed = |pos: usize, mask: u8| {
            let mut f = saved.clone();
            f[pos] ^= mask;
            f
        };
        let mut too_large = saved.clone();
        too_large[15..19].copy_from_slice(&1_048_577_u32.to_le_bytes());
        for (frame, n) in [
            (saved[..6].to_vec(), B),
            (saved[..saved.len() - 1].to_vec(), B),
            (changed(14, 1), B),
            (changed(saved.len() - 1, 1), B),
            (changed(6, 1), B),
            (changed(5, 0x10), B),
            (changed(4, 1), B),
            (too_large, B),
            ([saved.as_slice(), &[0]].concat(), B),
            ([saved.as_slice(), saved.as_slice()].concat(), B),
            (saved.clone(), B - 1),
            (saved.clone(), B + 1),
        ] {
            assert!(checked_decode(&frame, n).is_err());
        }
        assert!(encode(&[], &mut [0; 7]).is_err());
        let mut premature = Decoder::new(io::empty()).unwrap();
        assert_eq!(premature.read(&mut [0]).unwrap(), 0);
        assert!(premature.finish().1.is_err());
        let mut error = Decoder::new(FailedSource).unwrap();
        assert_eq!(
            error.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::Other
        );
        assert!(decode(&saved, &mut vec![0; B - 1]).is_err());
        assert!(decode(&saved, &mut vec![0; B + 1]).is_err());
    }

    #[test]
    #[ignore = "emits interoperability inputs into an explicitly supplied directory"]
    fn emit_reference_inputs() {
        let dir = PathBuf::from(
            std::env::var_os("PIPER_REFERENCE_OUTPUT").expect("set PIPER_REFERENCE_OUTPUT"),
        );
        fs::create_dir(&dir).unwrap();
        for (i, input) in fixtures().into_iter().enumerate() {
            let mut frame = vec![0; qualified_capacity(input.len()).unwrap()];
            let size = encode(&input, &mut frame).unwrap();
            fs::write(dir.join(format!("input-{i}.bin")), input).unwrap();
            fs::write(dir.join(format!("frame-{i}.lz4")), &frame[..size]).unwrap();
        }
    }
}

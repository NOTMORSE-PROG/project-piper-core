//! Framing for the experimental `.piper` container.
//!
//! The v1 laboratory format is intentionally small. It supports bounded data
//! frames and an end record containing the original length and SHA-256 digest.
//! Compression models belong in `piper-core`; this crate only owns bytes on the
//! wire.

use std::io::{self, Read, Write};

use thiserror::Error;

/// Eight-byte signature at the start of every Piper v1 stream.
pub const MAGIC: [u8; 8] = *b"PIPER\r\n\x1a";
/// Current experimental wire-format version.
pub const FORMAT_VERSION: u16 = 1;
/// Default uncompressed block size (1 MiB).
pub const DEFAULT_BLOCK_SIZE: u32 = 1024 * 1024;
/// Hard decoder allocation limit for one block (64 MiB).
pub const MAX_BLOCK_SIZE: u32 = 64 * 1024 * 1024;
/// Largest raw block an LZ frame may declare (1 MiB), whatever the header's
/// block size. The LZ codec's buffers are sized for this bound.
pub const MAX_LZ_RAW_LEN: u32 = 1024 * 1024;

const DATA_TAG: u8 = 0x01;
const END_TAG: u8 = 0xff;
const HEADER_RESERVED: u32 = 0;
const HEADER_FLAGS: u16 = 0;
const FRAME_FLAGS: u16 = 0;

/// Codec identifier carried by each data frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CodecId {
    /// Payload bytes are stored verbatim.
    Stored = 0,
    /// Payload uses Piper's bounded selective run-length packet grammar.
    Rle = 1,
    /// Payload is a strict LZ4-block-grammar sequence stream, strictly smaller
    /// than the raw block and at most [`MAX_LZ_RAW_LEN`] raw bytes.
    Lz = 2,
}

impl TryFrom<u8> for CodecId {
    type Error = FormatError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Stored),
            1 => Ok(Self::Rle),
            2 => Ok(Self::Lz),
            other => Err(FormatError::UnsupportedCodec(other)),
        }
    }
}

/// Fixed stream header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Maximum uncompressed bytes in one data frame.
    pub block_size: u32,
}

/// Final stream metadata used to verify a complete decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trailer {
    /// Total number of uncompressed bytes.
    pub original_size: u64,
    /// SHA-256 digest of the original byte stream.
    pub sha256: [u8; 32],
}

/// One decoded container record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// Encoded data block.
    Data {
        /// Codec required to interpret `payload`.
        codec: CodecId,
        /// Expected uncompressed block length.
        raw_len: u32,
        /// Encoded block bytes.
        payload: Vec<u8>,
    },
    /// End-of-stream metadata.
    End(Trailer),
}

/// Format and I/O errors detected while reading or writing a container.
#[derive(Debug, Error)]
pub enum FormatError {
    /// Underlying reader or writer failed.
    #[error("container I/O failed: {0}")]
    Io(#[from] io::Error),
    /// File signature is not Piper.
    #[error("invalid Piper magic bytes")]
    BadMagic,
    /// Decoder does not implement this format version.
    #[error("unsupported Piper format version {0}")]
    UnsupportedVersion(u16),
    /// Reserved header or frame fields were nonzero.
    #[error("unsupported nonzero flags or reserved fields")]
    UnsupportedFlags,
    /// Header declared an unsafe block size.
    #[error("invalid block size {0}; expected 1..={MAX_BLOCK_SIZE}")]
    InvalidBlockSize(u32),
    /// Record tag is unknown.
    #[error("unknown record tag 0x{0:02x}")]
    UnknownRecord(u8),
    /// Frame codec is not implemented.
    #[error("unsupported codec id {0}")]
    UnsupportedCodec(u8),
    /// Frame lengths are invalid or exceed the declared bound.
    #[error(
        "invalid frame lengths: raw={raw_len}, encoded={encoded_len}, block_limit={block_size}"
    )]
    InvalidFrameLength {
        /// Declared uncompressed length.
        raw_len: u32,
        /// Declared encoded length.
        encoded_len: u32,
        /// Header block limit.
        block_size: u32,
    },
    /// A record appeared after the end trailer.
    #[error("trailing bytes after Piper end record")]
    TrailingData,
    /// Writer was finalized or reader reached its trailer already.
    #[error("container stream has already finished")]
    AlreadyFinished,
}

/// Streaming container writer.
pub struct ContainerWriter<W: Write> {
    inner: W,
    header: Header,
    finished: bool,
}

impl<W: Write> ContainerWriter<W> {
    /// Write a new container header.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidBlockSize`] for an unsafe block size or an
    /// I/O error if the header cannot be written.
    pub fn new(mut inner: W, block_size: u32) -> Result<Self, FormatError> {
        validate_block_size(block_size)?;
        inner.write_all(&MAGIC)?;
        write_u16(&mut inner, FORMAT_VERSION)?;
        write_u16(&mut inner, HEADER_FLAGS)?;
        write_u32(&mut inner, block_size)?;
        write_u32(&mut inner, HEADER_RESERVED)?;
        Ok(Self {
            inner,
            header: Header { block_size },
            finished: false,
        })
    }

    /// Return the header written for this stream.
    pub fn header(&self) -> Header {
        self.header
    }

    /// Write one bounded encoded block.
    ///
    /// # Errors
    ///
    /// Returns an error when the writer is finished, frame lengths violate the
    /// header/format bounds, or the underlying writer fails.
    pub fn write_data(
        &mut self,
        codec: CodecId,
        raw_len: u32,
        payload: &[u8],
    ) -> Result<(), FormatError> {
        if self.finished {
            return Err(FormatError::AlreadyFinished);
        }
        let encoded_len =
            u32::try_from(payload.len()).map_err(|_| FormatError::InvalidFrameLength {
                raw_len,
                encoded_len: u32::MAX,
                block_size: self.header.block_size,
            })?;
        validate_frame_lengths(codec, raw_len, encoded_len, self.header.block_size)?;

        self.inner.write_all(&[DATA_TAG, codec as u8])?;
        write_u16(&mut self.inner, FRAME_FLAGS)?;
        write_u32(&mut self.inner, raw_len)?;
        write_u32(&mut self.inner, encoded_len)?;
        self.inner.write_all(payload)?;
        Ok(())
    }

    /// Write the final integrity trailer and return the underlying writer.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream was already finalized or the trailer
    /// cannot be written and flushed.
    pub fn finish(mut self, trailer: Trailer) -> Result<W, FormatError> {
        if self.finished {
            return Err(FormatError::AlreadyFinished);
        }
        self.inner.write_all(&[END_TAG])?;
        write_u64(&mut self.inner, trailer.original_size)?;
        self.inner.write_all(&trailer.sha256)?;
        self.inner.flush()?;
        self.finished = true;
        Ok(self.inner)
    }
}

/// Streaming container reader with allocation bounds enforced before payloads
/// are allocated.
pub struct ContainerReader<R: Read> {
    inner: R,
    header: Header,
    finished: bool,
}

impl<R: Read> ContainerReader<R> {
    /// Parse and validate a container header.
    ///
    /// # Errors
    ///
    /// Returns an error for truncated I/O, invalid magic, unsupported version
    /// or flags, or a block size outside the format's allocation bound.
    pub fn new(mut inner: R) -> Result<Self, FormatError> {
        let mut magic = [0_u8; 8];
        inner.read_exact(&mut magic)?;
        if magic != MAGIC {
            return Err(FormatError::BadMagic);
        }

        let version = read_u16(&mut inner)?;
        if version != FORMAT_VERSION {
            return Err(FormatError::UnsupportedVersion(version));
        }
        let flags = read_u16(&mut inner)?;
        let block_size = read_u32(&mut inner)?;
        let reserved = read_u32(&mut inner)?;
        if flags != 0 || reserved != 0 {
            return Err(FormatError::UnsupportedFlags);
        }
        validate_block_size(block_size)?;

        Ok(Self {
            inner,
            header: Header { block_size },
            finished: false,
        })
    }

    /// Return the validated stream header.
    pub fn header(&self) -> Header {
        self.header
    }

    /// Read the next record. An end record is returned exactly once.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, truncated, unsupported, oversized, or
    /// trailing container data, and when called after the end record.
    pub fn next_record(&mut self) -> Result<Record, FormatError> {
        if self.finished {
            return Err(FormatError::AlreadyFinished);
        }

        let tag = read_u8(&mut self.inner)?;
        match tag {
            DATA_TAG => {
                let codec = CodecId::try_from(read_u8(&mut self.inner)?)?;
                let flags = read_u16(&mut self.inner)?;
                if flags != 0 {
                    return Err(FormatError::UnsupportedFlags);
                }
                let raw_len = read_u32(&mut self.inner)?;
                let encoded_len = read_u32(&mut self.inner)?;
                validate_frame_lengths(codec, raw_len, encoded_len, self.header.block_size)?;

                let mut payload = vec![0_u8; encoded_len as usize];
                self.inner.read_exact(&mut payload)?;
                Ok(Record::Data {
                    codec,
                    raw_len,
                    payload,
                })
            }
            END_TAG => {
                let trailer = Trailer {
                    original_size: read_u64(&mut self.inner)?,
                    sha256: read_array_32(&mut self.inner)?,
                };
                let mut extra = [0_u8; 1];
                if self.inner.read(&mut extra)? != 0 {
                    return Err(FormatError::TrailingData);
                }
                self.finished = true;
                Ok(Record::End(trailer))
            }
            other => Err(FormatError::UnknownRecord(other)),
        }
    }
}

fn validate_block_size(block_size: u32) -> Result<(), FormatError> {
    if block_size == 0 || block_size > MAX_BLOCK_SIZE {
        return Err(FormatError::InvalidBlockSize(block_size));
    }
    Ok(())
}

fn validate_frame_lengths(
    codec: CodecId,
    raw_len: u32,
    encoded_len: u32,
    block_size: u32,
) -> Result<(), FormatError> {
    let valid = raw_len > 0
        && raw_len <= block_size
        && encoded_len > 0
        && encoded_len <= MAX_BLOCK_SIZE
        && match codec {
            CodecId::Stored => encoded_len == raw_len,
            CodecId::Rle => encoded_len <= raw_len.saturating_add(raw_len.div_ceil(128)),
            // LZ frames exist only when they save bytes, so an equal or larger
            // payload is never valid, and the raw cap holds even under a 64 MiB header.
            CodecId::Lz => raw_len <= MAX_LZ_RAW_LEN && encoded_len < raw_len,
        };
    if valid {
        Ok(())
    } else {
        Err(FormatError::InvalidFrameLength {
            raw_len,
            encoded_len,
            block_size,
        })
    }
}

fn read_u8(reader: &mut impl Read) -> io::Result<u8> {
    let mut bytes = [0_u8; 1];
    reader.read_exact(&mut bytes)?;
    Ok(bytes[0])
}

fn read_u16(reader: &mut impl Read) -> io::Result<u16> {
    let mut bytes = [0_u8; 2];
    reader.read_exact(&mut bytes)?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32(reader: &mut impl Read) -> io::Result<u32> {
    let mut bytes = [0_u8; 4];
    reader.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64(reader: &mut impl Read) -> io::Result<u64> {
    let mut bytes = [0_u8; 8];
    reader.read_exact(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

fn read_array_32(reader: &mut impl Read) -> io::Result<[u8; 32]> {
    let mut bytes = [0_u8; 32];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn write_u16(writer: &mut impl Write, value: u16) -> io::Result<()> {
    writer.write_all(&value.to_le_bytes())
}

fn write_u32(writer: &mut impl Write, value: u32) -> io::Result<()> {
    writer.write_all(&value.to_le_bytes())
}

fn write_u64(writer: &mut impl Write, value: u64) -> io::Result<()> {
    writer.write_all(&value.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn records_round_trip() {
        let bytes = {
            let mut writer = ContainerWriter::new(Vec::new(), 16).unwrap();
            writer.write_data(CodecId::Stored, 5, b"hello").unwrap();
            writer
                .finish(Trailer {
                    original_size: 5,
                    sha256: [7; 32],
                })
                .unwrap()
        };

        let mut reader = ContainerReader::new(Cursor::new(bytes)).unwrap();
        assert_eq!(reader.header().block_size, 16);
        assert_eq!(
            reader.next_record().unwrap(),
            Record::Data {
                codec: CodecId::Stored,
                raw_len: 5,
                payload: b"hello".to_vec(),
            }
        );
        assert_eq!(
            reader.next_record().unwrap(),
            Record::End(Trailer {
                original_size: 5,
                sha256: [7; 32],
            })
        );
    }

    #[test]
    fn rle_records_preserve_independent_lengths() {
        let bytes = {
            let mut writer = ContainerWriter::new(Vec::new(), 16).unwrap();
            writer.write_data(CodecId::Rle, 8, &[0x86, b'A']).unwrap();
            writer
                .finish(Trailer {
                    original_size: 8,
                    sha256: [9; 32],
                })
                .unwrap()
        };

        let mut reader = ContainerReader::new(Cursor::new(bytes)).unwrap();
        assert_eq!(
            reader.next_record().unwrap(),
            Record::Data {
                codec: CodecId::Rle,
                raw_len: 8,
                payload: vec![0x86, b'A'],
            }
        );
    }

    #[test]
    fn rejects_oversized_header_before_allocating() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&MAGIC);
        bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&(MAX_BLOCK_SIZE + 1).to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());

        assert!(matches!(
            ContainerReader::new(Cursor::new(bytes)),
            Err(FormatError::InvalidBlockSize(_))
        ));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut bytes = ContainerWriter::new(Vec::new(), 16)
            .unwrap()
            .finish(Trailer {
                original_size: 0,
                sha256: [0; 32],
            })
            .unwrap();
        bytes.push(42);

        let mut reader = ContainerReader::new(Cursor::new(bytes)).unwrap();
        assert!(matches!(
            reader.next_record(),
            Err(FormatError::TrailingData)
        ));
    }

    #[test]
    fn rejects_unknown_codec_before_reading_payload() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&MAGIC);
        bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&16_u32.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&[DATA_TAG, 99]);

        let mut reader = ContainerReader::new(Cursor::new(bytes)).unwrap();
        assert!(matches!(
            reader.next_record(),
            Err(FormatError::UnsupportedCodec(99))
        ));
    }

    #[test]
    fn rejects_mismatched_stored_lengths_before_allocating() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&MAGIC);
        bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&16_u32.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&[DATA_TAG, CodecId::Stored as u8]);
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&4_u32.to_le_bytes());
        bytes.extend_from_slice(&MAX_BLOCK_SIZE.to_le_bytes());

        let mut reader = ContainerReader::new(Cursor::new(bytes)).unwrap();
        assert!(matches!(
            reader.next_record(),
            Err(FormatError::InvalidFrameLength { .. })
        ));
    }

    #[test]
    fn rejects_disproportionate_rle_length_before_allocating() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&MAGIC);
        bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&16_u32.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&[DATA_TAG, CodecId::Rle as u8]);
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&3_u32.to_le_bytes());

        let mut reader = ContainerReader::new(Cursor::new(bytes)).unwrap();
        assert!(matches!(
            reader.next_record(),
            Err(FormatError::InvalidFrameLength { .. })
        ));
    }

    fn frame_prefix(block_size: u32, codec: u8, raw_len: u32, encoded_len: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&MAGIC);
        bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&block_size.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&[DATA_TAG, codec]);
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&raw_len.to_le_bytes());
        bytes.extend_from_slice(&encoded_len.to_le_bytes());
        bytes
    }

    #[test]
    fn lz_records_round_trip() {
        // ABCDABCDABCD12345: four literals, an 8-byte match at distance 4, then
        // the five mandatory trailing literals.
        let payload = [
            0x44, b'A', b'B', b'C', b'D', 0x04, 0x00, 0x50, b'1', b'2', b'3', b'4', b'5',
        ];
        let bytes = {
            let mut writer = ContainerWriter::new(Vec::new(), 32).unwrap();
            writer.write_data(CodecId::Lz, 17, &payload).unwrap();
            writer
                .finish(Trailer {
                    original_size: 17,
                    sha256: [3; 32],
                })
                .unwrap()
        };
        assert_eq!(bytes.len(), 61 + 12 + payload.len());
        assert_eq!(bytes[21], 2);

        let mut reader = ContainerReader::new(Cursor::new(bytes)).unwrap();
        assert_eq!(
            reader.next_record().unwrap(),
            Record::Data {
                codec: CodecId::Lz,
                raw_len: 17,
                payload: payload.to_vec(),
            }
        );
    }

    #[test]
    fn rejects_invalid_lz_lengths_before_reading_payload() {
        // No payload bytes follow the frame header, so passing validation would
        // surface as an EOF error instead of a length error.
        let cases = [
            ("raw zero", 16, 0, 1),
            ("encoded zero", 16, 8, 0),
            ("encoded equals raw", 16, 8, 8),
            ("encoded above raw", 16, 8, 9),
            ("raw above block", 16, 17, 4),
            ("raw above lz cap", MAX_BLOCK_SIZE, MAX_LZ_RAW_LEN + 1, 4),
        ];
        for (name, block_size, raw_len, encoded_len) in cases {
            let bytes = frame_prefix(block_size, CodecId::Lz as u8, raw_len, encoded_len);
            let mut reader = ContainerReader::new(Cursor::new(bytes)).unwrap();
            assert!(
                matches!(
                    reader.next_record(),
                    Err(FormatError::InvalidFrameLength { .. })
                ),
                "{name}"
            );
        }
    }

    #[test]
    fn writer_refuses_lz_frame_that_does_not_shrink() {
        let mut writer = ContainerWriter::new(Vec::new(), 16).unwrap();
        assert!(matches!(
            writer.write_data(CodecId::Lz, 4, b"abcd"),
            Err(FormatError::InvalidFrameLength { .. })
        ));
    }

    #[test]
    fn rejects_truncated_payload() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&MAGIC);
        bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&16_u32.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&[DATA_TAG, CodecId::Stored as u8]);
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&4_u32.to_le_bytes());
        bytes.extend_from_slice(&4_u32.to_le_bytes());
        bytes.extend_from_slice(b"ab");

        let mut reader = ContainerReader::new(Cursor::new(bytes)).unwrap();
        assert!(matches!(
            reader.next_record(),
            Err(FormatError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
    }
}

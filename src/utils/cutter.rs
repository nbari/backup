//! Cut a reader into bounded chunks without keeping the file in memory.

use std::io::{self, Read};
use zeroize::Zeroizing;

const FIXED_LEN: usize = 1024 * 1024;

/// A stream cutter. Start with a fresh cutter for each file.
pub trait Cutter {
    /// Replace `chunk` with the next nonempty chunk (at most 4 MiB), reusing
    /// its allocation. Return `false` with an empty buffer at end of stream.
    /// The first zero-byte read ends the stream, even after a partial chunk.
    ///
    /// # Errors
    /// Returns any read error other than `Interrupted`. After an error,
    /// discard the buffer and stop cutting this stream.
    fn next_chunk(&mut self, reader: &mut dyn Read, chunk: &mut Vec<u8>) -> io::Result<bool>;
}

/// Cuts 1 MiB chunks, except for a shorter chunk at the end.
#[derive(Default)]
pub struct FixedCutter {
    eof: bool,
}

impl Cutter for FixedCutter {
    fn next_chunk(&mut self, reader: &mut dyn Read, chunk: &mut Vec<u8>) -> io::Result<bool> {
        if self.eof {
            chunk.clear();
            return Ok(false);
        }
        chunk.resize(FIXED_LEN, 0);
        let mut filled = 0;
        while let Some(rest) = chunk.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            match reader.read(rest) {
                Ok(0) => {
                    self.eof = true;
                    break;
                }
                Ok(n) => filled += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => {
                    chunk.clear();
                    return Err(err);
                }
            }
        }
        chunk.truncate(filled);
        Ok(filled != 0)
    }
}

/// Derive the 256 little-endian gear words from the naming key.
#[must_use]
pub fn gear_table(naming_key: &[u8; 32]) -> [u64; 256] {
    let seed = Zeroizing::new(blake3::derive_key("backup gear table v1", naming_key));
    let mut xof = blake3::Hasher::new().update(seed.as_ref()).finalize_xof();
    std::array::from_fn(|_| {
        let mut word = [0; 8];
        xof.fill(&mut word);
        u64::from_le_bytes(word)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    #[test]
    fn gear_words_are_the_known_answers() {
        let table = gear_table(&[11; 32]);
        assert_eq!(table.first(), Some(&0x78cf_21f8_7cdd_30c0));
        assert_eq!(table.last(), Some(&0xc920_1f2a_3ef1_f907));
        // Every word, in order, little-endian.
        let words: Vec<u8> = table.iter().flat_map(|word| word.to_le_bytes()).collect();
        assert_eq!(
            blake3::hash(&words).to_hex().as_str(),
            "0ff6ef62a2b053db9bcad107e0eed2895f2f97f5209c502194a189296f6bbe2c"
        );
    }

    struct ShortReads<'a> {
        bytes: &'a [u8],
        limit: Option<usize>,
        rng: StdRng,
        interrupt: bool,
    }

    impl Read for ShortReads<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if std::mem::take(&mut self.interrupt) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let limit = self
                .limit
                .unwrap_or_else(|| self.rng.random_range(1..=8192));
            let limit = out.len().min(limit);
            let (now, _) = out.split_at_mut(limit);
            self.bytes.read(now)
        }
    }

    #[test]
    fn boundaries_and_bytes_ignore_reader_fragmentation() -> io::Result<()> {
        let bytes: Vec<_> = (0..=250_u8).cycle().take(2 * FIXED_LEN + 29).collect();
        for limit in [Some(1), Some(7), Some(4096), None] {
            let mut reader = ShortReads {
                bytes: &bytes,
                limit,
                rng: StdRng::seed_from_u64(78),
                interrupt: true,
            };
            let mut cutter = FixedCutter::default();
            let mut chunk = Vec::new();
            for expected in bytes.chunks(FIXED_LEN) {
                assert!(cutter.next_chunk(&mut reader, &mut chunk)?);
                assert_eq!(chunk, expected, "{limit:?}");
            }
            assert!(!cutter.next_chunk(&mut reader, &mut chunk)?);
            assert_eq!(chunk, [] as [u8; 0]);
        }
        Ok(())
    }

    #[test]
    fn no_chunk_at_empty_and_one_at_short_input() -> io::Result<()> {
        let mut chunk = Vec::new();
        let mut empty = FixedCutter::default();
        assert!(!empty.next_chunk(&mut b"".as_slice(), &mut chunk)?);
        let mut cutter = FixedCutter::default();
        let mut short = b"short file".as_slice();
        assert!(cutter.next_chunk(&mut short, &mut chunk)?);
        assert_eq!(chunk, b"short file");
        let mut appended = b"appended after EOF".as_slice();
        assert!(!cutter.next_chunk(&mut appended, &mut chunk)?);
        assert_eq!(appended, b"appended after EOF");
        assert_eq!(chunk, [] as [u8; 0]);
        Ok(())
    }
}

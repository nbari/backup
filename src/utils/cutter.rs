//! Cut a reader into bounded chunks without keeping the file in memory.

use std::io::{self, Read};
use zeroize::Zeroizing;

use super::chunk::MAX_CHUNK_LEN;

const MIN_CHUNK_LEN: usize = 256 << 10;
const AVG_CHUNK_LEN: usize = 1 << 20;
const READ_LEN: usize = 64 << 10;
// Level 2 uses the spread-bit FastCDC masks for 20 + 2 and 20 - 2 bits.
const MASK_BEFORE_AVG: u64 = 0x0000_d937_6753_7000;
const MASK_AFTER_AVG: u64 = 0x0000_d907_0753_7000;

/// A stream cutter. Start with a fresh cutter for each file.
pub trait Cutter {
    /// Borrow the next nonempty chunk (at most 4 MiB) from the cutter's buffer.
    /// The first zero-byte read ends the stream, even after a partial chunk.
    ///
    /// # Errors
    /// Returns any read error other than `Interrupted`. Stop cutting this
    /// stream after an error.
    fn next_chunk(&mut self, reader: &mut dyn Read) -> io::Result<Option<&[u8]>>;
}

/// `FastCDC` with a gear table shared by the files of one backup.
pub struct FastCdc<'a> {
    gear: &'a [u64; 256],
    buffer: Zeroizing<Vec<u8>>,
    filled: usize,
    cut: usize,
    eof: bool,
    lookahead: Option<u8>,
}

impl<'a> FastCdc<'a> {
    #[must_use]
    pub fn new(gear: &'a [u64; 256]) -> Self {
        Self {
            gear,
            buffer: Zeroizing::new(Vec::new()),
            filled: 0,
            cut: 0,
            eof: false,
            lookahead: None,
        }
    }

    /// Return the first chunk and whether at least one byte follows it.
    pub(crate) fn first_chunk(
        &mut self,
        reader: &mut dyn Read,
    ) -> io::Result<Option<(&[u8], bool)>> {
        self.cut = self.find_cut(reader)?;
        if self.cut == 0 {
            return Ok(None);
        }
        if self.cut == self.filled && !self.eof {
            let mut byte = [0];
            loop {
                match reader.read(&mut byte) {
                    Ok(0) => self.eof = true,
                    Ok(1) => self.lookahead = byte.first().copied(),
                    Ok(_) => return Err(io::Error::other("Invalid chunk read length")),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                }
                break;
            }
        }
        let bytes = self
            .buffer
            .get(..self.cut)
            .ok_or_else(|| io::Error::other("Invalid first chunk extent"))?;
        Ok(Some((
            bytes,
            self.cut < self.filled || self.lookahead.is_some(),
        )))
    }

    fn read_more(&mut self, reader: &mut dyn Read) -> io::Result<()> {
        if self.filled == self.buffer.len() {
            let needed = self.filled + READ_LEN;
            if needed > self.buffer.capacity() {
                // Wipe the old allocation before freeing it.
                let capacity = (2 * self.buffer.capacity()).clamp(READ_LEN, MAX_CHUNK_LEN);
                let mut buffer = Zeroizing::new(Vec::with_capacity(capacity));
                buffer.extend_from_slice(&self.buffer);
                self.buffer = buffer;
            }
            self.buffer.resize(needed, 0);
        }
        let end = (self.filled + READ_LEN).min(self.buffer.len());
        let out = self
            .buffer
            .get_mut(self.filled..end)
            .ok_or_else(|| io::Error::other("Invalid chunk read extent"))?;
        loop {
            match reader.read(out) {
                Ok(0) => self.eof = true,
                Ok(n) if n <= out.len() => self.filled += n,
                Ok(_) => return Err(io::Error::other("Invalid chunk read length")),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
            return Ok(());
        }
    }

    fn find_cut(&mut self, reader: &mut dyn Read) -> io::Result<usize> {
        let mut pos = MIN_CHUNK_LEN;
        let mut hash = 0_u64;
        // Skip sub-minimum positions and keep the hash across reads and masks.
        for (end, mask) in [
            (AVG_CHUNK_LEN, MASK_BEFORE_AVG),
            (MAX_CHUNK_LEN, MASK_AFTER_AVG),
        ] {
            while pos < end {
                let available = end.min(self.filled);
                if let Some(bytes) = self.buffer.get(pos..available) {
                    if let Some(cut) = first_cut(bytes, self.gear, mask, &mut hash) {
                        return Ok(pos + cut);
                    }
                    pos = available;
                }
                if pos == end {
                    break;
                }
                if self.eof {
                    return Ok(self.filled);
                }
                self.read_more(reader)?;
            }
        }
        Ok(MAX_CHUNK_LEN)
    }
}

impl Cutter for FastCdc<'_> {
    fn next_chunk(&mut self, reader: &mut dyn Read) -> io::Result<Option<&[u8]>> {
        // Keep read-ahead in the same allocation as the chunk it follows.
        if self.cut != 0 {
            if self.cut < self.filled {
                self.buffer.copy_within(self.cut..self.filled, 0);
            }
            self.filled -= self.cut;
        }
        if let Some(byte) = self.lookahead.take() {
            let first = self
                .buffer
                .first_mut()
                .ok_or_else(|| io::Error::other("Missing chunk read buffer"))?;
            *first = byte;
            self.filled = 1;
        }
        self.cut = self.find_cut(reader)?;
        Ok(self
            .buffer
            .get(..self.cut)
            .filter(|chunk| !chunk.is_empty()))
    }
}

fn first_cut(bytes: &[u8], gear: &[u64; 256], mask: u64, hash: &mut u64) -> Option<usize> {
    bytes.iter().position(|&byte| {
        // A byte spans exactly the indices of the 256-word table.
        let word = gear.get(usize::from(byte)).copied().unwrap_or_default();
        *hash = (*hash << 1).wrapping_add(word);
        *hash & mask == 0
    })
}

/// Derive the 256 little-endian gear words from the naming key.
#[must_use]
pub fn gear_table(naming_key: &[u8; 32]) -> [u64; 256] {
    let seed = Zeroizing::new(blake3::derive_key("backup gear table v1", naming_key));
    let mut xof = {
        let mut hasher = Zeroizing::new(blake3::Hasher::new());
        Zeroizing::new(hasher.update(seed.as_ref()).finalize_xof())
    };
    std::array::from_fn(|_| {
        let mut word = [0; 8];
        xof.fill(&mut word);
        u64::from_le_bytes(word)
    })
}

/// Repeating one of these bytes forces a cut at the maximum, for fixtures
/// that need precise boundaries with a randomly generated backup key.
#[cfg(test)]
pub(crate) fn uncut_bytes(naming_key: &[u8; 32]) -> impl Iterator<Item = u8> {
    (0..=u8::MAX)
        .zip(gear_table(naming_key))
        .filter_map(|(byte, word)| {
            let mut hash = 0_u64;
            for _ in 0..64 {
                hash = (hash << 1).wrapping_add(word);
                if hash & MASK_BEFORE_AVG == 0 {
                    return None;
                }
            }
            // After 64 repetitions the hash stays constant.
            (hash & MASK_AFTER_AVG != 0).then_some(byte)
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

    /// Limit reads independently of the cutter's buffer.
    struct ShortReads<'a> {
        bytes: &'a [u8],
        limit: usize,
        interrupt: bool,
    }

    #[test]
    fn first_maximum_chunk_keeps_the_lookahead_in_the_stream() -> io::Result<()> {
        let key = [11; 32];
        let gear = gear_table(&key);
        let fill = uncut_bytes(&key)
            .next()
            .ok_or_else(|| io::Error::other("Missing uncut byte"))?;
        let mut bytes = vec![fill; MAX_CHUNK_LEN];
        let mut cutter = FastCdc::new(&gear);
        let mut exactly_one = bytes.as_slice();
        assert_eq!(
            cutter
                .first_chunk(&mut exactly_one)?
                .map(|(b, more)| (b.len(), more)),
            Some((MAX_CHUNK_LEN, false))
        );
        assert!(cutter.next_chunk(&mut exactly_one)?.is_none());

        bytes.push(9);
        let mut cutter = FastCdc::new(&gear);
        let mut with_tail = bytes.as_slice();
        assert_eq!(
            cutter
                .first_chunk(&mut with_tail)?
                .map(|(b, more)| (b.len(), more)),
            Some((MAX_CHUNK_LEN, true))
        );
        assert_eq!(cutter.next_chunk(&mut with_tail)?, Some(&[9][..]));
        assert!(cutter.next_chunk(&mut with_tail)?.is_none());
        Ok(())
    }

    impl Read for ShortReads<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if std::mem::take(&mut self.interrupt) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let (now, _) = out.split_at_mut(out.len().min(self.limit));
            self.bytes.read(now)
        }
    }

    // BLAKE3's XOF gives a stable pseudorandom fixture across platforms.
    fn fixture() -> Vec<u8> {
        let mut bytes = vec![0; (9 << 20) + 29];
        blake3::Hasher::new()
            .update(b"FastCDC test input 78")
            .finalize_xof()
            .fill(&mut bytes);
        bytes
    }

    #[test]
    fn boundaries_and_bytes_ignore_reader_fragmentation() -> io::Result<()> {
        let bytes = fixture();
        let gear = gear_table(&[11; 32]);
        let boundaries = [
            315_351, 2_002_091, 3_322_542, 4_407_486, 5_780_437, 7_394_658, 8_501_310, 9_437_213,
        ];
        for limit in [1, 7, 4 << 10, 64 << 10, 1 << 20, 5 << 20] {
            let mut reader = io::BufReader::with_capacity(
                limit,
                ShortReads {
                    bytes: &bytes,
                    limit,
                    interrupt: true,
                },
            );
            let mut cutter = FastCdc::new(&gear);
            let mut start = 0;
            for end in boundaries {
                let chunk = cutter.next_chunk(&mut reader)?;
                assert_eq!(
                    chunk.map(<[u8]>::len),
                    Some(end - start),
                    "read limit {limit}"
                );
                assert!(
                    chunk == bytes.get(start..end),
                    "read limit {limit}, boundary {end}"
                );
                start = end;
            }
            assert_eq!(cutter.next_chunk(&mut reader)?, None);
        }
        Ok(())
    }

    #[test]
    fn cuts_near_the_minimum_and_average_are_known_answers() -> io::Result<()> {
        let gear = gear_table(&[11; 32]);
        for (seed, expected) in [(46_743_u64, 262_186), (17_454, 1_048_592)] {
            let mut bytes = vec![0; AVG_CHUNK_LEN + 48];
            blake3::Hasher::new()
                .update(b"FastCDC boundary seed")
                .update(&seed.to_le_bytes())
                .finalize_xof()
                .fill(&mut bytes);
            let mut cutter = FastCdc::new(&gear);
            assert_eq!(
                cutter.next_chunk(&mut bytes.as_slice())?.map(<[u8]>::len),
                Some(expected),
                "seed {seed}"
            );
        }
        Ok(())
    }

    #[test]
    fn the_minimum_is_the_first_cut_candidate() -> io::Result<()> {
        let bytes = vec![0; MIN_CHUNK_LEN + 2];
        let mut cutter = FastCdc::new(&[0; 256]);
        assert_eq!(
            cutter.next_chunk(&mut bytes.as_slice())?.map(<[u8]>::len),
            Some(262_144)
        );
        Ok(())
    }

    #[test]
    fn the_first_zero_read_ends_the_stream() -> io::Result<()> {
        struct BytesAfterEof {
            reads: usize,
        }

        impl Read for BytesAfterEof {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                self.reads += 1;
                match self.reads {
                    1 => b"before".as_slice().read(out),
                    2 => Ok(0),
                    _ => b"after".as_slice().read(out),
                }
            }
        }

        let gear = gear_table(&[11; 32]);
        let mut reader = BytesAfterEof { reads: 0 };
        let mut cutter = FastCdc::new(&gear);
        assert_eq!(cutter.next_chunk(&mut reader)?, Some(b"before".as_slice()));
        assert_eq!(cutter.next_chunk(&mut reader)?, None);
        assert_eq!(cutter.next_chunk(&mut reader)?, None);
        assert_eq!(reader.reads, 2);
        Ok(())
    }

    #[test]
    fn another_naming_key_changes_boundaries() -> io::Result<()> {
        let bytes = fixture();
        let first = gear_table(&[11; 32]);
        let second = gear_table(&[12; 32]);
        let chunk_len = |gear| {
            FastCdc::new(gear)
                .next_chunk(&mut bytes.as_slice())
                .map(|chunk| chunk.map(<[u8]>::len))
        };
        assert_ne!(chunk_len(&first)?, chunk_len(&second)?);
        Ok(())
    }

    #[test]
    fn no_chunk_at_empty_and_one_at_short_input() -> io::Result<()> {
        let gear = gear_table(&[11; 32]);
        let mut empty = FastCdc::new(&gear);
        assert_eq!(empty.next_chunk(&mut b"".as_slice())?, None);
        let mut cutter = FastCdc::new(&gear);
        let mut short = b"short file".as_slice();
        assert_eq!(
            cutter.next_chunk(&mut short)?,
            Some(b"short file".as_slice())
        );
        assert_eq!(cutter.next_chunk(&mut short)?, None);
        Ok(())
    }

    fn random_data(size: usize) -> Vec<u8> {
        let mut bytes = vec![0; size];
        StdRng::seed_from_u64(37).fill(bytes.as_mut_slice());
        bytes
    }

    fn check_sizes(mut reader: &[u8]) -> io::Result<(usize, u32)> {
        let gear = gear_table(&[11; 32]);
        let mut cutter = FastCdc::new(&gear);
        let (mut total, mut count) = (0, 0);
        let end = reader.len();
        while let Some(chunk) = cutter.next_chunk(&mut reader)? {
            total += chunk.len();
            count += 1;
            assert!(chunk.len() <= MAX_CHUNK_LEN);
            assert!(chunk.len() >= MIN_CHUNK_LEN || total == end);
        }
        assert_eq!(total, end);
        Ok((total, count))
    }

    #[test]
    fn random_chunks_average_near_one_mib() -> io::Result<()> {
        let bytes = random_data(128 << 20);
        let (total, count) = check_sizes(&bytes)?;
        let mean = total / count as usize;
        assert!(
            (AVG_CHUNK_LEN * 9 / 10..=AVG_CHUNK_LEN * 12 / 10).contains(&mean),
            "{mean}"
        );
        Ok(())
    }

    #[test]
    fn chunks_without_a_match_stop_at_the_maximum() -> io::Result<()> {
        let bytes = vec![0; 2 * MAX_CHUNK_LEN + 19];
        let gear = gear_table(&[11; 32]);
        let mut cutter = FastCdc::new(&gear);
        let mut reader = bytes.as_slice();
        for expected in bytes.chunks(MAX_CHUNK_LEN) {
            assert_eq!(cutter.next_chunk(&mut reader)?, Some(expected));
        }
        assert_eq!(cutter.next_chunk(&mut reader)?, None);
        Ok(())
    }

    #[test]
    #[ignore = "single-core release throughput measurement"]
    fn fastcdc_throughput() -> io::Result<()> {
        let bytes = random_data(1 << 30);
        let start = std::time::Instant::now();
        let (total, count) = check_sizes(std::hint::black_box(&bytes))?;
        let seconds = start.elapsed().as_secs_f64();
        let megabytes = f64::from(u32::try_from(total).map_err(io::Error::other)?) / 1e6;
        println!(
            "FastCDC: {megabytes:.2} MB in {seconds:.3} s, {:.1} MB/s, {count} chunks",
            megabytes / seconds
        );
        Ok(())
    }
}

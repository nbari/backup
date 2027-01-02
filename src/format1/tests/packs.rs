use std::{
    io::{self, Read, Seek, Write},
    ops::Range,
};

use rand::{RngExt, SeedableRng, rngs::StdRng};

use super::{TestResult, streams::corrupt_every_bit};
use crate::format1::{
    chunk::MAX_ENCODING_LEN,
    pack::{MAX_ENCODINGS, MAX_PACK_BODY, MAX_PACK_LEN, PACK_TARGET, PackExtent, PackWriter},
    padding::padme,
};

const BLOCK: u64 = 256 * 1024;

#[test]
fn pack_hash_covers_salt_encodings_and_padding() -> TestResult {
    let mut writer = PackWriter::new(Vec::new())?;
    let entry = writer.append(&[0; 17])?;
    assert_eq!(entry, 16..33);
    let (wire, digest) = writer.finish()?;
    assert_eq!(wire.len() as u64, digest.extent.object_len());
    digest.extent.check_encodings([entry])?;
    digest.verify(wire.as_slice())?;
    corrupt_every_bit(wire, |bytes| digest.verify(bytes).is_err());
    Ok(())
}

struct Fail(usize);
impl Write for Fail {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = self.0.min(bytes.len());
        self.0 -= count;
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn pack_limits_and_partial_write() -> TestResult {
    assert!(PackWriter::new(io::sink())?.finish().is_err());
    assert!(PackExtent::new(32, 32).is_err());
    assert!(PackExtent::new(MAX_PACK_BODY + 1, MAX_PACK_LEN).is_err());
    assert!(PackExtent::new(MAX_PACK_BODY, MAX_PACK_LEN - 1).is_err());
    assert!(PackExtent::new(MAX_PACK_BODY, MAX_PACK_LEN + 1).is_err());
    PackExtent::new(MAX_PACK_BODY, MAX_PACK_LEN)?;

    let mut offset = 16;
    let mut entries = Vec::new();
    for _ in 0..8 {
        let end = offset + 4 * 1024 * 1024;
        entries.push(offset..end);
        offset = end;
    }
    assert!(offset > PACK_TARGET);
    // A reader also accepts a valid encoding after the writer's target.
    let body_len = offset + 17;
    entries.push(offset..body_len);
    PackExtent::new(body_len, padme(body_len)?)?.check_encodings(entries)?;

    let mut writer = PackWriter::new(io::sink())?;
    assert!(writer.append(&[0; 16]).is_err());
    let mut entries = Vec::new();
    for _ in 0..MAX_ENCODINGS {
        entries.push(writer.append(&[0; 17])?);
    }
    assert!(writer.is_full());
    assert!(writer.append(&[0; 17]).is_err());
    let (_, digest) = writer.finish()?;
    let extent = digest.extent;
    extent.check_encodings(entries.clone())?;
    entries.push(extent.body_len()..extent.body_len() + 17);
    assert!(extent.check_encodings(entries).is_err());
    assert!(extent.check_encodings(std::iter::empty()).is_err());
    for entry in [15..32, 17..34, 16..32, 16..16, 16..extent.object_len() + 1] {
        assert!(extent.check_encodings([entry]).is_err());
    }
    assert!(extent.check_encodings(std::iter::once(16..33)).is_err());

    let mut writer = PackWriter::new(Fail(16 + 17 + 2))?;
    writer.append(&[0; 17])?;
    assert!(writer.append(&[0; 17]).is_err());
    assert!(writer.append(&[0; 17]).is_err());
    assert!(writer.finish().is_err());
    Ok(())
}

fn reference_ranges(requests: &[Range<u64>], length: u64) -> Vec<Range<u64>> {
    let count = length.div_ceil(BLOCK);
    let mut result: Vec<Range<u64>> = Vec::new();
    for block in 0..count {
        let start = block * BLOCK;
        let end = start + BLOCK;
        if !requests
            .iter()
            .any(|range| range.start < end && start < range.end)
        {
            continue;
        }
        if let Some(last) = result.last_mut()
            && start - last.end <= BLOCK
        {
            last.end = end;
        } else {
            result.push(start..end);
        }
    }
    if let Some(last) = result.last_mut() {
        last.end = last.end.min(length);
    }
    result
}

#[test]
fn range_alignment_matches_block_by_block_reference() -> TestResult {
    let body_len = 13 * BLOCK + 27;
    let extent = PackExtent::new(body_len, padme(body_len)?)?;
    let len = extent.object_len();
    assert_eq!(
        extent.read_ranges(std::iter::empty())?,
        Vec::<Range<u64>>::new()
    );
    assert_eq!(
        extent.read_ranges(std::iter::once(len - 1..len))?,
        std::slice::from_ref(&(len / BLOCK * BLOCK..len))
    );
    assert_eq!(
        extent.read_ranges([0..BLOCK, 2 * BLOCK..2 * BLOCK + 1])?,
        std::slice::from_ref(&(0..3 * BLOCK))
    );
    assert_eq!(
        extent.read_ranges([0..BLOCK, 3 * BLOCK..3 * BLOCK + 1])?,
        [0..BLOCK, 3 * BLOCK..4 * BLOCK]
    );
    assert_eq!(
        extent.read_ranges([0..BLOCK, 3 * BLOCK - 1..3 * BLOCK + 1])?,
        std::slice::from_ref(&(0..4 * BLOCK))
    );
    for (start, end) in [(0, 0), (5, 4), (len, len + 1), (u64::MAX - 1, u64::MAX)] {
        assert!(extent.read_ranges(std::iter::once(start..end)).is_err());
    }

    let mut random = StdRng::seed_from_u64(9893);
    for _ in 0..2000 {
        let mut requests = Vec::new();
        for _ in 0..random.random_range(0..20) {
            let start = random.random_range(0..len);
            let end = random.random_range(start + 1..=len.min(start + BLOCK));
            requests.push(start..end);
        }
        assert_eq!(
            extent.read_ranges(requests.clone())?,
            reference_ranges(&requests, len)
        );
    }
    Ok(())
}

struct BoundedIo<T>(T);

impl<T: Write> Write for BoundedIo<T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        assert!(bytes.len() <= MAX_ENCODING_LEN);
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl<T: Read> Read for BoundedIo<T> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        assert!(output.len() <= 128 * 1024);
        self.0.read(output)
    }
}

#[test]
fn a_full_pack_streams_in_bounded_memory() -> TestResult {
    #[cfg(target_os = "linux")]
    if std::env::var_os("BACKUP_FORMAT1_PACK_MEMORY_CHILD").is_none() {
        let result = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "format1::tests::packs::a_full_pack_streams_in_bounded_memory",
                "--nocapture",
            ])
            .env("BACKUP_FORMAT1_PACK_MEMORY_CHILD", "1")
            .output()?;
        print!("{}", String::from_utf8_lossy(&result.stdout));
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        return Ok(());
    }

    let encoding = vec![7; MAX_ENCODING_LEN];
    let scratch = tempfile::tempdir()?;
    #[cfg(target_os = "linux")]
    let start = peak_rss_kib()?;
    // Load the code, and the counters of a coverage build, before measuring.
    let mut warm = PackWriter::new(BoundedIo(tempfile::tempfile_in(scratch.path())?))?;
    let entry = warm.append(&[7; 1024])?;
    let (mut file, digest) = warm.finish()?;
    digest.extent.check_encodings([entry])?;
    file.0.rewind()?;
    digest.verify(file)?;
    #[cfg(target_os = "linux")]
    let before = peak_rss_kib()?;
    let mut pack = PackWriter::new(BoundedIo(tempfile::tempfile_in(scratch.path())?))?;
    let mut entries = Vec::new();
    while !pack.is_full() {
        entries.push(pack.append(&encoding)?);
    }
    let (mut file, digest) = pack.finish()?;
    digest.extent.check_encodings(entries)?;
    assert!(digest.extent.body_len() >= PACK_TARGET);
    let padding = digest.extent.object_len() - digest.extent.body_len();
    assert!(padding > 0);
    assert!(
        padding * 32 <= digest.extent.body_len(),
        "{padding} bytes of padding are more than 1/32"
    );
    file.0.rewind()?;
    digest.verify(file)?;
    #[cfg(target_os = "linux")]
    {
        let after = peak_rss_kib()?;
        let increase = after.saturating_sub(before);
        println!(
            "pack length {} bytes, peak RSS increase {increase} KiB",
            digest.extent.object_len()
        );
        assert!(
            increase <= 12 * 1024,
            "{increase} KiB beyond caller's encoding buffer"
        );
        // The small pack must not have filled a buffer the size of a full one.
        let total = after.saturating_sub(start);
        println!("peak RSS increase with the small pack {total} KiB");
        assert!(total <= 24 * 1024, "{total} KiB with the small pack");
    }
    Ok(())
}

/// The padding adds at most 1/32 to a full pack, be it full by its size or by
/// the number of its encodings. It adds most just past a padded length.
#[test]
fn the_padding_of_a_full_pack_is_at_most_a_32nd() -> TestResult {
    use crate::format1::padding::padme;
    // The salt, and encodings of one byte and a tag.
    let fewest = 16 + MAX_ENCODINGS as u64 * 17;
    let mut body = fewest;
    let mut steps = 0;
    while body <= MAX_PACK_BODY {
        let padded = padme(body)?;
        assert!((padded - body) * 32 <= body, "{body} becomes {padded}");
        body = padded + 1;
        steps += 1;
    }
    assert!(steps > 100, "{steps} lengths");
    for body in [PACK_TARGET, PACK_TARGET + 1, MAX_PACK_BODY] {
        assert!((padme(body)? - body) * 32 <= body, "{body}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn peak_rss_kib() -> TestResult<u64> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let peak = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|value| value.split_whitespace().next())
        .ok_or("process peak RSS is unavailable")?;
    Ok(peak.parse()?)
}

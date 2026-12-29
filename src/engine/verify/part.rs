use crate::storage::PackHash;
use std::{fmt, str::FromStr};

/// A one-based part of a deep verification round.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifyPart {
    pub(crate) number: u16,
    pub(crate) total: u16,
}

impl VerifyPart {
    pub(crate) fn is_whole(self) -> bool {
        self.total == 1
    }

    pub(super) fn contains(self, hash: PackHash) -> bool {
        u64::from(self.number) == number(hash, self.total)
    }
}

impl FromStr for VerifyPart {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        const ERROR: &str = "expected K/N with decimal numbers and 1 <= K <= N <= 1000";

        let decimal = |s: &str| {
            s.bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| s.parse::<u16>().ok())
                .flatten()
        };
        let (number, total) = value.split_once('/').ok_or(ERROR)?;
        let (number, total) = (decimal(number).ok_or(ERROR)?, decimal(total).ok_or(ERROR)?);
        if number == 0 || number > total || total > 1000 {
            return Err(ERROR);
        }
        Ok(Self { number, total })
    }
}

impl fmt::Display for VerifyPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.number, self.total)
    }
}

/// This assignment is fixed across releases: the first eight bytes of the
/// hash as a big-endian integer, modulo the number of parts, plus one. With at
/// most 1000 parts, what the modulo favours is less than one pack in 10^16.
fn number(hash: PackHash, total: u16) -> u64 {
    let first = hash.as_bytes().first_chunk().copied().unwrap_or_default();
    1 + u64::from_be_bytes(first) % u64::from(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(name: &str) -> anyhow::Result<PackHash> {
        PackHash::from_name(name).ok_or_else(|| anyhow::anyhow!("invalid pack name {name}"))
    }

    #[test]
    fn assignments_are_fixed() -> anyhow::Result<()> {
        let totals = [1, 2, 3, 7, 1000];
        for (name, expected) in [
            (
                "0123456789abcdef000000000000000000000000000000000000000000000000",
                [1, 2, 1, 7, 896],
            ),
            (
                "fedcba9876543210ffffffffffffffffffffffffffffffffffffffffffffffff",
                [1, 1, 1, 3, 721],
            ),
            (
                "0000000000000268000000000000000000000000000000000000000000000000",
                [1, 1, 2, 1, 617],
            ),
        ] {
            let hash = hash(name)?;
            assert_eq!(totals.map(|total| number(hash, total)), expected);
        }
        assert_eq!(number(PackHash::from_bytes([0; 32]), 1000), 1);
        assert_eq!(number(PackHash::from_bytes([255; 32]), 1000), 616);
        Ok(())
    }

    #[test]
    fn parts_cover_each_pack_once_even_as_packs_come_and_go() {
        let packs: Vec<_> = (0_u32..128)
            .map(|i| PackHash::from_bytes(*blake3::hash(&i.to_be_bytes()).as_bytes()))
            .collect();
        let mut changed = packs.clone();
        changed.rotate_right(1);
        changed.pop();
        changed.insert(0, PackHash::from_bytes([42; 32]));

        for total in [1, 2, 3, 7, 256, 1000] {
            let owners = |hash| {
                (1..=total)
                    .filter(move |&number| VerifyPart { number, total }.contains(hash))
                    .collect::<Vec<_>>()
            };
            let assignments = |all: &[PackHash]| {
                all.iter()
                    .map(|&hash| {
                        let owned = owners(hash);
                        assert_eq!(owned.len(), 1, "{hash} at N={total}");
                        (hash, owned)
                    })
                    .collect::<std::collections::HashMap<_, _>>()
            };
            let before = assignments(&packs);
            let after = assignments(&changed);
            for (hash, owned) in &after {
                if let Some(previous) = before.get(hash) {
                    assert_eq!(owned, previous);
                }
            }
            assert_eq!(
                before
                    .keys()
                    .filter(|hash| after.contains_key(hash))
                    .count(),
                127
            );
        }
    }
}

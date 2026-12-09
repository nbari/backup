//! The target of an S3 destination, `s3://HOST/BUCKET[/PREFIX]`, and its one
//! spelling.
//!
//! `HOST` is a host of s3m's `config.yml`, which gives the endpoint, the
//! region and the keys; the target names no secret. What is allowed is narrow
//! enough that every object key made under it is safe in a URL and in XML,
//! and a target that is refused is never quoted: the error names the part and
//! the rule.

use std::fmt;

/// The longest host label.
const HOST_MAX: usize = 64;
/// The longest prefix, in bytes.
const PREFIX_MAX: usize = 512;
const SCHEME: &str = "s3://";

/// An S3 target in its one spelling: `s3://host/bucket` or
/// `s3://host/bucket/prefix`, the prefix without a trailing `/`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct S3Target {
    host: String,
    bucket: String,
    prefix: Option<String>,
}

/// Why a value is not an S3 target. It names the part and the rule broken,
/// never the value, which may carry what was not meant to be shown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetError {
    /// It does not begin with `s3://`.
    Scheme,
    /// It has a character that no part allows: `%`, `?`, `#`, `@`, a blank,
    /// a control character, or one that is not ASCII.
    Character,
    /// The host is empty, too long, or has another character.
    Host,
    /// There is no bucket.
    NoBucket,
    /// The bucket is not a bucket name.
    Bucket,
    /// A segment of the prefix is empty, `.` or `..`, or has another
    /// character.
    PrefixSegment,
    /// The prefix is longer than 512 bytes.
    PrefixLength,
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Scheme => "an S3 target begins with s3://",
            Self::Character => {
                "an S3 target has only letters, digits, '.', '_', '-' and '/' (no \
                 percent-encoding, query, fragment, user, blank or control character)"
            }
            Self::Host => {
                "the host of an S3 target is the name of a host of s3m's config.yml: 1 to 64 \
                 letters, digits, '.', '_' or '-'"
            }
            Self::NoBucket => "an S3 target names a bucket: s3://host/bucket",
            Self::Bucket => {
                "the bucket of an S3 target has 3 to 63 lowercase letters, digits, '.' or '-', \
                 begins and ends with a letter or a digit, has no '..', and is not an IP address"
            }
            Self::PrefixSegment => {
                "each part of the prefix of an S3 target, between '/', has letters, digits, \
                 '.', '_' or '-', and is neither empty, '.' nor '..'"
            }
            Self::PrefixLength => "the prefix of an S3 target is at most 512 bytes",
        })
    }
}

impl std::error::Error for TargetError {}

impl S3Target {
    /// Read `value` as an S3 target. One trailing `/` is dropped; nothing else
    /// is changed, so a target that is taken is spelled as it was given.
    ///
    /// # Errors
    /// Returns the [`TargetError`] of the first part that is wrong.
    pub fn parse(value: &str) -> Result<Self, TargetError> {
        let rest = value.strip_prefix(SCHEME).ok_or(TargetError::Scheme)?;
        if !rest.bytes().all(allowed) {
            return Err(TargetError::Character);
        }
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (host, rest) = rest.split_once('/').ok_or(TargetError::NoBucket)?;
        if host.is_empty() || host.len() > HOST_MAX {
            return Err(TargetError::Host);
        }
        let (bucket, prefix) = match rest.split_once('/') {
            Some((bucket, prefix)) => (bucket, Some(prefix)),
            None => (rest, None),
        };
        if bucket.is_empty() {
            return Err(TargetError::NoBucket);
        }
        if !is_bucket(bucket) {
            return Err(TargetError::Bucket);
        }
        if let Some(prefix) = prefix {
            if prefix.len() > PREFIX_MAX {
                return Err(TargetError::PrefixLength);
            }
            if prefix
                .split('/')
                .any(|segment| segment.is_empty() || segment == "." || segment == "..")
            {
                return Err(TargetError::PrefixSegment);
            }
        }
        Ok(Self {
            host: host.to_string(),
            bucket: bucket.to_string(),
            prefix: prefix.map(str::to_string),
        })
    }

    /// The host of s3m's `config.yml` that gives the endpoint and the keys.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The bucket.
    #[must_use]
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// The prefix under which the destination's objects are, if any: segments
    /// joined by `/`, with none empty and no `/` at either end.
    #[must_use]
    pub fn prefix(&self) -> Option<&str> {
        self.prefix.as_deref()
    }
}

impl fmt::Display for S3Target {
    /// The one spelling, as the catalog keeps it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SCHEME}{}/{}", self.host, self.bucket)?;
        if let Some(prefix) = &self.prefix {
            write!(f, "/{prefix}")?;
        }
        Ok(())
    }
}

/// A byte that some part of a target allows: what a host, a bucket and a
/// prefix are made of, and the `/` between them.
const fn allowed(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/')
}

/// A bucket name as S3 has it: 3 to 63 lowercase letters, digits, `.` or `-`,
/// beginning and ending with a letter or a digit, no `..`, and not shaped like
/// an IP address.
/// <https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html>
fn is_bucket(bucket: &str) -> bool {
    let bytes = bucket.as_bytes();
    let edge = |byte: Option<&u8>| {
        byte.is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    };
    (3..=63).contains(&bytes.len())
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
        })
        && edge(bytes.first())
        && edge(bytes.last())
        && !bucket.contains("..")
        && !is_ip_shaped(bucket)
}

/// Four parts of digits alone, between dots: `192.168.5.4`.
fn is_ip_shaped(bucket: &str) -> bool {
    let parts: Vec<&str> = bucket.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::{S3Target, TargetError};
    use anyhow::Result;

    #[test]
    fn a_target_is_read_and_spelled_as_it_was_given() -> Result<()> {
        for (value, host, bucket, prefix) in [
            ("s3://r2/my-bucket", "r2", "my-bucket", None),
            ("s3://r2/my-bucket/", "r2", "my-bucket", None),
            ("s3://Host_1.a-b/b.c-1/x", "Host_1.a-b", "b.c-1", Some("x")),
            ("s3://h/bkt/a/b.c/D_e-f/", "h", "bkt", Some("a/b.c/D_e-f")),
            ("s3://h/123/...a/..b", "h", "123", Some("...a/..b")),
        ] {
            let target = S3Target::parse(value)?;
            assert_eq!(target.host(), host, "{value}");
            assert_eq!(target.bucket(), bucket, "{value}");
            assert_eq!(target.prefix(), prefix, "{value}");
            let spelled = target.to_string();
            assert_eq!(spelled, value.strip_suffix('/').unwrap_or(value));
            // The spelling reads back as itself.
            assert_eq!(S3Target::parse(&spelled)?, target);
        }
        Ok(())
    }

    #[test]
    fn a_value_that_is_not_a_target_is_refused_by_its_part() {
        let host = "h".repeat(65);
        let bucket = "b".repeat(64);
        let prefix = format!("s3://h/bkt/{}", "p".repeat(513));
        let longest = format!("s3://h/bkt/{}", "p".repeat(512));
        assert!(S3Target::parse(&longest).is_ok());
        let cases = [
            ("S3://h/bkt", TargetError::Scheme),
            ("s3:/h/bkt", TargetError::Scheme),
            ("https://h/bkt", TargetError::Scheme),
            ("/data/backup", TargetError::Scheme),
            ("s3://key:secret@h/bkt", TargetError::Character),
            ("s3://h/bkt?x=1", TargetError::Character),
            ("s3://h/bkt#f", TargetError::Character),
            ("s3://h/bkt/a%2Fb", TargetError::Character),
            ("s3://h/bkt/a b", TargetError::Character),
            ("s3://h/bkt/a\tb", TargetError::Character),
            ("s3://h/bkt/\u{e9}", TargetError::Character),
            ("s3://h:9000/bkt", TargetError::Character),
            ("s3://h", TargetError::NoBucket),
            ("s3://h/", TargetError::NoBucket),
            ("s3://h//x", TargetError::NoBucket),
            ("s3:///bkt", TargetError::Host),
            ("s3://h/Bucket", TargetError::Bucket),
            ("s3://h/ab", TargetError::Bucket),
            ("s3://h/-ab", TargetError::Bucket),
            ("s3://h/ab-", TargetError::Bucket),
            ("s3://h/a..b", TargetError::Bucket),
            ("s3://h/a_b", TargetError::Bucket),
            ("s3://h/192.168.5.4", TargetError::Bucket),
            ("s3://h/bkt//", TargetError::PrefixSegment),
            ("s3://h/bkt/a//b", TargetError::PrefixSegment),
            ("s3://h/bkt/./a", TargetError::PrefixSegment),
            ("s3://h/bkt/a/..", TargetError::PrefixSegment),
            ("s3://h/bkt/a/../b", TargetError::PrefixSegment),
        ];
        for (value, expected) in cases {
            assert_eq!(S3Target::parse(value), Err(expected), "{value}");
        }
        assert_eq!(
            S3Target::parse(&format!("s3://{host}/bkt")),
            Err(TargetError::Host)
        );
        assert_eq!(
            S3Target::parse(&format!("s3://h/{bucket}")),
            Err(TargetError::Bucket)
        );
        assert_eq!(S3Target::parse(&prefix), Err(TargetError::PrefixLength));
    }

    /// An error quotes nothing of what it refused.
    #[test]
    fn an_error_quotes_nothing_of_the_value() -> Result<()> {
        for value in [
            "s3://AKIAKEY:SECRET@h/bkt",
            "s3://h/bkt?X-Amz-Signature=SECRET",
            "s3://h/SECRET",
            "s3://h/bkt/SECRET//x",
        ] {
            let err = S3Target::parse(value)
                .err()
                .ok_or_else(|| anyhow::anyhow!("a value with a secret was taken"))?;
            let shown = format!("{err:?} {err}");
            assert!(!shown.contains("SECRET"), "{shown}");
            assert!(!shown.contains("AKIA"), "{shown}");
        }
        Ok(())
    }
}

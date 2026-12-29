use std::{
    ffi::{OsStr, OsString},
    fmt::Write as _,
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    time::Duration,
};

#[must_use]
pub fn format_duration(duration: Duration) -> String {
    let secs = duration.as_secs();

    let days = secs / 86_400; // Number of seconds in a day
    let hours = (secs % 86_400) / 3_600; // Remaining seconds divided by 3600 for hours
    let minutes = (secs % 3_600) / 60; // Remaining seconds divided by 60 for minutes
    let seconds = secs % 60; // Remaining seconds

    if days > 0 {
        format!("{days}d {hours}h {minutes}m {seconds}s")
    } else if hours > 0 {
        format!("{hours}h {minutes}m {seconds}s")
    } else if minutes > 0 {
        format!("{minutes}m {seconds}s")
    } else {
        format!("{seconds}s")
    }
}

/// A time on record (Unix seconds) in UTC, to the second; one out of range
/// as its number.
#[must_use]
pub fn utc(seconds: i64) -> String {
    jiff::Timestamp::from_second(seconds).map_or_else(
        |_| format!("at {seconds} (Unix seconds)"),
        |time| time.strftime("%Y-%m-%d %H:%M:%S UTC").to_string(),
    )
}

/// Spell a path out for a message, a listing or a log line.
///
/// Text is kept as it is, with three exceptions that make the spelling of every
/// path unique and keep it on one line: a byte that is not valid UTF-8 and every
/// byte of a control character are written as `\xNN`, and a literal backslash is
/// doubled.
#[must_use]
pub fn escaped_path(path: &Path) -> String {
    let mut out = String::new();
    for chunk in path.as_os_str().as_encoded_bytes().utf8_chunks() {
        for character in chunk.valid().chars() {
            if character == '\\' {
                out.push_str("\\\\");
            } else {
                push_character(&mut out, character);
            }
        }
        for byte in chunk.invalid() {
            push_byte(&mut out, *byte);
        }
    }
    out
}

#[derive(serde::Serialize)]
pub(crate) struct JsonPaths {
    pub(crate) count: usize,
    pub(crate) paths: Vec<JsonPath>,
    pub(crate) truncated: bool,
}

#[derive(serde::Serialize)]
pub(crate) struct JsonPath {
    pub(crate) path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) bytes: Option<String>,
}

pub(crate) fn json_paths(paths: &crate::engine::verify::Sample<std::path::PathBuf>) -> JsonPaths {
    JsonPaths {
        count: paths.len(),
        paths: paths
            .iter()
            .map(|path| {
                let escaped = escaped_path(path);
                let raw = path.as_os_str().as_encoded_bytes();
                JsonPath {
                    bytes: (escaped.as_bytes() != raw).then(|| hex::encode(raw)),
                    path: escaped,
                }
            })
            .collect(),
        truncated: paths.more() != 0,
    }
}

/// Spell text kept from elsewhere (an error a destination gave, a
/// destination's target) on one line: every byte of a control character is
/// written as `\xNN`, as [`escaped_path`] writes it. Everything else is kept as
/// it is, a backslash too, so a path that text holds as [`escaped_path`]
/// spelled it is not spelled again.
#[must_use]
pub fn escaped_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        push_character(&mut out, character);
    }
    out
}

fn push_character(out: &mut String, character: char) {
    if character.is_control() {
        let mut buffer = [0; 4];
        for byte in character.encode_utf8(&mut buffer).bytes() {
            push_byte(out, byte);
        }
    } else {
        out.push(character);
    }
}

fn push_byte(out: &mut String, byte: u8) {
    // Writing to a String cannot fail.
    let _ = write!(out, "\\x{byte:02X}");
}

/// The path that [`escaped_path`] spells as `text`, if `text` has a backslash
/// (without one, it is spelled as it is): `\\` is a backslash and `\xNN` the
/// byte of the hex digits `NN`, in either case. Every spelling that
/// [`escaped_path`] gives comes back to the path it was made from; `\x2F`,
/// which it never gives, is not taken for a `/` that would end a name.
///
/// # Errors
/// Returns what is wrong with an escape: a backslash at the end, `\x` without
/// two hex digits, `\x2F`, or a backslash before anything else.
pub fn unescaped_path(text: &OsStr) -> Result<Option<PathBuf>, String> {
    let bytes = text.as_bytes();
    if !bytes.contains(&b'\\') {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes.iter().copied().enumerate();
    while let Some((at, byte)) = rest.next() {
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        match rest.next() {
            Some((_, b'\\')) => out.push(b'\\'),
            Some((_, b'x')) => {
                let digits = [rest.next(), rest.next()];
                let value = match digits {
                    [Some((_, high)), Some((_, low))] => {
                        hex_digit(high).zip(hex_digit(low)).map(|(h, l)| h << 4 | l)
                    }
                    _ => None,
                };
                let Some(value) = value else {
                    return Err(format!(
                        "the escape at character {} is `\\x` without two hex digits after it \
                         (a byte is written `\\xNN`, as `\\xE9`)",
                        at + 1
                    ));
                };
                if value == b'/' {
                    return Err(format!(
                        "the escape at character {} is a `/`, which a listing never \
                         escapes: a name has none",
                        at + 1
                    ));
                }
                out.push(value);
            }
            Some((_, other)) => {
                return Err(format!(
                    "the backslash at character {} is followed by `{}`, which is no escape \
                     (a backslash is written `\\\\`, a byte `\\xNN`)",
                    at + 1,
                    char::from(other).escape_default()
                ));
            }
            None => {
                return Err(
                    "it ends with a backslash, which is no escape (a backslash is written \
                     `\\\\`)"
                        .to_string(),
                );
            }
        }
    }
    Ok(Some(PathBuf::from(OsString::from_vec(out))))
}

/// `word` as one word of a POSIX shell command line that a message suggests
/// to run: as it is when it is not empty and every character is a letter or
/// a digit of ASCII or one of `_ @ % + = : , . / -`, else in single quotes,
/// with a single quote in it spelled `'\''`.
#[must_use]
pub fn shell_word(word: &str) -> std::borrow::Cow<'_, str> {
    let safe = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    if !word.is_empty() && word.chars().all(safe) {
        std::borrow::Cow::Borrowed(word)
    } else {
        std::borrow::Cow::Owned(format!("'{}'", word.replace('\'', "'\\''")))
    }
}

/// The value of the hex digit `digit`, if it is one.
fn hex_digit(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A word a shell would split or expand is quoted; one it takes as it is
    /// is not.
    #[test]
    fn a_word_of_a_command_is_quoted_when_a_shell_needs_it() {
        for (word, quoted) in [
            ("/mnt/disk-0", "/mnt/disk-0"),
            ("t", "t"),
            ("disk 0", "'disk 0'"),
            ("/mnt/new disk", "'/mnt/new disk'"),
            ("/mnt/bob's disk", "'/mnt/bob'\\''s disk'"),
            ("$HOME", "'$HOME'"),
            ("a*", "'a*'"),
            ("", "''"),
            ("dé", "'dé'"),
        ] {
            assert_eq!(shell_word(word), quoted, "{word}");
        }
    }

    /// Text keeps its line: control characters are spelled as
    /// [`escaped_path`] spells them, and a backslash is kept, so text that
    /// holds an escaped path is not spelled again.
    #[test]
    fn escaped_text_escapes_control_characters_alone() {
        let text = "cannot remove /d/a\\x0Ab: denied\n\u{1b}[31m\u{85}é";
        assert_eq!(
            escaped_text(text),
            "cannot remove /d/a\\x0Ab: denied\\x0A\\x1B[31m\\xC2\\x85é"
        );
        assert_eq!(escaped_text(&escaped_text(text)), escaped_text(text));
    }

    /// What [`escaped_path`] spells comes back to the path it spelled, for
    /// every byte, alone, after text, and before it.
    #[test]
    fn an_escaped_path_comes_back_whole() -> Result<(), String> {
        let back = |path: &[u8]| -> Result<Vec<u8>, String> {
            let path = PathBuf::from(OsStr::from_bytes(path));
            let spelled = escaped_path(&path);
            Ok(unescaped_path(OsStr::new(&spelled))?
                .unwrap_or_else(|| PathBuf::from(&spelled))
                .into_os_string()
                .into_vec())
        };
        for byte in 0..=u8::MAX {
            for path in [
                vec![b'/', byte],
                vec![b'/', b'a', byte, b'z'],
                vec![b'/', byte, byte, b'/', b'\\', byte],
            ] {
                assert_eq!(back(&path)?, path, "{path:?}");
            }
        }
        for path in [
            "/caf\u{e9}.txt".as_bytes(),
            b"/caf\xe9.txt",
            b"/a\\b\\\\c",
            b"/a\\x41",
            b"/two\nlines\t\x7f/\xc2\x85",
            "/日本語/\u{1F600}".as_bytes(),
            b"/\xff\xfe\xc3",
        ] {
            assert_eq!(back(path)?, path.to_vec(), "{path:?}");
        }
        Ok(())
    }

    /// A spelling without a backslash is a path as it is; a malformed escape
    /// says what is wrong.
    #[test]
    fn a_malformed_escape_is_told() {
        assert_eq!(unescaped_path(OsStr::new("/a/b")), Ok(None));
        assert_eq!(
            unescaped_path(OsStr::new("/caf\\xe9")),
            Ok(Some(PathBuf::from(OsStr::from_bytes(b"/caf\xe9"))))
        );
        for (text, told) in [
            ("/a\\x4", "two hex digits"),
            ("/a\\xZZ", "two hex digits"),
            ("/a\\x", "two hex digits"),
            ("/a\\x2Fb", "is a `/`"),
            ("/a\\x2fb", "is a `/`"),
            ("/a\\", "ends with a backslash"),
            ("/a\\b", "followed by `b`"),
        ] {
            let told_now = unescaped_path(OsStr::new(text)).err().unwrap_or_default();
            assert!(told_now.contains(told), "{text}: {told_now}");
        }
    }

    #[test]
    fn text_is_kept_except_backslashes_and_control_characters() {
        assert_eq!(
            escaped_path(Path::new("/a/b c/é/日本語")),
            "/a/b c/é/日本語"
        );
        assert_eq!(escaped_path(Path::new("/a\\b")), "/a\\\\b");
        // A name stays on one line; C1 controls are two bytes each.
        assert_eq!(
            escaped_path(Path::new("/two\nlines\r\t\u{7f}\u{85}")),
            "/two\\x0Alines\\x0D\\x09\\x7F\\xC2\\x85"
        );
    }

    #[cfg(unix)]
    #[test]
    fn different_names_never_get_the_same_spelling() {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

        let spell = |bytes: &[u8]| escaped_path(Path::new(OsStr::from_bytes(bytes)));

        assert_eq!(spell(b"/d/caf\xE9.txt"), "/d/caf\\xE9.txt");
        assert_eq!(spell(b"/d/\xE3\x81\x82\xFF"), "/d/あ\\xFF");
        // The byte FF, the text that looks like its spelling, and a real line
        // break next to the text that looks like its spelling.
        assert_eq!(spell(b"a\xFF"), "a\\xFF");
        assert_eq!(spell(b"a\\xFF"), "a\\\\xFF");
        assert_eq!(spell(b"a\n"), "a\\x0A");
        assert_eq!(spell(b"a\\x0A"), "a\\\\x0A");
    }
}

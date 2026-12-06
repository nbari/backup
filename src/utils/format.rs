use std::{fmt::Write as _, path::Path, time::Duration};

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

/// Spell a path out for a message, a listing or a log line.
///
/// Text is kept as it is, with three exceptions that make the spelling of every
/// path unique and keep it on one line: a byte that is not valid UTF-8 and every
/// byte of a control character are written as `\xNN`, and a literal backslash is
/// doubled.
#[must_use]
pub fn escaped_path(path: &Path) -> String {
    let mut out = String::new();
    let push_byte = |out: &mut String, byte: u8| {
        // Writing to a String cannot fail.
        let _ = write!(out, "\\x{byte:02X}");
    };

    for chunk in path.as_os_str().as_encoded_bytes().utf8_chunks() {
        for character in chunk.valid().chars() {
            if character == '\\' {
                out.push_str("\\\\");
            } else if character.is_control() {
                let mut buffer = [0; 4];
                for byte in character.encode_utf8(&mut buffer).bytes() {
                    push_byte(&mut out, byte);
                }
            } else {
                out.push(character);
            }
        }
        for byte in chunk.invalid() {
            push_byte(&mut out, *byte);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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

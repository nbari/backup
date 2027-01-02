//! What a failed test may print of a command: never the recovery words.

use std::process::Output;

/// The outcome of a command for a test log. Where the words are in its
/// output, that output is left out whole: a part of it may be enough to
/// guess them.
pub fn shown(output: &Output) -> String {
    let text = |bytes: &[u8]| {
        let text = String::from_utf8_lossy(bytes).into_owned();
        let words = |line: &str| {
            let row = line.trim_start();
            row.starts_with("[ ") || row.starts_with("1. ")
        };
        if text.lines().any(words) {
            "(left out, the recovery words are in it)".to_owned()
        } else {
            text
        }
    };
    format!(
        "{}\nstandard error: {}\nstandard output: {}",
        output.status,
        text(&output.stderr),
        text(&output.stdout)
    )
}

#[cfg(unix)]
#[test]
fn a_failed_test_never_prints_the_words() {
    use std::os::unix::process::ExitStatusExt;
    let of = |stdout: &str| {
        shown(&Output {
            status: std::process::ExitStatus::from_raw(256),
            stdout: stdout.as_bytes().to_vec(),
            stderr: b"refused".to_vec(),
        })
    };
    assert!(of("Checked 1 pack.").contains("Checked 1 pack."));
    for words in ["Backup\n\n[ able about ]\n", "\n   1. able     2. about\n"] {
        let shown = of(words);
        assert!(!shown.contains("able") && shown.contains("refused"));
    }
}

use anyhow::{Result, anyhow};
use std::io::{self, Write};

/// Remember the first report write failure and let the command finish.
/// Use the terminal directly for questions and for output required to proceed.
pub(super) struct Output<W = io::Stdout> {
    writer: W,
    error: Option<io::Error>,
}

impl Output {
    pub(super) fn stdout() -> Self {
        Self::new(io::stdout())
    }
}

impl<W: Write> Output<W> {
    pub(super) fn new(writer: W) -> Self {
        Self {
            writer,
            error: None,
        }
    }

    pub(super) fn line(&mut self, args: std::fmt::Arguments<'_>) {
        let _ = writeln!(self, "{args}");
    }

    pub(super) fn written(mut self) -> io::Result<()> {
        self.flush()?;
        self.error.map_or(Ok(()), Err)
    }

    pub(super) fn finish(self, result: Result<()>) -> Result<()> {
        finish(self.written(), result, "")
    }
}

impl<W: Write> Write for Output<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.error.is_none()
            && let Err(err) = self.writer.write_all(bytes)
        {
            self.error = Some(err);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.error.is_none() {
            self.error = self.writer.flush().err();
        }
        Ok(())
    }

    fn write_fmt(&mut self, args: std::fmt::Arguments<'_>) -> io::Result<()> {
        if self.error.is_none() {
            self.error = self.writer.write_fmt(args).err();
        }
        Ok(())
    }
}

pub(super) fn finish(written: io::Result<()>, result: Result<()>, stored: &str) -> Result<()> {
    result?;
    written.map_err(|err| anyhow!("The output could not be written ({err}).{stored}"))
}

use std::{io::Write, ptr, slice};

use anyhow::{Result, ensure};
use ghostty_vt::ffi::*;

fn check(result: GhosttyResult) -> Result<()> {
    ensure!(
        result == GhosttyResult_GHOSTTY_SUCCESS,
        "libghostty-vt error {result}"
    );
    Ok(())
}

pub struct Terminal(GhosttyTerminal);

impl Drop for Terminal {
    fn drop(&mut self) {
        unsafe { ghostty_terminal_free(self.0) }
    }
}

impl Terminal {
    // An incompatible snapshot can be recovered from Rex's VT export.
    // Allocation and decoder setup failures are still fatal.
    pub fn decode(snapshot: &[u8]) -> Result<Option<Self>> {
        let mut decoder = ptr::null_mut();
        let mut terminal = ptr::null_mut();
        unsafe {
            check(ghostty_snapshot_decoder_new_buf(
                ptr::null(),
                &mut decoder,
                snapshot.as_ptr(),
                snapshot.len(),
            ))?;
            let result = check(ghostty_snapshot_decoder_set(
                decoder,
                GhosttySnapshotDecoderOption_GHOSTTY_SNAPSHOT_DECODER_OPT_RETAIN_CONTINUATION,
                ptr::from_ref(&true).cast(),
            ))
            .map(|_| ghostty_snapshot_decoder_decode(decoder, &mut terminal));
            ghostty_snapshot_decoder_free(decoder);
            let code = result?;
            if code == GhosttyResult_GHOSTTY_INVALID_VALUE {
                return Ok(None);
            }
            check(code)?;
        }
        Ok(Some(Self(terminal)))
    }

    pub fn blank(cols: u16, rows: u16) -> Result<Self> {
        ensure!(cols > 0 && rows > 0, "empty Rex terminal size");
        let mut raw = ptr::null_mut();
        unsafe { check(ghostty_terminal_new(ptr::null(), &mut raw, cols, rows))? };
        let terminal = Self(raw);
        // paint() exports unfinished escape sequences after a resize.
        let limit: usize = 1024 * 1024;
        unsafe {
            check(ghostty_terminal_set(
                terminal.0,
                GhosttyTerminalOption_GHOSTTY_TERMINAL_OPT_CONTINUATION_MAX_BYTES,
                ptr::from_ref(&limit).cast(),
            ))?;
        }
        Ok(terminal)
    }

    pub fn resize(&mut self, cols: u16, rows: u16, width: u32, height: u32) -> Result<()> {
        unsafe { check(ghostty_terminal_resize(self.0, cols, rows, width, height)) }
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        unsafe { ghostty_terminal_vt_write(self.0, bytes.as_ptr(), bytes.len()) }
    }

    pub fn paint(&self, out: &mut impl Write) -> Result<()> {
        let options = GhosttyFormatterTerminalOptions {
            size: size_of::<GhosttyFormatterTerminalOptions>(),
            emit: GhosttyFormatterFormat_GHOSTTY_FORMATTER_FORMAT_VT,
            trim: true,
            extra: GhosttyFormatterTerminalExtra {
                size: size_of::<GhosttyFormatterTerminalExtra>(),
                modes: true,
                scrolling_region: true,
                tabstops: true,
                keyboard: true,
                screen: GhosttyFormatterScreenExtra {
                    size: size_of::<GhosttyFormatterScreenExtra>(),
                    cursor: true,
                    style: true,
                    hyperlink: true,
                    protection: true,
                    kitty_keyboard: true,
                    charsets: true,
                },
                ..Default::default()
            },
            ..Default::default()
        };
        out.write_all(crate::tty::RESET)?;
        out.write_all(b"\x1b[2J\x1b[H")?;
        let mut formatter = ptr::null_mut();
        unsafe {
            check(ghostty_formatter_terminal_new(
                ptr::null(),
                &mut formatter,
                self.0,
                options,
            ))?;
            let result = write_allocated(out, |bytes, len| {
                ghostty_formatter_format_alloc(formatter, ptr::null(), bytes, len)
            });
            ghostty_formatter_free(formatter);
            result?;
            write_allocated(out, |bytes, len| {
                ghostty_terminal_continuation_alloc(self.0, ptr::null(), bytes, len)
            })
        }
    }
}

unsafe fn write_allocated(
    out: &mut impl Write,
    allocate: impl FnOnce(*mut *mut u8, *mut usize) -> GhosttyResult,
) -> Result<()> {
    let mut bytes = ptr::null_mut();
    let mut len = 0;
    check(allocate(&mut bytes, &mut len))?;
    if len != 0 {
        let result = out.write_all(unsafe { slice::from_raw_parts(bytes, len) });
        unsafe { ghostty_free(ptr::null(), bytes, len) };
        result?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovered_terminal_repaints_after_resize() -> Result<()> {
        assert!(Terminal::blank(0, 24).is_err());
        assert!(Terminal::blank(80, 0).is_err());
        let mut terminal = Terminal::blank(80, 24)?;
        terminal.feed(b"\x1b[?1049h\x1b[>1uWorking\x1b[3");
        terminal.resize(100, 30, 0, 0)?;
        let mut output = Vec::new();
        terminal.paint(&mut output)?;
        let output = String::from_utf8(output)?;
        assert!(output.contains("Working"));
        assert!(output.ends_with("\x1b[3"));
        Ok(())
    }
}

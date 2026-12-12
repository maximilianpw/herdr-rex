use std::{
    fs::{File, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::OpenOptionsExt,
};

use anyhow::{Result, ensure};
use nix::{
    libc,
    sys::termios::{self, SetArg, Termios},
    unistd::ttyname,
};
use tokio::io::unix::AsyncFd;

pub const RESET: &[u8] = b"\x18\x1b[?2026l\x1b[?1049l\x1b[!p\x1b[0m\x1b[r\x1b[?25h\x1b[?7h\x1b[?1l\x1b>\x1b[?1000;1002;1003;1004;1005;1006;1015;1016;2004;2048l\x1b[>4;0m\x1b[=0u\x1b]8;;\x1b\\";

pub struct Tty {
    reader: AsyncFd<File>,
    saved: Termios,
}

impl Tty {
    pub fn raw() -> Result<Self> {
        ensure!(io::stdout().is_terminal(), "stdout must be a terminal");
        let stdin = io::stdin();
        let saved = termios::tcgetattr(&stdin)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(ttyname(&stdin)?)?;
        let reader = unsafe { AsyncFd::register(file) }?;
        let mut raw = saved.clone();
        termios::cfmakeraw(&mut raw);
        termios::tcsetattr(&stdin, SetArg::TCSANOW, &raw)?;
        Ok(Self { reader, saved })
    }

    pub fn size(&self) -> Result<(u16, u16)> {
        let mut size = libc::winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        if unsafe { libc::ioctl(libc::STDIN_FILENO, libc::TIOCGWINSZ, &mut size) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        ensure!(size.ws_col > 0 && size.ws_row > 0, "empty tty size");
        Ok((size.ws_col, size.ws_row))
    }

    pub async fn read(&self, bytes: &mut [u8]) -> io::Result<usize> {
        self.reader
            .async_io(tokio::io::Interest::READABLE, |mut file| file.read(bytes))
            .await
    }
}

impl Drop for Tty {
    fn drop(&mut self) {
        let _ = termios::tcsetattr(io::stdin(), SetArg::TCSANOW, &self.saved);
        let mut out = io::stdout().lock();
        let _ = out.write_all(RESET);
        let _ = out.flush();
    }
}

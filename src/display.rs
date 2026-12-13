use std::{
    io::{self, Write},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use serde_json::Value;

use crate::terminal::Terminal;

pub struct Display {
    screen: Screen,
    filter: ApcFilter,
}

enum Screen {
    Snapshot { bytes: Vec<u8>, next: usize },
    Live(Terminal),
}

impl Display {
    pub fn new(nonce: u64) -> Self {
        Self {
            screen: Screen::Snapshot {
                bytes: Vec::new(),
                next: 10,
            },
            filter: ApcFilter::new(nonce),
        }
    }

    pub async fn consume(
        &mut self,
        mut chunk: &[u8],
        outer: (u16, u16),
        recover: impl Future<Output = Result<Terminal>>,
    ) -> Result<Option<i64>> {
        if let Screen::Snapshot { bytes, next } = &mut self.screen {
            bytes.extend_from_slice(chunk);
            let Some(end) = snapshot_end(bytes, next)? else {
                return Ok(None);
            };
            let terminal =
                match Terminal::decode(&bytes[..end]).context("decode Ghostty snapshot")? {
                    Some(terminal) => terminal,
                    None => tokio::time::timeout(Duration::from_secs(15), recover)
                        .await
                        .context("Rex VT recovery timed out")?
                        .context("Ghostty rejected snapshot and Rex VT recovery failed")?,
                };
            terminal.paint(&mut io::stdout().lock())?;
            chunk = &chunk[chunk.len() - (bytes.len() - end)..];
            self.screen = Screen::Live(terminal);
        }
        let Screen::Live(terminal) = &mut self.screen else {
            unreachable!()
        };
        let mut out = io::stdout().lock();
        let mut exit = None;
        self.filter.feed(chunk, |part| {
            match part {
                Part::Program(bytes) => {
                    terminal.feed(bytes);
                    out.write_all(bytes)?;
                }
                Part::Rex(message) => match message["type"].as_str() {
                    Some("resize") => {
                        let cols =
                            u16::try_from(message["cols"].as_u64().context("missing cols")?)?;
                        let rows =
                            u16::try_from(message["rows"].as_u64().context("missing rows")?)?;
                        let width = message["cell_width_px"].as_u64().unwrap_or(0).try_into()?;
                        let height = message["cell_height_px"].as_u64().unwrap_or(0).try_into()?;
                        terminal.resize(cols, rows, width, height)?;
                        if (cols, rows) != outer {
                            terminal.paint(&mut out)?;
                        }
                    }
                    Some("child_exited") => {
                        exit = Some(message["exit_code"].as_i64().context("missing exit code")?)
                    }
                    _ => {}
                },
            }
            Ok(())
        })?;
        out.flush()?;
        Ok(exit)
    }
}

fn snapshot_end(bytes: &[u8], next: &mut usize) -> Result<Option<usize>> {
    const FINISH: u16 = 6;
    if bytes.len() < 10 {
        return Ok(None);
    }
    ensure!(bytes.starts_with(b"GHOSTSNP"), "not a Ghostty snapshot");
    while let Some(header) = bytes.get(*next..*next + 10) {
        let tag = u16::from_le_bytes(header[..2].try_into()?);
        let len = u32::from_le_bytes(header[2..6].try_into()?) as usize;
        if tag == FINISH {
            ensure!(len == 0, "invalid Ghostty FINISH record");
            return Ok(Some(*next + 10));
        }
        *next += 10 + len;
    }
    Ok(None)
}

struct ApcFilter {
    prefix: Vec<u8>,
    pending: Vec<u8>,
}

enum Part<'a> {
    Program(&'a [u8]),
    Rex(Value),
}

impl ApcFilter {
    fn new(nonce: u64) -> Self {
        Self {
            prefix: format!("\x1b_rex1;{nonce};").into_bytes(),
            pending: Vec::new(),
        }
    }

    fn feed(&mut self, mut bytes: &[u8], mut emit: impl FnMut(Part) -> Result<()>) -> Result<()> {
        while !bytes.is_empty() {
            if self.pending.is_empty() {
                let count = bytes
                    .iter()
                    .position(|&byte| byte == 27)
                    .unwrap_or(bytes.len());
                if count > 0 {
                    emit(Part::Program(&bytes[..count]))?;
                    bytes = &bytes[count..];
                    continue;
                }
            }
            if self.pending.len() < self.prefix.len() && bytes[0] != self.prefix[self.pending.len()]
            {
                emit(Part::Program(&self.pending))?;
                self.pending.clear();
                continue;
            }
            self.pending.push(bytes[0]);
            bytes = &bytes[1..];
            if self.pending.ends_with(b"\x1b\\") {
                let json = &self.pending[self.prefix.len()..self.pending.len() - 2];
                emit(Part::Rex(serde_json::from_slice(json)?))?;
                self.pending.clear();
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn recovery_waits_for_a_complete_snapshot() {
        let mut display = Display::new(42);
        let partial = b"GHOSTSNP\xff\xff\x06\0\0\0\0\0\0\0\0";
        let result = display
            .consume(partial, (80, 24), async {
                panic!("recovery before FINISH")
            })
            .await
            .unwrap();
        assert_eq!(result, None);
        let error = display
            .consume(b"\0", (80, 24), async {
                anyhow::bail!("export unavailable")
            })
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Rex VT recovery failed"));
        assert_eq!(error.root_cause().to_string(), "export unavailable");
    }

    #[tokio::test]
    async fn invalid_framing_does_not_attempt_recovery() {
        let invalid = b"GHOSTSNP\xff\xff\x06\0\x01\0\0\0\0\0\0\0";
        let error = Display::new(42)
            .consume(invalid, (80, 24), async {
                panic!("cannot locate the start of live output")
            })
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "invalid Ghostty FINISH record");
    }

    #[test]
    fn filters_only_matching_apcs_at_every_split() {
        let input = b"a\x1b[31m\x1b_rex1;42;{\"type\":\"theme\"}\x1b\\b\x1b_rex1;421;{}\x1b\\\x1b_Gimage\x1b\\c";
        for size in 1..=input.len() {
            let mut filter = ApcFilter::new(42);
            let mut output = Vec::new();
            let mut messages = Vec::new();
            for chunk in input.chunks(size) {
                filter
                    .feed(chunk, |part| {
                        match part {
                            Part::Program(bytes) => output.extend_from_slice(bytes),
                            Part::Rex(message) => messages.push(message),
                        }
                        Ok(())
                    })
                    .unwrap();
            }
            assert_eq!(messages, [serde_json::json!({"type":"theme"})]);
            assert_eq!(
                output,
                b"a\x1b[31mb\x1b_rex1;421;{}\x1b\\\x1b_Gimage\x1b\\c"
            );
        }
    }
}

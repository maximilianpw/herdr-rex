mod control;
mod data;
mod display;
mod herdr;
mod mirror;
mod server;
mod terminal;
mod tty;

use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use futures_util::StreamExt;
use serde_json::json;
use tokio::{
    signal::unix::{SignalKind, signal},
    time::{Instant, sleep_until, timeout},
};
use tokio_tungstenite::tungstenite::{Message, protocol::frame::coding::CloseCode};

use control::{Block, Control};
use data::Data;
use server::Servers;
use tty::Tty;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    #[arg(
        long,
        global = true,
        help = "Configured name, Unix socket path or HTTP(S) server address"
    )]
    server: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Attach this terminal to a Rex block")]
    Attach(Attach),
    #[command(about = "List Rex sessions with window and block counts")]
    Sessions {
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Mirror a session in Herdr, or pick one interactively")]
    Open { session: Option<String> },
    #[command(about = "Create and open a Rex shell session")]
    New {
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        cwd: Option<String>,
    },
    #[command(about = "Split the current Rex pane")]
    Split {
        #[arg(long, value_enum, default_value = "right")]
        direction: Direction,
        #[arg(long)]
        pane: Option<String>,
    },
    #[command(about = "Add a Rex window and a Herdr tab")]
    NewWindow {
        #[arg(long)]
        pane: Option<String>,
    },
    #[command(about = "Reconcile the current Rex session with its Herdr workspace")]
    Sync {
        #[arg(long)]
        pane: Option<String>,
    },
    #[command(about = "Close the current Rex block and its program")]
    Close {
        #[arg(long)]
        pane: Option<String>,
    },
    #[command(about = "Pick a session to open in Herdr")]
    Pick,
}

#[derive(Clone, Copy, ValueEnum)]
enum Direction {
    Right,
    Down,
}

#[derive(clap::Args)]
struct Attach {
    #[arg(long)]
    session: Option<String>,
    #[arg(long)]
    block: Option<String>,
    #[arg(long)]
    no_own: bool,
    #[arg(long, value_name="KEY", default_value="ctrl-]", value_parser=detach_key)]
    detach_key: DetachKey,
}

#[derive(Clone, Copy)]
enum DetachKey {
    Plain(u8),
    Ctrl(u8),
}

impl DetachKey {
    fn raw(self) -> u8 {
        match self {
            Self::Plain(byte) => byte,
            Self::Ctrl(byte) => byte & 31,
        }
    }
}

fn detach_key(key: &str) -> Result<DetachKey, String> {
    match key.as_bytes() {
        [byte] if byte.is_ascii() => Ok(DetachKey::Plain(*byte)),
        [prefix @ .., byte]
            if prefix.eq_ignore_ascii_case(b"ctrl-")
                && (b'@'..=b'_').contains(&byte.to_ascii_uppercase()) =>
        {
            Ok(DetachKey::Ctrl(byte.to_ascii_lowercase()))
        }
        _ => Err("expected one ASCII character or ctrl-KEY (e.g. ctrl-])".into()),
    }
}

enum KeyAction {
    Forward,
    Drop,
    Detach,
}

fn match_csi(params: &str, final_byte: u8, key: DetachKey) -> KeyAction {
    use KeyAction::*;
    let (code, modifier) = match key {
        DetachKey::Plain(byte) => (byte, "1"),
        DetachKey::Ctrl(byte) => (byte, "5"),
    };
    let mut fields = params.split(';');
    let first = fields.next().unwrap();
    let second = fields.next().unwrap_or_default();
    let third = fields.next();
    if fields.next().is_some()
        || !params
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b':' | b';'))
    {
        return Forward;
    }
    let (base, mods, event) = match final_byte {
        b'u' => {
            let base = first.split(':').next().unwrap();
            let (mods, event) = second.split_once(':').unwrap_or((second, "1"));
            (base, mods, event)
        }
        b'~' if first == "27" => (third.unwrap_or_default(), second, "1"),
        _ => return Forward,
    };
    let mods = if mods.is_empty() { "1" } else { mods };
    if base.parse::<u8>() != Ok(code) || mods != modifier {
        return Forward;
    }
    match event {
        "1" => Detach,
        "2" | "3" => Drop,
        _ => Forward,
    }
}

fn filter_input(input: &mut Vec<u8>, key: DetachKey) -> Result<(String, bool)> {
    let text = match std::str::from_utf8(input) {
        Ok(text) => text,
        Err(error) if error.error_len().is_none() => {
            std::str::from_utf8(&input[..error.valid_up_to()])?
        }
        Err(_) => bail!("Rex terminal.write requires UTF-8 input"),
    };
    let mut output = String::new();
    let mut rest = text;
    while let Some(character) = rest.chars().next() {
        let can_buffer = text.len() == input.len() && rest.len() < 8192;
        if rest == "\x1b" && can_buffer {
            break;
        }
        if let Some(body) = rest.strip_prefix("\x1b[") {
            let end = body
                .bytes()
                .take_while(|byte| (0x20..=0x3f).contains(byte))
                .count();
            if end == body.len() && can_buffer {
                break;
            }
            if let Some(&final_byte @ 0x40..=0x7e) = body.as_bytes().get(end) {
                let (sequence, tail) = rest.split_at(end + 3);
                match match_csi(&body[..end], final_byte, key) {
                    KeyAction::Detach => return Ok((output, true)),
                    KeyAction::Drop => (),
                    KeyAction::Forward => output.push_str(sequence),
                }
                rest = tail;
                continue;
            }
        }
        if character == char::from(key.raw()) {
            return Ok((output, true));
        }
        output.push(character);
        rest = &rest[character.len_utf8()..];
    }
    input.drain(..text.len() - rest.len());
    Ok((output, false))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let Args { server, command } = Args::parse();
    let servers = Servers::load()?;
    let selected = server.or_else(|| std::env::var("HERDR_REX_SERVER").ok());
    let selected = selected.as_deref();
    let active = |pane| {
        let pane = herdr::ActivePane::get(pane)?;
        if let Some(value) = selected
            && servers.resolve(value)?.server != pane.server
        {
            bail!("selected server does not match the active Rex pane");
        }
        Ok(pane)
    };
    match command {
        Command::Split { pane, direction } => {
            mirror::change(active(pane)?, mirror::Change::Split(direction)).await
        }
        Command::NewWindow { pane } => {
            mirror::change(active(pane)?, mirror::Change::NewWindow).await
        }
        Command::Sync { pane } => {
            let pane = active(pane)?;
            mirror::open(servers.resolve(&pane.server.address())?, &pane.session).await
        }
        Command::Close { pane } => mirror::change(active(pane)?, mirror::Change::Close).await,
        Command::Attach(args) => {
            attach(Control::open(servers.single(selected)?.server).await?, args).await
        }
        Command::Sessions { json } => mirror::sessions(servers.listing(selected)?, json).await,
        Command::New { label, cwd } => mirror::new(servers.single(selected)?, label, cwd).await,
        Command::Open {
            session: Some(session),
        } => mirror::open(servers.single(selected)?, &session).await,
        Command::Open { session: None } | Command::Pick => {
            mirror::pick(servers.listing(selected)?).await
        }
    }
}

async fn attach(mut control: Control, args: Attach) -> Result<()> {
    let block = control.attach(&args).await?;
    herdr::report_block(&control.server, &block)?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let mut quit = signal(SignalKind::quit())?;
    let mut suspend = signal(SignalKind::from_raw(nix::libc::SIGTSTP))?;
    let result = tokio::select! {
        result = run(&args, &mut control, &block) => result,
        _ = interrupt.recv() => Ok(None),
        _ = terminate.recv() => Ok(None),
        _ = hangup.recv() => Ok(None),
        _ = quit.recv() => Ok(None),
        _ = suspend.recv() => Ok(None),
    };
    if !args.no_own {
        let _ = timeout(
            Duration::from_secs(2),
            control.call("session.disown_block", block.claim()),
        )
        .await;
    }
    control.close().await;
    if let Some(code) = result? {
        eprintln!("Rex terminal exited with code {code}");
    }
    Ok(())
}

async fn resize(control: &mut Control, block: &Block, tty: &Tty) -> Result<(u16, u16)> {
    let (columns, rows) = tty.size()?;
    control
        .call(
            "com.superlogical.terminal.resize",
            block.terminal(json!({"columns":columns,"rows":rows})),
        )
        .await?;
    Ok((columns, rows))
}

async fn run(args: &Attach, control: &mut Control, block: &Block) -> Result<Option<i64>> {
    let mut winch = signal(SignalKind::window_change())?;
    let tty = Tty::raw().context("enter raw tty mode")?;
    if !args.no_own {
        control.call("session.own_block", block.claim()).await?;
    }
    let mut outer = resize(control, block, &tty).await?;
    let mut data = Data::open(control, block).await?;
    let mut input = [0; 8192];
    let mut pending = Vec::new();
    let mut escape_deadline = Instant::now();
    let exit = loop {
        let (text, detach) = tokio::select! {
            event = control.read() => {
                if block.closed_by(&event?) {break None;}
                continue;
            }
            _ = winch.recv() => {
                outer = resize(control, block, &tty).await?;
                continue;
            }
            count = tty.read(&mut input) => {
                let count = count?;
                if count == 0 {break None;}
                pending.extend_from_slice(&input[..count]);
                escape_deadline = Instant::now() + Duration::from_millis(10);
                filter_input(&mut pending, args.detach_key)?
            }
            _ = sleep_until(escape_deadline), if pending.starts_with(b"\x1b") => {
                if args.detach_key.raw() == 0x1b {break None;}
                (String::from_utf8(std::mem::take(&mut pending))?, false)
            }
            message = data.socket.next() => {
                let code = match message {
                    Some(Ok(Message::Binary(bytes))) => {
                        if let Some(code) = data.consume(&bytes, outer)? {break Some(code);}
                        continue;
                    }
                    Some(Ok(Message::Close(Some(frame)))) => match frame.code {
                        CloseCode::Normal | CloseCode::Library(4000) => break None,
                        code => Some(code),
                    },
                    Some(Ok(Message::Close(None)) | Err(_)) | None => None,
                    _ => continue,
                };
                data.reconnect(control, block, code).await?;
                continue;
            }
        };
        if !text.is_empty() {
            control
                .call(
                    "com.superlogical.terminal.write",
                    block.terminal(json!({"data":text})),
                )
                .await?;
        }
        if detach {
            break None;
        }
    };
    data.close().await;
    Ok(exit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attach_args(args: &[&str]) -> Attach {
        let parsed = Args::parse_from(
            ["herdr-rex", "attach"]
                .into_iter()
                .chain(args.iter().copied()),
        );
        let Command::Attach(args) = parsed.command else {
            unreachable!()
        };
        args
    }

    #[test]
    fn default_and_custom_detach_keys() {
        assert_eq!(attach_args(&[]).detach_key.raw(), 29);
        assert_eq!(detach_key("Ctrl-a").unwrap().raw(), 1);
        assert_eq!(detach_key("!").unwrap().raw(), 33);
        assert!(detach_key("ctrl-xyz").is_err());
    }

    fn check_splits(key: &str, input: &str, expected: &str, detach: bool) {
        let key = attach_args(&["--detach-key", key]).detach_key;
        for split in 0..=input.len() {
            let mut pending = Vec::new();
            let mut output = String::new();
            let mut detached = false;
            let (left, right) = input.as_bytes().split_at(split);
            for chunk in [left, right] {
                pending.extend_from_slice(chunk);
                let (text, pressed) = filter_input(&mut pending, key).unwrap();
                output.push_str(&text);
                if pressed {
                    detached = true;
                    break;
                }
            }
            assert_eq!(
                (output.as_str(), detached),
                (expected, detach),
                "{input:?} at {split}"
            );
            assert!(detached || pending.is_empty());
        }
    }

    #[test]
    fn detach_presses_at_every_split() {
        for press in [
            "\x1d",
            "\x1b[93;5u",
            "\x1b[93;5:1u",
            "\x1b[93:93;5u",
            "\x1b[93::93;5;93:94u",
            "\x1b[27;5;93~",
        ] {
            check_splits("ctrl-]", &format!("é{press}after"), "é", true);
        }
        check_splits("Ctrl-X", "\x1b[120;5u", "", true);
        check_splits("!", "\x1b[33u", "", true);
        check_splits("!", "\x1b[33;1u", "", true);
        check_splits("!", "\x1b[27;1;33~", "", true);
    }

    #[test]
    fn only_detach_repeats_and_releases_are_dropped() {
        check_splits("ctrl-]", "a\x1b[93;5:2ub\x1b[93;5:3uc", "abc", false);
        for sequence in [
            "\x1b[97;5u",
            "\x1b[93;1u",
            "\x1b[93;5:4u",
            "\x1b[27;5;97~",
            "\x1b[A",
            "\x1bé",
        ] {
            check_splits("ctrl-]", sequence, sequence, false);
        }
        check_splits("u", "\x1b[97;5u", "\x1b[97;5u", false);
    }
}

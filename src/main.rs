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
    #[command(about = "Keep a Rex server's sessions mirrored in Herdr without focusing them")]
    Watch {
        #[arg(long, help = "Turn new, untagged Herdr workspaces into Rex sessions")]
        adopt_new_workspaces: bool,
    },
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
    #[arg(
        long,
        conflicts_with = "no_own",
        help = "Claim size ownership immediately instead of on first input"
    )]
    own: bool,
    #[arg(long, help = "Never claim size ownership")]
    no_own: bool,
    #[arg(long, value_name="KEY", default_value="ctrl-]", value_parser=detach_key)]
    detach_key: DetachKey,
}

#[derive(Clone, Copy)]
enum DetachKey {
    None,
    Plain(u8),
    Ctrl(u8),
}

impl DetachKey {
    fn raw(self) -> Option<u8> {
        match self {
            Self::None => None,
            Self::Plain(byte) => Some(byte),
            Self::Ctrl(byte) => Some(byte & 31),
        }
    }
}

fn detach_key(key: &str) -> Result<DetachKey, String> {
    match key.as_bytes() {
        b"none" => Ok(DetachKey::None),
        [byte] if byte.is_ascii() => Ok(DetachKey::Plain(*byte)),
        [prefix @ .., byte]
            if prefix.eq_ignore_ascii_case(b"ctrl-")
                && (b'@'..=b'_').contains(&byte.to_ascii_uppercase()) =>
        {
            Ok(DetachKey::Ctrl(byte.to_ascii_lowercase()))
        }
        _ => Err("expected none, one ASCII character or ctrl-KEY (e.g. ctrl-])".into()),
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
        DetachKey::None => return Forward,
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

#[derive(Default)]
struct Input {
    text: String,
    user_input: bool,
    detach: bool,
}

fn terminal_report(params: &str, final_byte: u8) -> bool {
    match final_byte {
        b'R' => params.contains(';'),
        b'c' => params.starts_with(['?', '>']),
        b'I' | b'O' => params.is_empty(),
        b'u' => params.starts_with('?'),
        b'y' => params.ends_with('$'),
        b't' | b'n' => true,
        _ => false,
    }
}

fn filter_input(input: &mut Vec<u8>, key: DetachKey) -> Result<Input> {
    let text = match std::str::from_utf8(input) {
        Ok(text) => text,
        Err(error) if error.error_len().is_none() => {
            std::str::from_utf8(&input[..error.valid_up_to()])?
        }
        Err(_) => bail!("Rex terminal.write requires UTF-8 input"),
    };
    let mut output = Input::default();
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
                    KeyAction::Detach => {
                        output.detach = true;
                        break;
                    }
                    KeyAction::Drop => (),
                    KeyAction::Forward => {
                        output.text.push_str(sequence);
                        output.user_input |= !terminal_report(&body[..end], final_byte);
                    }
                }
                rest = tail;
                continue;
            }
        }
        if Some(character) == key.raw().map(char::from) {
            output.detach = true;
            break;
        }
        output.user_input = true;
        output.text.push(character);
        rest = &rest[character.len_utf8()..];
    }
    input.drain(..text.len() - rest.len());
    Ok(output)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let Args { server, command } = Args::parse();
    let servers = Servers::load(matches!(command, Command::Watch { .. }))?;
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
        Command::Watch {
            adopt_new_workspaces,
        } => mirror::watch(servers.single(selected)?, adopt_new_workspaces).await,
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
    let mut owned = false;
    let result = tokio::select! {
        result = run(&args, &mut control, &block, &mut owned) => result,
        _ = interrupt.recv() => Ok(None),
        _ = terminate.recv() => Ok(None),
        _ = hangup.recv() => Ok(None),
        _ = quit.recv() => Ok(None),
        _ = suspend.recv() => Ok(None),
    };
    if owned {
        let _ = timeout(
            Duration::from_secs(2),
            control.call("session.disown_block", block.claim()),
        )
        .await;
    }
    control.close().await;
    if let Some(code) = result?
        && args.detach_key.raw().is_some()
    {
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

async fn claim(
    control: &mut Control,
    block: &Block,
    tty: &Tty,
    owned: &mut bool,
) -> Result<(u16, u16)> {
    control.call("session.own_block", block.claim()).await?;
    *owned = true;
    resize(control, block, tty).await
}

async fn run(
    args: &Attach,
    control: &mut Control,
    block: &Block,
    owned: &mut bool,
) -> Result<Option<i64>> {
    let mut winch = signal(SignalKind::window_change())?;
    let tty = Tty::raw().context("enter raw tty mode")?;
    let mut outer = if args.own {
        claim(control, block, &tty, owned).await?
    } else {
        resize(control, block, &tty).await?
    };
    let mut data = Data::open(control, block).await?;
    let mut input = [0; 8192];
    let mut pending = Vec::new();
    let mut escape_deadline = Instant::now();
    let mut metadata = herdr::PaneMetadata::new(args.detach_key.raw().is_none());
    let mut refresh = tokio::time::interval(Duration::from_secs(1));
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let exit = loop {
        let forwarded = tokio::select! {
            biased;
            message = control.event() => {
                if let Some(event) = block.event(&message?) {
                    match event["type"].as_str() {
                        Some("block_closed") => break None,
                        Some("block_owner_changed") => *owned = event["payload"]["owner"] == block.client,
                        _ => {}
                    }
                }
                continue;
            }
            _ = refresh.tick(), if metadata.is_some() => {
                if let Some(metadata) = &mut metadata && let Ok(process) = control.call(
                    "com.superlogical.terminal.process", block.terminal(json!({})),
                ).await {
                    metadata.update(&process);
                }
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
                if args.detach_key.raw() == Some(0x1b) {break None;}
                Input { text: String::from_utf8(std::mem::take(&mut pending))?, user_input: true, detach: false }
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
        if !forwarded.text.is_empty() {
            if forwarded.user_input && !args.no_own && !*owned {
                outer = claim(control, block, &tty, owned).await?;
            }
            control
                .call(
                    "com.superlogical.terminal.write",
                    block.terminal(json!({"data":forwarded.text})),
                )
                .await?;
        }
        if forwarded.detach {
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
        assert_eq!(attach_args(&[]).detach_key.raw(), Some(29));
        assert_eq!(detach_key("Ctrl-a").unwrap().raw(), Some(1));
        assert_eq!(detach_key("!").unwrap().raw(), Some(33));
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
                let forwarded = filter_input(&mut pending, key).unwrap();
                output.push_str(&forwarded.text);
                if forwarded.detach {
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
    fn terminal_replies_do_not_count_as_user_input() {
        let key = detach_key("ctrl-]").unwrap();
        let reports = b"\x1b[5;1R\x1b[?62;22c\x1b[I";
        for split in 0..=reports.len() {
            let mut pending = reports[..split].to_vec();
            let first = filter_input(&mut pending, key).unwrap();
            pending.extend_from_slice(&reports[split..]);
            let second = filter_input(&mut pending, key).unwrap();
            assert!(!first.user_input && !second.user_input);
            assert_eq!((first.text + &second.text).as_bytes(), reports);
        }
        let mut mixed = reports.to_vec();
        mixed.extend_from_slice(b"\x1b[A");
        assert!(filter_input(&mut mixed, key).unwrap().user_input);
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
            check_splits("none", press, press, false);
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

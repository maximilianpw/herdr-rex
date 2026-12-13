use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::StreamExt;
use serde_json::json;
use tokio::{
    signal::unix::{SignalKind, signal},
    time::{Instant, sleep_until, timeout},
};
use tokio_tungstenite::tungstenite::{Message, protocol::frame::coding::CloseCode};

use crate::{
    Attach,
    control::{Block, Control},
    data::Data,
    herdr,
    input::{Input, filter_input},
    tty::Tty,
};

pub async fn attach(mut control: Control, args: Attach) -> Result<()> {
    let block = control.attach(&args).await?;
    herdr::report_block(&control.server, &block).await?;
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
        // Rex applies a resize immediately if nobody owns the block.
        tty.size()?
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
                    // A busy Herdr server should only cost a missed status update.
                    let _ = timeout(Duration::from_millis(200), metadata.update(&process)).await;
                }
                continue;
            }
            _ = winch.recv() => {
                outer = if *owned {
                    resize(control, block, &tty).await?
                } else {
                    tty.size()?
                };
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
                        if let Some(code) = data.consume(&bytes, outer, control, block).await? {break Some(code);}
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

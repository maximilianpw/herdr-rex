use crate::{
    control::Control,
    mirror::{new, open},
    server::NamedServer,
};
use anyhow::{Context, Result, ensure};
use futures_util::{StreamExt, stream};
use serde::Serialize;
use std::{
    io::{self, Write},
    process::{Command, Stdio},
    time::Duration,
};

#[derive(Serialize)]
struct Session {
    server: String,
    label: String,
    session_id: String,
    windows: usize,
    blocks: usize,
}

impl Session {
    fn row(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}",
            self.server,
            self.label.replace(char::is_control, " "),
            self.session_id,
            self.windows,
            self.blocks
        )
    }
}

async fn list(server: &NamedServer) -> Result<Vec<Session>> {
    let mut rex = Control::open(server.server.clone()).await?;
    let mut sessions = Vec::new();
    for session in rex.sessions().await? {
        // A session can disappear between the snapshot and either count.
        if let Some((windows, blocks)) = rex.counts(&session.session_id).await? {
            sessions.push(Session {
                server: server.name.clone(),
                label: session.label,
                session_id: session.session_id,
                windows,
                blocks,
            });
        }
    }
    rex.close().await;
    Ok(sessions)
}

async fn reachable(servers: Vec<NamedServer>) -> Vec<(NamedServer, Vec<Session>)> {
    let count = servers.len();
    stream::iter(servers)
        .map(|server| async move {
            match tokio::time::timeout(Duration::from_secs(5), list(&server))
                .await
                .context("timed out")
                .and_then(|result| result)
            {
                Ok(sessions) => Some((server, sessions)),
                Err(error) => {
                    eprintln!("warning: {}: {error:#}", server.name);
                    None
                }
            }
        })
        .buffered(count.max(1))
        .filter_map(std::future::ready)
        .collect()
        .await
}

pub async fn sessions(servers: Vec<NamedServer>, json: bool) -> Result<()> {
    let sessions: Vec<_> = reachable(servers)
        .await
        .into_iter()
        .flat_map(|(_, sessions)| sessions)
        .collect();
    if json {
        println!("{}", serde_json::to_string(&sessions)?);
    } else {
        println!("SERVER\tLABEL\tID\tWINDOWS\tBLOCKS");
        for session in sessions {
            println!("{}", session.row());
        }
    }
    Ok(())
}

fn choose(rows: &str) -> Result<String> {
    match Command::new("fzf")
        .args(["--prompt", "Rex session> "])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
        Ok(mut child) => {
            let written = child.stdin.take().unwrap().write_all(rows.as_bytes());
            let output = child.wait_with_output()?;
            if matches!(output.status.code(), Some(1 | 130)) {
                return Ok(String::new());
            }
            ensure!(output.status.success(), "fzf failed: {}", output.status);
            written?;
            Ok(String::from_utf8(output.stdout)?)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            print!("{rows}Session number (Enter to cancel): ");
            io::stdout().flush()?;
            let mut answer = String::new();
            io::stdin().read_line(&mut answer)?;
            Ok(answer)
        }
        Err(error) => Err(error.into()),
    }
}

pub async fn pick(servers: Vec<NamedServer>) -> Result<()> {
    let available = reachable(servers).await;
    ensure!(!available.is_empty(), "no reachable Rex servers");
    let mut choices = Vec::new();
    let mut rows = String::new();
    for (server, sessions) in &available {
        for session in sessions {
            choices.push((server, Some(session)));
            rows.push_str(&format!("{}\t{}\n", choices.len(), session.row()));
        }
        choices.push((server, None));
        rows.push_str(&format!(
            "{}\t+ new session on {}\n",
            choices.len(),
            server.name
        ));
    }
    let answer = choose(&rows)?;
    let Some(number) = answer.split_whitespace().next() else {
        return Ok(());
    };
    let &(server, session) = number
        .parse::<usize>()
        .ok()
        .and_then(|index| index.checked_sub(1))
        .and_then(|index| choices.get(index))
        .context("invalid session number")?;
    match session {
        Some(session) => open(server.clone(), &session.session_id).await,
        None => new(server.clone(), None, None).await,
    }
}

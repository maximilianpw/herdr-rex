use std::{
    collections::BTreeSet,
    io::{self, Write},
    process::{Command, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Direction,
    control::{Control, array},
    herdr::{self, call, field},
    server::NamedServer,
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
    let result = rex
        .call("session.attach_all", json!({"event_scope":"session"}))
        .await?;
    let mut sessions = Vec::new();
    for session in array(&result["sessions"]) {
        let id = field(session, "session_id")?;
        let query = json!({"session_id":id});
        let view = rex.call("session.view", query.clone()).await?;
        let blocks = rex.call("session.list_blocks", query).await?;
        sessions.push(Session {
            server: server.name.clone(),
            label: field(session, "label")?.into(),
            session_id: id.into(),
            windows: array(&view["windows"]).len(),
            blocks: array(&blocks["blocks"]).len(),
        });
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

fn shell(cwd: Option<String>) -> Value {
    let mut layout = json!({"block":{"flavor":"com.superlogical.terminal.shell"}});
    if let Some(dir) = cwd {
        layout["block"]["options"] = json!({"cwd":dir});
    }
    layout
}

pub async fn new(server: NamedServer, label: Option<String>, cwd: Option<String>) -> Result<()> {
    let mut rex = Control::open(server.server).await?;
    let mut query = json!({"initial_windows":[{"layout":shell(cwd)}]});
    if let Some(label) = label {
        query["label"] = label.into();
    }
    let created = rex.call("session.create", query).await?;
    mirror(&mut rex, field(&created, "session_id")?, &server.name).await
}

pub async fn open(server: NamedServer, session: &str) -> Result<()> {
    let mut rex = Control::open(server.server).await?;
    let target = rex.resolve(Some(session), None).await?;
    mirror(&mut rex, field(&target, "session_id")?, &server.name).await
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Layout {
    Leaf { block_id: String },
    Branch { split: Box<Split> },
}

#[derive(Deserialize)]
struct Split {
    split_id: String,
    direction: String,
    ratio: f64,
    before: Layout,
    after: Layout,
}

impl Layout {
    fn blocks(&self, blocks: &mut BTreeSet<String>) {
        match self {
            Self::Leaf { block_id } => {
                blocks.insert(block_id.clone());
            }
            Self::Branch { split } => {
                split.before.blocks(blocks);
                split.after.blocks(blocks);
            }
        }
    }

    fn ratio(&self, id: &str) -> Option<f64> {
        match self {
            Self::Leaf { .. } => None,
            Self::Branch { split } if split.split_id == id => Some(split.ratio),
            Self::Branch { split } => split.before.ratio(id).or_else(|| split.after.ratio(id)),
        }
    }

    fn contains(&self, focused: &str) -> bool {
        match self {
            Self::Leaf { block_id } => block_id == focused,
            Self::Branch { split } => {
                split.before.contains(focused) || split.after.contains(focused)
            }
        }
    }

    fn tile(&self, pane: String, focused: &str, leaves: &mut Vec<(String, String)>) -> Result<()> {
        match self {
            Self::Leaf { block_id } => leaves.push((pane, block_id.clone())),
            Self::Branch { split } => {
                let direction = if split.direction == "vertical" {
                    "down"
                } else {
                    "right"
                };
                let other =
                    herdr::split(&pane, direction, split.ratio, split.after.contains(focused))?;
                split.before.tile(pane, focused, leaves)?;
                split.after.tile(other, focused, leaves)?;
            }
        }
        Ok(())
    }
}

async fn mirror(rex: &mut Control, session: &str, name: &str) -> Result<()> {
    let server = rex.server.address();
    let existing = call(&["workspace", "list"])?;
    let existing = array(&existing["workspaces"]).iter().find(|workspace| {
        let tokens = &workspace["tokens"];
        tokens["rex_server"] == server && tokens["rex_session"] == session
    });
    let query = json!({"session_id":session});
    let attached = rex.call("session.attach", query.clone()).await?;
    let view = &attached["view"];
    let blocks = rex.call("session.list_blocks", query).await?;
    rex.close().await;
    let mut skipped = Vec::new();
    let mut windows = Vec::new();
    for window in array(&view["windows"]) {
        for layer in array(&window["layers"]) {
            if layer["kind"] == "tiled" {
                if !layer["layout"].is_null() {
                    windows.push((
                        window,
                        serde_json::from_value::<Layout>(layer["layout"].clone())?,
                    ));
                }
            } else {
                skipped.push(format!("floating layer {}", field(layer, "layer_id")?));
            }
        }
    }
    for block in array(&blocks["blocks"]) {
        if block["placement"] != "placed" {
            skipped.push(format!("detached block {}", field(block, "block_id")?));
        }
    }
    if !skipped.is_empty() {
        eprintln!("Skipping {}", skipped.join(", "));
    }
    ensure!(!windows.is_empty(), "session has no tiled blocks");
    let created;
    let (workspace, mut first, mut tabs) = if let Some(record) = existing {
        let workspace = field(record, "workspace_id")?;
        (
            workspace,
            None,
            herdr::mirrored_tabs(workspace, &server, session)?,
        )
    } else {
        let label = view["label"].as_str().unwrap_or(session);
        let label = if name == "local" {
            label.to_owned()
        } else {
            format!("{name}: {label}")
        };
        created = call(&["workspace", "create", "--label", &label, "--focus"])?;
        let workspace = field(&created["workspace"], "workspace_id")?;
        call(&[
            "workspace",
            "report-metadata",
            workspace,
            "--source",
            "herdr-rex",
            "--token",
            &format!("rex_server={server}"),
            "--token",
            &format!("rex_session={session}"),
        ])?;
        (workspace, Some(&created), Default::default())
    };
    let mut active = None;
    for (window, layout) in windows {
        let mut blocks = BTreeSet::new();
        layout.blocks(&mut blocks);
        let is_active = window["window_id"] == view["active_window_id"];
        if let Some(id) = tabs
            .iter()
            .find(|(_, present)| **present == blocks)
            .map(|(id, _)| id.clone())
        {
            tabs.remove(&id);
            if is_active {
                active = Some(id);
            }
            continue;
        }
        let label = window["label"]
            .as_str()
            .unwrap_or(field(window, "window_id")?);
        let tab;
        let root = if let Some(created) = first.take() {
            call(&["tab", "rename", field(&created["tab"], "tab_id")?, label])?;
            &created["root_pane"]
        } else {
            tab = herdr::tab(workspace, label)?;
            &tab["root_pane"]
        };
        let id = field(root, "tab_id")?;
        if is_active {
            active = Some(id.to_owned());
        }
        let mut leaves = Vec::new();
        layout.tile(
            field(root, "pane_id")?.into(),
            window["focused_block_id"].as_str().unwrap_or_default(),
            &mut leaves,
        )?;
        for (pane, block) in leaves {
            herdr::launch(&pane, &server, session, &block)?;
        }
        if let Some((old, _)) = tabs
            .iter()
            .find(|(_, present)| !present.is_disjoint(&blocks))
        {
            herdr::move_before(workspace, id, old)?;
        }
    }
    for old in tabs.keys() {
        call(&["tab", "close", old])?;
    }
    call(&["workspace", "focus", workspace])?;
    if let Some(tab) = active {
        call(&["tab", "focus", &tab])?;
    }
    Ok(())
}

pub enum Change {
    Split(Direction),
    NewWindow,
    Close,
}

pub async fn change(pane: herdr::ActivePane, change: Change) -> Result<()> {
    let mut rex = Control::open(pane.server).await?;
    let session = &pane.session;
    rex.call("session.attach", json!({"session_id":session}))
        .await?;
    let (created, target) = match change {
        Change::Close => {
            rex.call(
                "block.close",
                json!({"session_id":session, "block_id":pane.block}),
            )
            .await?;
            return Ok(());
        }
        Change::Split(direction) => {
            let (axis, side) = match direction {
                Direction::Right => ("horizontal", "right"),
                Direction::Down => ("vertical", "down"),
            };
            let result = rex
                .call(
                    "session.new_split",
                    json!({"session_id":session, "anchor_id":pane.block,
                "direction":axis,"side":"after","layout":shell(None),"focus":true}),
                )
                .await?;
            let view = rex
                .call("session.view", json!({"session_id":session}))
                .await?;
            let ratio = result["split_ids"][0]
                .as_str()
                .and_then(|id| {
                    array(&view["windows"])
                        .iter()
                        .flat_map(|window| array(&window["layers"]))
                        .find_map(|layer| {
                            serde_json::from_value::<Layout>(layer["layout"].clone())
                                .ok()?
                                .ratio(id)
                        })
                })
                .unwrap_or(0.5);
            (result, herdr::split(&pane.id, side, ratio, true)?)
        }
        Change::NewWindow => {
            let result = rex
                .call(
                    "session.new_window",
                    json!({"session_id":session,"layout":shell(None)}),
                )
                .await?;
            let view = rex
                .call("session.view", json!({"session_id":session}))
                .await?;
            let window = array(&view["windows"])
                .iter()
                .find(|window| window["window_id"] == result["window_id"])
                .context("new Rex window disappeared")?;
            let label = window["label"]
                .as_str()
                .unwrap_or(field(window, "window_id")?);
            let tab = herdr::tab(&pane.workspace, label)?;
            (result, field(&tab["root_pane"], "pane_id")?.to_owned())
        }
    };
    let block = created["block_ids"][0]
        .as_str()
        .context("missing new block ID")?;
    herdr::launch(&target, &rex.server.address(), session, block)
}

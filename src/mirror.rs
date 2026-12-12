use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    process::{Command, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    signal::unix::{SignalKind, signal},
    time::{Instant, sleep, sleep_until, timeout},
};

use crate::{
    Direction,
    control::{Control, SessionChange, array, session_change},
    herdr::{self, Panes, call, field},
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

impl Split {
    fn add_after(&self, pane: &str, focused: &str) -> Result<String> {
        let direction = if self.direction == "vertical" {
            "down"
        } else {
            "right"
        };
        herdr::split(pane, direction, self.ratio, self.after.contains(focused))
    }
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

    fn nearest(&self, panes: &Panes) -> Option<(usize, &str)> {
        match self {
            Self::Leaf { block_id } => panes.contains_key(block_id).then_some((0, block_id)),
            Self::Branch { split } => [split.after.nearest(panes), split.before.nearest(panes)]
                .into_iter()
                .flatten()
                .min_by_key(|(depth, _)| *depth)
                .map(|(depth, block)| (depth + 1, block)),
        }
    }

    fn plan<'a>(&'a self, panes: &Panes, steps: &mut Vec<(&'a str, &'a Split)>) -> Option<()> {
        match self {
            Self::Leaf { block_id } => panes.contains_key(block_id).then_some(()),
            Self::Branch { split } => {
                if split.after.nearest(panes).is_none() {
                    let (_, anchor) = split.before.nearest(panes)?;
                    steps.push((anchor, split));
                } else {
                    split.after.plan(panes, steps)?;
                }
                split.before.plan(panes, steps)
            }
        }
    }

    fn tile(&self, pane: String, focused: &str, leaves: &mut Vec<(String, String)>) -> Result<()> {
        match self {
            Self::Leaf { block_id } => leaves.push((pane, block_id.clone())),
            Self::Branch { split } => {
                let other = split.add_after(&pane, focused)?;
                split.before.tile(pane, focused, leaves)?;
                split.after.tile(other, focused, leaves)?;
            }
        }
        Ok(())
    }
}

async fn mirror(rex: &mut Control, session: &str, name: &str) -> Result<()> {
    let server = rex.server.address();
    let query = json!({"session_id":session});
    let attached = rex.call("session.attach", query.clone()).await?;
    let view = &attached["view"];
    let blocks = rex.call("session.list_blocks", query).await?;
    rex.close().await;
    let mut skipped = Vec::new();
    for block in array(&blocks["blocks"]) {
        if block["placement"] != "placed" {
            skipped.push(format!("detached block {}", field(block, "block_id")?));
        }
    }
    for window in array(&view["windows"]) {
        for layer in array(&window["layers"]) {
            if layer["kind"] != "tiled" {
                skipped.push(format!("floating layer {}", field(layer, "layer_id")?));
            }
        }
    }
    if !skipped.is_empty() {
        eprintln!("Skipping {}", skipped.join(", "));
    }
    reconcile(&server, session, name, view, true)
}

fn workspaces(server: &str) -> Result<BTreeMap<String, String>> {
    let result = call(&["workspace", "list"])?;
    let mut mirrored = BTreeMap::new();
    for workspace in array(&result["workspaces"]) {
        let tokens = &workspace["tokens"];
        if tokens["rex_server"] == server
            && let Some(session) = tokens["rex_session"].as_str()
        {
            mirrored.insert(
                session.to_owned(),
                field(workspace, "workspace_id")?.to_owned(),
            );
        }
    }
    Ok(mirrored)
}

fn reconcile(server: &str, session: &str, name: &str, view: &Value, focus: bool) -> Result<()> {
    ensure!(
        view["session_id"] == session
            && matches!(view.get("windows"), Some(Value::Array(_) | Value::Null)),
        "invalid Rex session view"
    );
    let mut windows = Vec::new();
    for window in array(&view["windows"]) {
        for layer in array(&window["layers"]) {
            if layer["kind"] == "tiled" && !layer["layout"].is_null() {
                windows.push((
                    window,
                    serde_json::from_value::<Layout>(layer["layout"].clone())?,
                ));
            }
        }
    }
    ensure!(!focus || !windows.is_empty(), "session has no tiled blocks");
    let existing = workspaces(server)?;
    let created;
    let (workspace, mut first, mut tabs) = if let Some(workspace) = existing.get(session) {
        (
            workspace.as_str(),
            None,
            herdr::mirrored_tabs(workspace, server, session)?,
        )
    } else {
        if windows.is_empty() {
            return Ok(());
        }
        let label = view["label"].as_str().unwrap_or(session);
        let label = if name == "local" {
            label.to_owned()
        } else {
            format!("{name}: {label}")
        };
        created = call(&[
            "workspace",
            "create",
            "--label",
            &label,
            if focus { "--focus" } else { "--no-focus" },
        ])?;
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
        let focused = if focus {
            window["focused_block_id"].as_str().unwrap_or_default()
        } else {
            ""
        };
        let mut leaves = Vec::new();
        let mut steps = Vec::new();
        if let Some((id, panes)) = tabs
            .iter()
            .filter(|(_, panes)| panes.keys().all(|block| blocks.contains(block)))
            .max_by_key(|(_, panes)| panes.len())
            && (panes.len() == blocks.len() || layout.plan(panes, &mut steps).is_some())
        {
            for (anchor, split) in steps {
                let pane = split.add_after(&panes[anchor], focused)?;
                split.after.tile(pane, focused, &mut leaves)?;
            }
            for (pane, block) in leaves {
                herdr::launch(&pane, server, session, &block)?;
                if !focus {
                    eprintln!("{session}: added pane for {block}");
                }
            }
            let id = id.clone();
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
            tab = herdr::tab(workspace, label, focus)?;
            &tab["root_pane"]
        };
        let id = field(root, "tab_id")?;
        if is_active {
            active = Some(id.to_owned());
        }
        layout.tile(field(root, "pane_id")?.into(), focused, &mut leaves)?;
        for (pane, block) in leaves {
            herdr::launch(&pane, server, session, &block)?;
        }
        if !focus {
            eprintln!("{session}: created tab {id} in {workspace}");
        }
        if let Some((old, _)) = tabs
            .iter()
            .find(|(_, present)| present.keys().any(|block| blocks.contains(block)))
        {
            herdr::move_before(workspace, id, old)?;
        }
    }
    for old in tabs.keys() {
        call(&["tab", "close", old])?;
        if !focus {
            eprintln!("{session}: closed tab {old}");
        }
    }
    if focus {
        call(&["workspace", "focus", workspace])?;
        if let Some(tab) = active {
            call(&["tab", "focus", &tab])?;
        }
    }
    Ok(())
}

const RETRY_LIMIT: Duration = Duration::from_secs(5);
const INITIAL_RETRY: Duration = Duration::from_millis(250);
const DEBOUNCE: Duration = Duration::from_millis(150);

#[derive(Default)]
struct Pending(BTreeMap<String, (Instant, SessionChange)>);

impl Pending {
    fn schedule(&mut self, session: &str, change: SessionChange, now: Instant) {
        let deadline = match change {
            SessionChange::Reconcile => now + DEBOUNCE,
            SessionChange::Destroy => now,
        };
        self.0.insert(session.to_owned(), (deadline, change));
    }

    fn next(&self) -> Option<(&str, Instant)> {
        self.0
            .iter()
            .min_by_key(|(_, (deadline, _))| deadline)
            .map(|(session, &(deadline, _))| (session.as_str(), deadline))
    }

    async fn ready(&mut self) -> (String, SessionChange) {
        let Some((session, deadline)) = self.next() else {
            return std::future::pending().await;
        };
        sleep_until(deadline).await;
        let session = session.to_owned();
        let (_, change) = self.0.remove(&session).unwrap();
        (session, change)
    }
}

fn log_error(context: &str, error: &anyhow::Error) {
    eprintln!(
        "{context}: {}",
        format!("{error:#}").replace(['\r', '\n'], " ")
    );
}

pub async fn watch(server: NamedServer) -> Result<()> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let retry = async {
        let mut delay = INITIAL_RETRY;
        loop {
            let started = Instant::now();
            if let Err(error) = watch_connection(&server).await {
                log_error(&server.name, &error);
            }
            if started.elapsed() >= RETRY_LIMIT {
                delay = INITIAL_RETRY;
            }
            sleep(delay).await;
            delay = (delay * 2).min(RETRY_LIMIT);
        }
    };
    tokio::select! {
        _ = interrupt.recv() => Ok(()),
        _ = terminate.recv() => Ok(()),
        result = retry => result,
    }
}

async fn watch_connection(server: &NamedServer) -> Result<()> {
    let address = server.server.address();
    let mut existing = workspaces(&address)?;
    let mut rex = timeout(RETRY_LIMIT, Control::open(server.server.clone())).await??;
    let snapshot = timeout(
        RETRY_LIMIT,
        rex.call("session.attach_all", json!({"event_scope":"session"})),
    )
    .await??;
    let mut pending = Pending::default();
    let now = Instant::now();
    ensure!(
        matches!(
            snapshot.get("sessions"),
            Some(Value::Array(_) | Value::Null)
        ),
        "invalid Rex session list"
    );
    for session in array(&snapshot["sessions"]) {
        let id = field(session, "session_id")?;
        existing.remove(id);
        pending.0.insert(id.into(), (now, SessionChange::Reconcile));
    }
    for session in existing.keys() {
        pending.schedule(session, SessionChange::Destroy, now);
    }
    eprintln!("{}: watching Rex sessions", server.name);
    let mut probe = now + RETRY_LIMIT;
    loop {
        let (session, change) = tokio::select! {
            biased;
            _ = sleep_until(probe) => {
                workspaces(&address)?;
                probe = Instant::now() + RETRY_LIMIT;
                continue;
            }
            ready = pending.ready() => ready,
            message = rex.event() => {
                if let Some((session, change)) = session_change(&message?) {
                    pending.schedule(session, change, Instant::now());
                }
                continue;
            }
        };
        let result = match change {
            SessionChange::Destroy => {
                if let Some(workspace) = workspaces(&address)?.get(&session) {
                    call(&["workspace", "close", workspace])
                        .map(|_| eprintln!("{session}: closed workspace {workspace}"))
                } else {
                    Ok(())
                }
            }
            SessionChange::Reconcile => {
                let view = timeout(
                    RETRY_LIMIT,
                    rex.call("session.view", json!({"session_id":session})),
                )
                .await?;
                view.and_then(|view| reconcile(&address, &session, &server.name, &view, false))
            }
        };
        if let Err(error) = result {
            workspaces(&address)?;
            log_error(&session, &error);
        }
    }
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
            let tab = herdr::tab(&pane.workspace, label, true)?;
            (result, field(&tab["root_pane"], "pane_id")?.to_owned())
        }
    };
    let block = created["block_ids"][0]
        .as_str()
        .context("missing new block ID")?;
    herdr::launch(&target, &rex.server.address(), session, block)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn changes_coalesce_per_session_and_destroy_cancels_pending_work() {
        use SessionChange::*;
        let now = Instant::now();
        let mut pending = Pending::default();
        pending.schedule("first", Reconcile, now);
        pending.schedule("second", Reconcile, now + Duration::from_millis(10));
        pending.schedule("first", Reconcile, now + Duration::from_millis(20));
        assert_eq!(
            pending.next(),
            Some(("second", now + Duration::from_millis(160)))
        );
        pending.schedule("second", Destroy, now);
        assert_eq!(pending.ready().await, ("second".into(), Destroy));
        assert_eq!(
            pending.next(),
            Some(("first", now + Duration::from_millis(170)))
        );
        assert_eq!(pending.0.len(), 1);
    }

    fn leaf(block: &str) -> Layout {
        Layout::Leaf {
            block_id: block.into(),
        }
    }

    fn branch(before: Layout, after: Layout, direction: &str, ratio: f64) -> Layout {
        Layout::Branch {
            split: Box::new(Split {
                split_id: String::new(),
                direction: direction.into(),
                ratio,
                before,
                after,
            }),
        }
    }

    #[test]
    fn split_plan_uses_nearest_sibling_and_tiles_new_subtrees_once() {
        let panes = Panes::from([
            ("left".into(), "pane1".into()),
            ("top".into(), "pane2".into()),
        ]);
        let layout = branch(
            leaf("left"),
            branch(
                branch(leaf("top"), leaf("beside"), "horizontal", 0.6),
                branch(leaf("bottom"), leaf("other"), "horizontal", 0.5),
                "vertical",
                0.3,
            ),
            "horizontal",
            0.7,
        );
        let mut steps = Vec::new();
        layout.plan(&panes, &mut steps).unwrap();
        let splits: Vec<_> = steps
            .iter()
            .map(|(anchor, split)| (*anchor, split.direction.as_str(), split.ratio))
            .collect();
        assert_eq!(
            splits,
            [("top", "vertical", 0.3), ("top", "horizontal", 0.6)]
        );
        assert!(steps[0].1.after.contains("bottom") && steps[0].1.after.contains("other"));
    }

    #[test]
    fn split_plan_requires_an_existing_before_pane() {
        let layout = branch(leaf("new"), leaf("old"), "vertical", 0.4);
        let mut panes = Panes::new();
        assert!(layout.plan(&panes, &mut Vec::new()).is_none());
        panes.insert("old".into(), "pane1".into());
        assert!(layout.plan(&panes, &mut Vec::new()).is_none());
        panes.insert("new".into(), "pane2".into());
        let mut steps = Vec::new();
        layout.plan(&panes, &mut steps).unwrap();
        assert!(steps.is_empty());
    }
}

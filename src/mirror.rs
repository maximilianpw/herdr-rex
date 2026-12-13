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
    herdr::{self, Changes, Panes, Snapshot, Tab, Workspace, call, field},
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
    reconcile(
        &mut herdr::snapshot(&server)?,
        &server,
        session,
        name,
        view,
        true,
    )
}

fn workspace_for(state: &Snapshot, session: &str) -> Option<String> {
    state
        .iter()
        .find(|(_, workspace)| workspace.session.as_deref() == Some(session))
        .map(|(id, _)| id.clone())
}

fn reconcile(
    state: &mut Snapshot,
    server: &str,
    session: &str,
    name: &str,
    view: &Value,
    focus: bool,
) -> Result<()> {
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
    let label = view["label"].as_str().unwrap_or(session);
    let label = if name == "local" {
        label.to_owned()
    } else {
        format!("{name}: {label}")
    };
    let created;
    let (id, mut first) = if let Some(id) = workspace_for(state, session) {
        if state[&id].label != label {
            call(&["workspace", "rename", &id, &label])?;
            state.get_mut(&id).unwrap().label = label;
        }
        (id, None)
    } else {
        if windows.is_empty() {
            return Ok(());
        }
        created = call(&[
            "workspace",
            "create",
            "--label",
            &label,
            if focus { "--focus" } else { "--no-focus" },
        ])?;
        let workspace = field(&created["workspace"], "workspace_id")?;
        herdr::report_workspace(workspace, server, session)?;
        state.insert(
            workspace.into(),
            Workspace {
                label,
                session: Some(session.into()),
                ..Default::default()
            },
        );
        (workspace.into(), Some(&created))
    };
    let workspace = id.as_str();
    let current = &mut state.get_mut(workspace).unwrap().tabs;
    let mut tabs: BTreeMap<_, _> = current
        .iter()
        .filter(|(_, tab)| !tab.panes.is_empty() && tab.native.is_empty())
        .map(|(id, tab)| (id.clone(), tab.panes.clone()))
        .collect();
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
        let label = window["label"]
            .as_str()
            .unwrap_or(field(window, "window_id")?);
        if let Some((id, panes)) = tabs
            .iter()
            .filter(|(_, panes)| panes.keys().all(|block| blocks.contains(block)))
            .max_by_key(|(_, panes)| panes.len())
            && (panes.len() == blocks.len() || layout.plan(panes, &mut steps).is_some())
        {
            let tab = current.get_mut(id).unwrap();
            if tab.label != label {
                call(&["tab", "rename", id, label])?;
                tab.label = label.into();
            }
            for (anchor, split) in steps {
                let pane = split.add_after(&panes[anchor], focused)?;
                split.after.tile(pane, focused, &mut leaves)?;
            }
            for (pane, block) in leaves {
                herdr::launch(&pane, server, session, &block)?;
                if !focus {
                    eprintln!("{session}: added pane for {block}");
                }
                tab.panes.insert(block, pane);
            }
            let id = id.clone();
            tabs.remove(&id);
            if is_active {
                active = Some(id);
            }
            continue;
        }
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
        let tab = current.entry(id.into()).or_default();
        tab.label = label.into();
        for (pane, block) in leaves {
            herdr::launch(&pane, server, session, &block)?;
            tab.panes.insert(block, pane);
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
        current.remove(old);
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

fn new_block(result: &Value) -> Result<&str> {
    result["block_ids"][0]
        .as_str()
        .context("missing new block ID")
}

fn adopt_pane(tab: &mut Tab, pane: &str, server: &str, session: &str, block: &str) -> Result<()> {
    herdr::launch(pane, server, session, block)?;
    tab.native.remove(pane);
    tab.panes.insert(block.into(), pane.into());
    eprintln!("{session}: adopted {pane} as {block}");
    Ok(())
}

async fn adopt_workspace(rex: &mut Control, id: &str, workspace: &mut Workspace) -> Result<()> {
    let (tab_id, tab) = workspace
        .tabs
        .iter_mut()
        .next()
        .context("workspace has no tab")?;
    let layout = herdr::Layout::export(tab_id)?;
    let (pane, cwd) = layout.root();
    ensure!(tab.native.contains(pane), "workspace root changed");
    let result = rex
        .call(
            "session.create",
            json!({"label":workspace.label,
        "initial_windows":[{"window_label":tab.label,"layout":shell(cwd)}]}),
        )
        .await?;
    let session = field(&result, "session_id")?;
    let block = new_block(&result["initial_windows"][0])?;
    let server = rex.server.address();
    let launch = herdr::report_workspace(id, &server, session)
        .and_then(|()| adopt_pane(tab, pane, &server, session, block));
    if let Err(error) = launch {
        rex.call("session.destroy", json!({"session_id":session}))
            .await?;
        return Err(error);
    }
    workspace.session = Some(session.into());
    Ok(())
}

async fn adopt_tab(
    rex: &mut Control,
    session: &str,
    id: &str,
    tab: &mut Tab,
    old: Option<&Tab>,
) -> Result<()> {
    let fresh: BTreeSet<_> = tab
        .native
        .iter()
        .filter(|pane| !old.is_some_and(|tab| tab.native.contains(*pane)))
        .cloned()
        .collect();
    if fresh.is_empty() {
        return Ok(());
    }
    let layout = herdr::Layout::export(id)?;
    let server = rex.server.address();
    let (root, cwd) = layout.root();
    if old.is_none() && tab.panes.is_empty() && fresh.contains(root) {
        let result = rex
            .call(
                "session.new_window",
                json!({"session_id":session,"window_label":tab.label,"layout":shell(cwd)}),
            )
            .await?;
        if let Err(error) = adopt_pane(tab, root, &server, session, new_block(&result)?) {
            rex.call(
                "session.close_window",
                json!({"session_id":session,"window_id":field(&result,"window_id")?}),
            )
            .await?;
            return Err(error);
        }
    }
    let mut steps = Vec::new();
    layout.splits(&mut steps);
    for step in steps {
        if !fresh.contains(step.pane) {
            continue;
        }
        let Some((anchor, _)) = tab.panes.iter().find(|(_, pane)| *pane == step.anchor) else {
            continue;
        };
        let result = rex.call("session.new_split", json!({"session_id":session,"anchor_id":anchor,
            "direction":step.direction,"side":"after","ratio":step.ratio,"layout":shell(step.cwd),"focus":true})).await?;
        let block = new_block(&result)?;
        if let Err(error) = adopt_pane(tab, step.pane, &server, session, block) {
            rex.call(
                "block.close",
                json!({"session_id":session,"block_id":block}),
            )
            .await?;
            return Err(error);
        }
    }
    Ok(())
}

fn window_blocks(window: &Value) -> impl Iterator<Item = &str> {
    array(&window["layers"])
        .iter()
        .filter(|layer| layer["kind"] == "tiled")
        .flat_map(|layer| array(&layer["blocks"]))
        .filter_map(|block| block["block_id"].as_str())
}

fn closed_blocks<'a>(
    old: &Tab,
    current: &Workspace,
    closed: &BTreeSet<String>,
    whole_tab: bool,
    window: &'a Value,
) -> Vec<&'a str> {
    window_blocks(window)
        .filter(|block| {
            old.panes
                .get(*block)
                .is_some_and(|pane| whole_tab || closed.contains(pane))
                && !current
                    .tabs
                    .values()
                    .any(|tab| tab.panes.contains_key(*block))
        })
        .collect()
}

async fn edit_session(
    rex: &mut Control,
    name: &str,
    id: &str,
    old: &Workspace,
    current: Option<&Workspace>,
    changes: &Changes,
) -> Result<()> {
    let Some(session) = old.session.as_deref() else {
        return Ok(());
    };
    if current.is_none() && !changes.closed.contains(id) {
        return Ok(());
    }
    let Some(view) = rex.live_view(session).await? else {
        return Ok(());
    };
    let Some(workspace) = current else {
        rex.call(
            "session.destroy",
            json!({"session_id":session,"undoable":false}),
        )
        .await?;
        eprintln!("{session}: destroyed session");
        return Ok(());
    };
    if workspace.label != old.label {
        let label = if name == "local" {
            &workspace.label
        } else {
            workspace
                .label
                .strip_prefix(&format!("{name}: "))
                .unwrap_or(&workspace.label)
        };
        if view["label"] != label {
            rex.call(
                "session.set_label",
                json!({"session_id":session,"label":label}),
            )
            .await?;
        }
    }
    for (id, tab) in &old.tabs {
        let present = workspace.tabs.get(id);
        let whole_tab = present.is_none() && changes.closed.contains(id);
        if present == Some(tab) {
            continue;
        }
        for window in array(&view["windows"]) {
            if !window_blocks(window).any(|block| tab.panes.contains_key(block)) {
                continue;
            }
            let window_id = field(window, "window_id")?;
            if let Some(now) = present
                && now.label != tab.label
                && window["label"] != now.label
            {
                rex.call(
                    "session.set_window_label",
                    json!({"session_id":session,"window_id":window_id,"label":now.label}),
                )
                .await?;
            }
            let closed = closed_blocks(tab, workspace, &changes.closed, whole_tab, window);
            if closed.is_empty() {
                continue;
            }
            if whole_tab && closed.len() == window_blocks(window).count() {
                rex.call(
                    "session.close_window",
                    json!({"session_id":session,"window_id":window_id}),
                )
                .await?;
                eprintln!("{session}: closed window {window_id}");
            } else {
                for block in closed {
                    rex.call(
                        "block.close",
                        json!({"session_id":session,"block_id":block}),
                    )
                    .await?;
                    eprintln!("{session}: closed block {block}");
                }
            }
        }
    }
    Ok(())
}

fn should_adopt(workspace: &Workspace, old: Option<&Workspace>, enabled: bool) -> bool {
    enabled
        && old.is_none()
        && workspace.session.is_none()
        && !workspace.foreign
        && !workspace.tabs.is_empty()
}

async fn apply_herdr(
    rex: &mut Control,
    name: &str,
    previous: &Snapshot,
    state: &mut Snapshot,
    changes: &Changes,
    adopt: bool,
) -> Result<()> {
    for (id, old) in previous {
        let Some(session) = old.session.as_deref() else {
            continue;
        };
        let current = state.get(id);
        if current == Some(old) || current.is_some_and(|workspace| workspace.session != old.session)
        {
            continue;
        }
        if let Err(error) = timeout(
            RETRY_LIMIT,
            edit_session(rex, name, id, old, current, changes),
        )
        .await?
        {
            log_error(session, &error);
        }
    }
    for (id, workspace) in state {
        let old = previous.get(id);
        if should_adopt(workspace, old, adopt)
            && let Err(error) = timeout(RETRY_LIMIT, adopt_workspace(rex, id, workspace)).await?
        {
            log_error(id, &error);
        }
        let Some(session) = workspace.session.as_deref() else {
            continue;
        };
        for (tab_id, tab) in &mut workspace.tabs {
            if !tab.native.is_empty()
                && let Err(error) = timeout(
                    RETRY_LIMIT,
                    adopt_tab(
                        rex,
                        session,
                        tab_id,
                        tab,
                        old.and_then(|old| old.tabs.get(tab_id)),
                    ),
                )
                .await?
            {
                log_error(tab_id, &error);
            }
        }
    }
    Ok(())
}

pub async fn watch(server: NamedServer, adopt: bool) -> Result<()> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let retry = async {
        let mut delay = INITIAL_RETRY;
        loop {
            let started = Instant::now();
            if let Err(error) = watch_connection(&server, adopt).await {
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

async fn watch_connection(server: &NamedServer, adopt: bool) -> Result<()> {
    let address = server.server.address();
    let mut events = timeout(RETRY_LIMIT, herdr::Events::subscribe()).await??;
    let mut state = herdr::snapshot(&address)?;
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
        pending.0.insert(id.into(), (now, SessionChange::Reconcile));
    }
    for session in state
        .values()
        .filter_map(|workspace| workspace.session.as_deref())
    {
        if !pending.0.contains_key(session) {
            pending.schedule(session, SessionChange::Destroy, now);
        }
    }
    eprintln!("{}: watching Rex sessions", server.name);
    let mut probe = now + RETRY_LIMIT;
    let mut changes = Changes::default();
    loop {
        let ready = tokio::select! {
            biased;
            message = events.next() => {
                changes.record(&message?)?;
                probe = probe.min(Instant::now() + Duration::from_millis(60));
                continue;
            }
            _ = sleep_until(probe) => None,
            ready = pending.ready() => Some(ready),
            message = rex.event() => {
                if let Some((session, change)) = session_change(&message?) {
                    pending.schedule(session, change, Instant::now());
                }
                continue;
            }
        };
        let mut current = herdr::snapshot(&address)?;
        let deadline = Instant::now() + DEBOUNCE;
        while changes.awaiting_close(&state, &current) {
            let Ok(message) = tokio::time::timeout_at(deadline, events.next()).await else {
                break;
            };
            changes.record(&message?)?;
            current = herdr::snapshot(&address)?;
        }
        apply_herdr(
            &mut rex,
            &server.name,
            &state,
            &mut current,
            &changes,
            adopt,
        )
        .await?;
        state = current;
        changes = Changes::default();
        probe = Instant::now() + RETRY_LIMIT;
        let Some((session, change)) = ready else {
            continue;
        };
        let result = match change {
            SessionChange::Destroy => {
                if let Some(workspace) = workspace_for(&state, &session) {
                    call(&["workspace", "close", &workspace]).map(|_| {
                        state.remove(&workspace);
                        eprintln!("{session}: closed workspace {workspace}")
                    })
                } else {
                    Ok(())
                }
            }
            SessionChange::Reconcile => {
                match timeout(RETRY_LIMIT, rex.live_view(&session)).await? {
                    Ok(Some(view)) => {
                        reconcile(&mut state, &address, &session, &server.name, &view, false)
                    }
                    Ok(None) => Ok(()),
                    Err(error) => Err(error),
                }
            }
        };
        if let Err(error) = result {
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
    let block = new_block(&created)?;
    herdr::launch(&target, &rex.server.address(), session, block)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adoption_excludes_startup_foreign_and_already_mirrored_workspaces() {
        let mut workspace = Workspace::default();
        workspace.tabs.insert("t1".into(), Tab::default());
        assert!(!should_adopt(&workspace, None, false));
        assert!(!should_adopt(&workspace, Some(&workspace), true));
        assert!(should_adopt(&workspace, None, true));
        workspace.foreign = true;
        assert!(!should_adopt(&workspace, None, true));
        workspace.foreign = false;
        workspace.session = Some("mirrored".into());
        assert!(!should_adopt(&workspace, None, true));
    }

    #[test]
    fn tab_rebuilds_and_rex_side_closes_do_not_echo() {
        let mut old = Tab::default();
        old.panes.insert("live".into(), "p1".into());
        old.panes.insert("gone".into(), "p2".into());
        let window = json!({"layers":[{"kind":"tiled","blocks":[{"block_id":"live"}]}]});
        let mut current = Workspace::default();
        let mut closed = BTreeSet::from(["p2".into()]);
        assert!(closed_blocks(&old, &current, &closed, false, &window).is_empty());
        closed.insert("p1".into());
        assert_eq!(
            closed_blocks(&old, &current, &closed, false, &window),
            ["live"]
        );
        let replacement = current.tabs.entry("new".into()).or_default();
        replacement.panes.insert("live".into(), "p3".into());
        assert!(closed_blocks(&old, &current, &closed, true, &window).is_empty());
    }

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

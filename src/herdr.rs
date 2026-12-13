use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::Path,
    process::Command,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, Lines};

use crate::{
    control::{Block, array},
    server::Server,
};

fn command(args: &[&str]) -> Result<Value> {
    let output = Command::new(env::var_os("HERDR_BIN_PATH").unwrap_or_else(|| "herdr".into()))
        .args(args)
        .output()
        .context("run herdr")?;
    ensure!(
        output.status.success(),
        "herdr {} {}: {}{}",
        args[0],
        args[1],
        String::from_utf8_lossy(&output.stderr).trim(),
        String::from_utf8_lossy(&output.stdout).trim()
    );
    if output.stdout.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&output.stdout).context("invalid Herdr response")
}

pub fn call(args: &[&str]) -> Result<Value> {
    let mut response = command(args)?;
    ensure!(
        response["error"].is_null(),
        "herdr {} {}: {}",
        args[0],
        args[1],
        response["error"]
    );
    Ok(response["result"].take())
}

pub fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .with_context(|| format!("missing {key}"))
}

fn report(pane: &str, server: &str, session: &str, block: &str) -> Result<()> {
    call(&[
        "pane",
        "report-metadata",
        pane,
        "--source",
        "herdr-rex",
        "--token",
        &format!("rex_server={server}"),
        "--token",
        &format!("rex_session={session}"),
        "--token",
        &format!("rex_block={block}"),
    ])?;
    Ok(())
}

pub fn report_block(server: &Server, block: &Block) -> Result<()> {
    let Ok(pane) = env::var("HERDR_PANE_ID") else {
        return Ok(());
    };
    report(&pane, &server.address(), &block.session, &block.block)?;
    if let Some(label) = block.label.as_deref().filter(|label| !label.is_empty()) {
        call(&["pane", "rename", &pane, label])?;
    }
    Ok(())
}

pub struct PaneMetadata {
    pane: String,
    agent: Option<String>,
}

fn agent_name(process: &Value) -> Option<&str> {
    ["script", "argv0", "name"].into_iter().find_map(|key| {
        let name = Path::new(process[key].as_str()?).file_stem()?.to_str()?;
        matches!(
            name,
            "claude" | "codex" | "pi" | "gemini" | "opencode" | "aider" | "copilot"
        )
        .then_some(name)
    })
}

impl PaneMetadata {
    pub fn new(mirrored: bool) -> Option<Self> {
        mirrored.then_some(())?;
        Some(Self {
            pane: env::var("HERDR_PANE_ID").ok()?,
            agent: None,
        })
    }

    pub fn update(&mut self, process: &Value) {
        let foreground = &process["foreground"];
        if let Some(cwd) = foreground["cwd"]
            .as_str()
            .or_else(|| process["child"]["cwd"].as_str())
            && Path::new(cwd).is_absolute()
        {
            let _ = env::set_current_dir(cwd);
        }
        let agent = std::iter::once(foreground)
            .chain(array(&process["ancestors"]))
            .chain([&process["child"]])
            .find_map(agent_name);
        if self.agent.as_deref() == agent {
            return;
        }
        if let Some(previous) = &self.agent {
            if call(&[
                "pane",
                "release-agent",
                &self.pane,
                "--source",
                "herdr-rex",
                "--agent",
                previous,
            ])
            .is_err()
            {
                return;
            }
            self.agent = None;
        }
        if let Some(name) = agent
            && call(&[
                "pane",
                "report-agent",
                &self.pane,
                "--source",
                "herdr-rex",
                "--agent",
                name,
                "--state",
                "unknown",
            ])
            .is_ok()
        {
            self.agent = Some(name.into());
        }
    }
}

pub struct ActivePane {
    pub id: String,
    pub workspace: String,
    pub server: Server,
    pub session: String,
    pub block: String,
}

impl ActivePane {
    pub fn get(pane: Option<String>) -> Result<Self> {
        let id = pane
            .or_else(|| env::var("HERDR_ACTIVE_PANE_ID").ok())
            .or_else(|| env::var("HERDR_PANE_ID").ok())
            .context("no active Herdr pane; specify --pane")?;
        let result = call(&["pane", "get", &id])?;
        let pane = &result["pane"];
        let tokens = &pane["tokens"];
        let token = |name| field(tokens, name).with_context(|| format!("{id} is not a Rex pane"));
        Ok(Self {
            workspace: field(pane, "workspace_id")?.into(),
            server: Server::parse(token("rex_server")?)?,
            session: token("rex_session")?.into(),
            block: token("rex_block")?.into(),
            id,
        })
    }
}

pub fn split(pane: &str, direction: &str, ratio: f64, focus: bool) -> Result<String> {
    let result = call(&[
        "pane",
        "split",
        pane,
        "--direction",
        direction,
        "--ratio",
        &ratio.to_string(),
        if focus { "--focus" } else { "--no-focus" },
    ])?;
    Ok(field(&result["pane"], "pane_id")?.into())
}

pub fn tab(workspace: &str, label: &str, focus: bool) -> Result<Value> {
    call(&[
        "tab",
        "create",
        "--workspace",
        workspace,
        "--label",
        label,
        if focus { "--focus" } else { "--no-focus" },
    ])
}

pub type Panes = BTreeMap<String, String>;

#[derive(Default, PartialEq)]
pub struct Tab {
    pub label: String,
    pub panes: Panes,
    pub native: BTreeSet<String>,
}

#[derive(Default, PartialEq)]
pub struct Workspace {
    pub label: String,
    pub session: Option<String>,
    pub tabs: BTreeMap<String, Tab>,
    pub foreign: bool,
}

pub type Snapshot = BTreeMap<String, Workspace>;

fn tagged(tokens: &Value) -> bool {
    ["rex_server", "rex_session", "rex_block"]
        .iter()
        .any(|key| !tokens[key].is_null())
}

pub fn snapshot(server: &str) -> Result<Snapshot> {
    let response = call(&["api", "snapshot"])?;
    let state = &response["snapshot"];
    let mut result = Snapshot::new();
    for key in ["workspaces", "tabs", "panes"] {
        ensure!(
            state[key].is_array(),
            "invalid Herdr snapshot: missing {key}"
        );
    }
    for entry in array(&state["workspaces"]) {
        let tokens = &entry["tokens"];
        let session = if tokens["rex_server"] == server {
            Some(field(tokens, "rex_session")?.into())
        } else if tagged(tokens) {
            continue;
        } else {
            None
        };
        result.insert(
            field(entry, "workspace_id")?.into(),
            Workspace {
                label: field(entry, "label")?.into(),
                session,
                ..Default::default()
            },
        );
    }
    for entry in array(&state["tabs"]) {
        if let Some(workspace) = result.get_mut(field(entry, "workspace_id")?) {
            workspace.tabs.insert(
                field(entry, "tab_id")?.into(),
                Tab {
                    label: field(entry, "label")?.into(),
                    ..Default::default()
                },
            );
        }
    }
    for pane in array(&state["panes"]) {
        let Some(workspace) = result.get_mut(field(pane, "workspace_id")?) else {
            continue;
        };
        let Some(tab) = workspace.tabs.get_mut(field(pane, "tab_id")?) else {
            continue;
        };
        let tokens = &pane["tokens"];
        let id = field(pane, "pane_id")?;
        if workspace.session.is_some()
            && tokens["rex_server"] == server
            && tokens["rex_session"].as_str() == workspace.session.as_deref()
        {
            tab.panes
                .insert(field(tokens, "rex_block")?.into(), id.into());
        } else if !tagged(tokens) {
            tab.native.insert(id.into());
        } else {
            workspace.foreign = true;
            workspace.tabs.remove(field(pane, "tab_id")?);
        }
    }
    Ok(result)
}

pub fn report_workspace(workspace: &str, server: &str, session: &str) -> Result<()> {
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
    Ok(())
}

fn socket_path() -> Result<String> {
    Ok(field(&command(&["status", "server", "--json"])?, "socket")?.into())
}

pub struct Events(Lines<tokio::io::BufReader<tokio::net::UnixStream>>);

#[derive(Default)]
pub struct Changes {
    pub closed: BTreeSet<String>,
    pub exited: BTreeSet<String>,
}

impl Changes {
    pub fn record(&mut self, message: &Value) -> Result<()> {
        let data = &message["data"];
        let (ids, key) = match field(message, "event")? {
            "workspace_closed" if !data["workspace"].is_null() => {
                (&mut self.closed, "workspace_id")
            }
            "tab_closed" => (&mut self.closed, "tab_id"),
            "pane_closed" => (&mut self.closed, "pane_id"),
            "pane_exited" => (&mut self.exited, "pane_id"),
            _ => return Ok(()),
        };
        ids.insert(field(data, key)?.into());
        Ok(())
    }

    pub fn awaiting_close(&self, before: &Snapshot, after: &Snapshot) -> bool {
        before.iter().any(|(id, workspace)| {
            !self.closed.contains(id)
                && workspace.tabs.iter().any(|(tab_id, tab)| {
                    let current = after
                        .get(id)
                        .and_then(|workspace| workspace.tabs.get(tab_id));
                    !self.closed.contains(tab_id)
                        && tab.panes.iter().any(|(block, pane)| {
                            !self.exited.contains(pane)
                                && !self.closed.contains(pane)
                                && !current.is_some_and(|tab| tab.panes.contains_key(block))
                        })
                })
        })
    }
}

impl Events {
    pub async fn subscribe() -> Result<Self> {
        let mut socket = tokio::net::UnixStream::connect(socket_path()?).await?;
        let subscriptions: Vec<_> = [
            "workspace.created",
            "workspace.closed",
            "workspace.renamed",
            "tab.created",
            "tab.closed",
            "tab.renamed",
            "pane.created",
            "pane.closed",
            "pane.exited",
        ]
        .map(|kind| json!({"type":kind}))
        .into();
        let request = json!({"id":"herdr-rex", "method":"events.subscribe", "params":{"subscriptions":subscriptions}});
        socket.write_all(format!("{request}\n").as_bytes()).await?;
        let mut events = Self(tokio::io::BufReader::new(socket).lines());
        ensure!(
            events.next().await?["result"]["type"] == "subscription_started",
            "Herdr subscription failed"
        );
        Ok(events)
    }

    pub async fn next(&mut self) -> Result<Value> {
        let line = self
            .0
            .next_line()
            .await?
            .context("Herdr subscription ended")?;
        let message: Value = serde_json::from_str(&line)?;
        ensure!(
            message["error"].is_null(),
            "Herdr subscription: {}",
            message["error"]
        );
        Ok(message)
    }
}

pub fn move_before(workspace: &str, tab: &str, old: &str) -> Result<()> {
    let result = call(&["tab", "list", "--workspace", workspace])?;
    let index = array(&result["tabs"])
        .iter()
        .position(|entry| entry["tab_id"] == old)
        .context("old tab disappeared")?;
    request("tab.move", json!({"tab_id":tab, "insert_index":index}))?;
    Ok(())
}

fn request(method: &str, params: Value) -> Result<Value> {
    let mut socket = UnixStream::connect(socket_path()?)?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    let request = json!({"id":"herdr-rex", "method":method, "params":params});
    writeln!(socket, "{request}")?;
    let mut line = String::new();
    BufReader::new(socket).read_line(&mut line)?;
    let mut response: Value = serde_json::from_str(&line)?;
    ensure!(
        response["error"].is_null(),
        "{method}: {}",
        response["error"]
    );
    Ok(response["result"].take())
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Layout {
    Pane {
        pane_id: String,
        cwd: Option<String>,
    },
    Split {
        direction: String,
        ratio: f64,
        first: Box<Layout>,
        second: Box<Layout>,
    },
}

pub struct SplitSource<'a> {
    pub pane: &'a str,
    pub anchor: &'a str,
    pub direction: &'a str,
    pub ratio: f64,
    pub cwd: Option<String>,
}

impl Layout {
    pub fn export(tab: &str) -> Result<Self> {
        let mut result = request("layout.export", json!({"tab_id":tab}))?;
        Ok(serde_json::from_value(result["layout"]["root"].take())?)
    }

    pub fn root(&self) -> (&str, Option<String>) {
        match self {
            Self::Pane { pane_id, cwd } => (pane_id, cwd.clone()),
            Self::Split { first, .. } => first.root(),
        }
    }

    pub fn splits<'a>(&'a self, steps: &mut Vec<SplitSource<'a>>) {
        if let Self::Split {
            direction,
            ratio,
            first,
            second,
        } = self
        {
            let (pane, cwd) = second.root();
            steps.push(SplitSource {
                pane,
                anchor: first.root().0,
                direction: if direction == "down" {
                    "vertical"
                } else {
                    "horizontal"
                },
                ratio: *ratio,
                cwd,
            });
            first.splits(steps);
            second.splits(steps);
        }
    }
}

fn quote(value: &str) -> Result<String> {
    ensure!(
        !value.chars().any(char::is_control),
        "control character in pane command"
    );
    Ok(format!("'{}'", value.replace('\'', "'\\''")))
}

pub fn launch(pane: &str, server: &str, session: &str, block: &str) -> Result<()> {
    let exe = env::current_exe()?;
    let command = format!(
        "exec {} --server {} attach --session {} --block {} --detach-key none",
        quote(exe.to_str().context("non-UTF-8 binary path")?)?,
        quote(server)?,
        quote(session)?,
        quote(block)?
    );
    report(pane, server, session, block)?;
    call(&["pane", "run", pane, &command])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_closes_authorize_ending_programs() {
        let mut changes = Changes::default();
        for event in [
            "pane_created",
            "tab_created",
            "workspace_created",
            "pane_exited",
        ] {
            changes
                .record(&json!({"event":event,"data":{"pane_id":"p1"}}))
                .unwrap();
        }
        changes
            .record(&json!({"event":"workspace_closed","data":{"workspace_id":"moved"}}))
            .unwrap();
        assert!(changes.closed.is_empty());
        assert!(changes.exited.contains("p1"));
        for (event, data) in [
            ("pane_closed", json!({"pane_id":"p2"})),
            ("tab_closed", json!({"tab_id":"t1"})),
            (
                "workspace_closed",
                json!({"workspace_id":"w1","workspace":{}}),
            ),
        ] {
            changes.record(&json!({"event":event,"data":data})).unwrap();
        }
        assert_eq!(
            changes.closed,
            BTreeSet::from(["p2".into(), "t1".into(), "w1".into()])
        );
    }

    #[test]
    fn nested_splits_replay_parents_before_their_children() {
        let pane = |id| json!({"type":"pane","pane_id":id});
        let layout: Layout = serde_json::from_value(json!({"type":"split", "direction":"right", "ratio":0.6,
            "first":{"type":"split","direction":"down","ratio":0.4,"first":pane("original"),"second":pane("bottom")},
            "second":{"type":"split","direction":"down","ratio":0.5,"first":pane("new"),"second":pane("nested")}
        })).unwrap();
        let mut steps = Vec::new();
        layout.splits(&mut steps);
        let sources: Vec<_> = steps
            .iter()
            .map(|step| (step.anchor, step.pane, step.direction, step.ratio))
            .collect();
        assert_eq!(
            sources,
            [
                ("original", "new", "horizontal", 0.6),
                ("original", "bottom", "vertical", 0.4),
                ("new", "nested", "vertical", 0.5)
            ]
        );
    }

    #[test]
    fn agent_identity_uses_executable_or_script_not_title() {
        assert_eq!(
            agent_name(&json!({"script":"/tmp/claude.js","name":"node"})),
            Some("claude")
        );
        assert_eq!(agent_name(&json!({"argv0":"/bin/pi"})), Some("pi"));
        assert_eq!(agent_name(&json!({"name":"codex"})), Some("codex"));
        assert_eq!(agent_name(&json!({"title":"codex","name":"fish"})), None);
    }

    #[test]
    fn pane_command_quotes_shell_metacharacters() {
        assert_eq!(quote("one's $(test)").unwrap(), "'one'\\''s $(test)'");
        assert!(quote("one\rtwo").is_err());
    }
}

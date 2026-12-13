use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{File, TryLockError},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    net::UnixStream,
    process::Command,
    sync::OnceCell,
    time::{sleep, timeout},
};

use crate::{
    control::{Block, array, field},
    server::Server,
};

const LIMIT: Duration = Duration::from_secs(5);

async fn socket_path() -> Result<&'static PathBuf> {
    static SOCKET: OnceCell<PathBuf> = OnceCell::const_new();
    SOCKET
        .get_or_try_init(async || {
            let output = timeout(
                LIMIT,
                Command::new(env::var_os("HERDR_BIN_PATH").unwrap_or_else(|| "herdr".into()))
                    .args(["status", "server", "--json"])
                    .kill_on_drop(true)
                    .output(),
            )
            .await?
            .context("locate Herdr server")?;
            ensure!(
                output.status.success(),
                "Herdr status failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            Ok(field(&serde_json::from_slice(&output.stdout)?, "socket")?.into())
        })
        .await
}

// CLI commands and watchers must never observe each other's half-built tabs.
// Use a stable file beside the socket, which Herdr replaces on restart.
pub async fn lock() -> Result<File> {
    let path = socket_path().await?.with_added_extension("herdr-rex.lock");
    let file = File::options().create(true).append(true).open(path)?;
    timeout(LIMIT, async {
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(TryLockError::WouldBlock) => sleep(Duration::from_millis(20)).await,
                Err(TryLockError::Error(e)) => return Err(e.into()),
            }
        }
    })
    .await
    .context("waiting for another Herdr sync")?
}

#[derive(Debug)]
pub struct LaunchRejected;
impl std::fmt::Display for LaunchRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("attachment rejected")
    }
}
impl std::error::Error for LaunchRejected {}

pub struct Events(Lines<BufReader<UnixStream>>);

async fn exchange(method: &str, params: Value) -> Result<(Value, Events)> {
    let path = socket_path().await?;
    timeout(LIMIT, async {
        let mut socket = UnixStream::connect(path).await?;
        let req = json!({"id":"herdr-rex","method":method,"params":params});
        socket.write_all(format!("{req}\n").as_bytes()).await?;
        let mut events = Events(BufReader::new(socket).lines());
        let mut response = events.next().await?;
        if !response["error"].is_null() {
            if method == "pane.send_input" {
                return Err(
                    anyhow::Error::new(LaunchRejected).context(response["error"].to_string())
                );
            }
            anyhow::bail!("{method}: {}", response["error"]);
        }
        ensure!(response["result"].is_object(), "invalid Herdr response");
        Ok((response["result"].take(), events))
    })
    .await
    .with_context(|| format!("Herdr {method} timed out"))?
}

pub async fn call(method: &str, params: Value) -> Result<Value> {
    exchange(method, params)
        .await
        .map(|(result, _)| result)
        .with_context(|| format!("Herdr {method}"))
}

async fn report(pane: &str, server: &str, session: &str, block: &str) -> Result<()> {
    let tokens = json!({"rex_server":server,"rex_session":session,"rex_block":block});
    let params = json!({"pane_id":pane,"source":"herdr-rex","tokens":tokens});
    call("pane.report_metadata", params).await?;
    Ok(())
}

pub async fn report_workspace(id: &str, server: &str, session: &str) -> Result<()> {
    let tokens = json!({"rex_server":server,"rex_session":session});
    let params = json!({"workspace_id":id,"source":"herdr-rex","tokens":tokens});
    call("workspace.report_metadata", params).await?;
    Ok(())
}

pub async fn report_block(server: &Server, block: &Block) -> Result<()> {
    let Ok(pane) = env::var("HERDR_PANE_ID") else {
        return Ok(());
    };
    report(&pane, &server.address(), &block.session, &block.block).await?;
    if let Some(label) = block.label.as_deref().filter(|label| !label.is_empty()) {
        call("pane.rename", json!({"pane_id":pane,"label":label})).await?;
    }
    Ok(())
}

pub struct PaneMetadata {
    pane: String,
    agent: Option<(&'static str, &'static str)>,
}

fn agent_name(process: &Value) -> Option<&'static str> {
    const AGENTS: [&str; 7] = [
        "claude", "codex", "pi", "gemini", "opencode", "aider", "copilot",
    ];
    ["script", "argv0", "invoked_path", "name", "path"]
        .into_iter()
        .find_map(|key| {
            let name = Path::new(process[key].as_str()?).file_stem()?.to_str()?;
            AGENTS.into_iter().find(|&agent| agent == name)
        })
}

fn detected_state(explain: &Value, name: &str) -> Option<&'static str> {
    if explain["agent"] != name
        || explain["skip_state_update"] == true
        || explain["screen_detection_skipped"] == true
    {
        return None;
    }
    match explain["state"].as_str()? {
        "working" => Some("working"),
        "blocked" => Some("blocked"),
        "idle" => Some("idle"),
        "unknown" => Some("unknown"),
        _ => None,
    }
}

impl PaneMetadata {
    pub fn new(mirrored: bool) -> Option<Self> {
        mirrored.then_some(())?;
        Some(Self {
            pane: env::var("HERDR_PANE_ID").ok()?,
            agent: None,
        })
    }

    pub async fn update(&mut self, process: &Value) -> Result<()> {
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
        if let Some((previous, _)) = self.agent
            && Some(previous) != agent
        {
            let params = json!({"pane_id":self.pane,"source":"herdr-rex","agent":previous});
            call("pane.release_agent", params).await?;
            self.agent = None;
        }
        let Some(name) = agent else { return Ok(()) };
        // Herdr needs the remote process label before it can apply its own
        // screen and title rules to the local attachment.
        if self.agent.is_none() {
            self.report(name, "unknown").await?;
        }
        let result = call("agent.explain", json!({"target":self.pane})).await?;
        if let Some(state) = detected_state(&result["explain"], name)
            && self.agent != Some((name, state))
        {
            self.report(name, state).await?;
        }
        Ok(())
    }

    async fn report(&mut self, name: &'static str, state: &'static str) -> Result<()> {
        let params = json!({"pane_id":self.pane,"source":"herdr-rex","agent":name,"state":state});
        call("pane.report_agent", params).await?;
        self.agent = Some((name, state));
        Ok(())
    }
}

pub struct ActivePane {
    pub server: Server,
    pub session: String,
    pub block: String,
}

impl ActivePane {
    pub async fn get(pane: Option<String>) -> Result<Self> {
        let id = pane
            .or_else(|| env::var("HERDR_ACTIVE_PANE_ID").ok())
            .or_else(|| env::var("HERDR_PANE_ID").ok())
            .context("no active Herdr pane; specify --pane")?;
        let result = call("pane.get", json!({"pane_id":id})).await?;
        let tokens = &result["pane"]["tokens"];
        let token = |name| field(tokens, name).with_context(|| format!("{id} is not a Rex pane"));
        Ok(Self {
            server: Server::parse(token("rex_server")?)?,
            session: token("rex_session")?.into(),
            block: token("rex_block")?.into(),
        })
    }
}

pub type Panes = BTreeMap<String, String>;

#[derive(Default, PartialEq)]
pub struct Tab {
    pub label: String,
    pub panes: Panes,
    pub native: BTreeSet<String>,
    pub duplicate: bool,
}

#[derive(Default, PartialEq)]
pub struct Workspace {
    pub label: String,
    pub session: Option<String>,
    pub tabs: BTreeMap<String, Tab>,
    pub foreign: bool,
}

impl Workspace {
    pub fn fully_mirrored(&self) -> bool {
        self.session.is_some()
            && !self.foreign
            && self.tabs.values().all(|tab| tab.native.is_empty())
    }
}

pub type Snapshot = BTreeMap<String, Workspace>;

fn tagged(tokens: &Value) -> bool {
    ["rex_server", "rex_session", "rex_block"]
        .iter()
        .any(|key| !tokens[key].is_null())
}

pub async fn snapshot(server: &str) -> Result<Snapshot> {
    let response = call("session.snapshot", json!({})).await?;
    decode_snapshot(server, &response["snapshot"])
}

fn decode_snapshot(server: &str, state: &Value) -> Result<Snapshot> {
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
            let block = field(tokens, "rex_block")?;
            tab.duplicate |= tab.panes.insert(block.into(), id.into()).is_some();
        } else if !tagged(tokens) {
            tab.native.insert(id.into());
        } else {
            workspace.foreign = true;
            workspace.tabs.remove(field(pane, "tab_id")?);
        }
    }
    Ok(result)
}

#[derive(Default)]
pub struct Changes {
    pub closed: BTreeSet<String>,
    pub exited: BTreeSet<String>,
}

impl Changes {
    pub fn record(&mut self, message: &Value) -> Result<()> {
        ensure!(
            message["error"].is_null(),
            "Herdr subscription: {}",
            message["error"]
        );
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
        let subscriptions = [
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
        .map(|kind| json!({"type":kind}));

        let (response, events) =
            exchange("events.subscribe", json!({"subscriptions":subscriptions})).await?;
        ensure!(
            response["type"] == "subscription_started",
            "Herdr subscription failed"
        );
        Ok(events)
    }

    pub async fn next(&mut self) -> Result<Value> {
        let line = self
            .0
            .next_line()
            .await?
            .context("Herdr connection ended")?;
        Ok(serde_json::from_str(&line)?)
    }
}

fn quote(value: &str) -> Result<String> {
    ensure!(
        !value.chars().any(char::is_control),
        "control character in pane command"
    );
    Ok(format!("'{}'", value.replace('\'', "'\\''")))
}

pub async fn launch(pane: &str, server: &str, session: &str, block: &str) -> Result<()> {
    let exe = env::current_exe()?;
    let command = format!(
        "exec {} --server {} attach --session {} --block {} --detach-key none",
        quote(exe.to_str().context("non-UTF-8 binary path")?)?,
        quote(server)?,
        quote(session)?,
        quote(block)?
    );

    let params = json!({"pane_id":pane,"text":command,"keys":["Enter"]});
    call("pane.send_input", params).await?;
    report(pane, server, session, block).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_blocks_are_marked_for_rebuild_and_native_panes_protect_a_workspace() {
        let tokens = json!({"rex_server":"local","rex_session":"s"});
        let mut state = json!({
            "workspaces":[{"workspace_id":"w","label":"work","tokens":tokens}],
            "tabs":[{"workspace_id":"w","tab_id":"t","label":"shell"}],
            "panes":[]
        });
        let mut block = tokens;
        block["rex_block"] = "b".into();
        let pane =
            |id, tokens| json!({"workspace_id":"w","tab_id":"t","pane_id":id,"tokens":tokens});
        state["panes"] = json!([pane("a", block.clone()), pane("b", block)]);
        let snapshot = decode_snapshot("local", &state).unwrap();
        assert!(snapshot["w"].fully_mirrored());
        assert!(snapshot["w"].tabs["t"].duplicate);
        state["panes"][1] = pane("native", json!({}));
        let snapshot = decode_snapshot("local", &state).unwrap();
        assert!(!snapshot["w"].fully_mirrored());
        assert!(!snapshot["w"].tabs["t"].duplicate);
    }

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
    fn agent_identity_uses_executable_or_script_not_title() {
        assert_eq!(
            agent_name(&json!({"script":"/tmp/claude.js","name":"node"})),
            Some("claude")
        );
        assert_eq!(agent_name(&json!({"argv0":"/bin/pi"})), Some("pi"));
        assert_eq!(agent_name(&json!({"name":"codex"})), Some("codex"));
        assert_eq!(
            agent_name(&json!({"invoked_path":"/bin/claude"})),
            Some("claude")
        );
        assert_eq!(agent_name(&json!({"title":"codex","name":"fish"})), None);
    }

    #[test]
    fn skipped_or_unrelated_detection_preserves_the_last_report() {
        let mut result = json!({"agent":"codex","state":"working"});
        assert_eq!(detected_state(&result, "codex"), Some("working"));
        assert_eq!(detected_state(&result, "pi"), None);
        result["skip_state_update"] = true.into();
        assert_eq!(detected_state(&result, "codex"), None);
        result["skip_state_update"] = false.into();
        result["screen_detection_skipped"] = true.into();
        assert_eq!(detected_state(&result, "codex"), None);
    }

    #[test]
    fn pane_command_quotes_shell_metacharacters() {
        assert_eq!(quote("one's $(test)").unwrap(), "'one'\\''s $(test)'");
        assert!(quote("one\rtwo").is_err());
    }
}

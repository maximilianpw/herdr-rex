use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    process::Command,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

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

pub fn mirrored_tabs(
    workspace: &str,
    server: &str,
    session: &str,
) -> Result<BTreeMap<String, Panes>> {
    let result = call(&["pane", "list", "--workspace", workspace])?;
    let mut tabs = BTreeMap::<String, Panes>::new();
    let mut unrelated = BTreeSet::new();
    for pane in array(&result["panes"]) {
        let tab = field(pane, "tab_id")?;
        let tokens = &pane["tokens"];
        if tokens["rex_server"] == server && tokens["rex_session"] == session {
            tabs.entry(tab.into()).or_default().insert(
                field(tokens, "rex_block")?.into(),
                field(pane, "pane_id")?.into(),
            );
        } else {
            unrelated.insert(tab);
        }
    }
    tabs.retain(|tab, _| !unrelated.contains(tab.as_str()));
    Ok(tabs)
}

pub fn move_before(workspace: &str, tab: &str, old: &str) -> Result<()> {
    let result = call(&["tab", "list", "--workspace", workspace])?;
    let index = array(&result["tabs"])
        .iter()
        .position(|entry| entry["tab_id"] == old)
        .context("old tab disappeared")?;
    let status = command(&["status", "server", "--json"])?;
    let mut socket = UnixStream::connect(field(&status, "socket")?)?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    let request = json!({"id":"herdr-rex", "method":"tab.move", "params":{"tab_id":tab, "insert_index":index}});
    writeln!(socket, "{request}")?;
    let mut line = String::new();
    BufReader::new(socket).read_line(&mut line)?;
    let response: Value = serde_json::from_str(&line)?;
    ensure!(
        response["error"].is_null(),
        "tab.move: {}",
        response["error"]
    );
    Ok(())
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
        "exec {} --server {} attach --session {} --block {}",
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
    fn pane_command_quotes_shell_metacharacters() {
        assert_eq!(quote("one's $(test)").unwrap(), "'one'\\''s $(test)'");
        assert!(quote("one\rtwo").is_err());
    }
}

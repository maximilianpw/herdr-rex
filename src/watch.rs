use crate::{
    control::{Control, SessionChange, field, session_change},
    herdr::{self, Changes, Snapshot, Tab, Workspace, call},
    mirror::{reconcile, shell, workspace_for},
    server::NamedServer,
    view::{Layout, Window},
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
use tokio::{
    signal::unix::{SignalKind, signal},
    time::{Instant, sleep, sleep_until, timeout},
};

const RETRY_LIMIT: Duration = Duration::from_secs(5);
const INITIAL_RETRY: Duration = Duration::from_millis(250);
const DEBOUNCE: Duration = Duration::from_millis(150);

#[derive(Default)]
struct Pending(BTreeMap<String, Instant>);

impl Pending {
    fn schedule(&mut self, session: &str, change: SessionChange, now: Instant) {
        let deadline = match change {
            SessionChange::Reconcile => now + DEBOUNCE,
            SessionChange::Destroy => now,
        };
        self.0.insert(session.to_owned(), deadline);
    }

    fn next(&self) -> Option<(&str, Instant)> {
        self.0
            .iter()
            .min_by_key(|(_, deadline)| *deadline)
            .map(|(session, &deadline)| (session.as_str(), deadline))
    }

    async fn ready(&mut self) -> String {
        let Some((session, deadline)) = self.next() else {
            return std::future::pending().await;
        };
        sleep_until(deadline).await;
        let session = session.to_owned();
        self.0.remove(&session);
        session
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

async fn adopt_pane(
    tab: &mut Tab,
    pane: &str,
    rex: &mut Control,
    session: &str,
    block: &str,
    rollback: (&str, Value),
) -> Result<()> {
    if let Err(error) = herdr::launch(pane, &rex.server.address(), session, block).await {
        // A dropped reply is ambiguous. Only undo a confirmed rejection.
        if error.is::<herdr::LaunchRejected>() {
            rex.call(rollback.0, rollback.1).await?;
        }
        return Err(error);
    }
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
    let layout = Layout::export(tab_id).await?;
    let (pane, cwd) = layout.root();
    ensure!(tab.native.contains(pane), "workspace root changed");
    let initial = json!({"window_label":tab.label,"layout":shell(cwd)});
    let args = json!({"label":workspace.label,"initial_windows":[initial]});
    let result = rex.call("session.create", args).await?;
    let session = field(&result, "session_id")?;
    let block = new_block(&result["initial_windows"][0])?;
    let rollback = ("session.destroy", json!({"session_id":session}));
    adopt_pane(tab, pane, rex, session, block, rollback).await?;
    // Only a workspace with a submitted attachment may follow session destruction.
    herdr::report_workspace(id, &rex.server.address(), session).await?;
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
    let layout = Layout::export(id).await?;
    let (root, cwd) = layout.root();
    if old.is_none() && tab.panes.is_empty() && fresh.contains(root) {
        let args = json!({"session_id":session,"window_label":tab.label,"layout":shell(cwd)});
        let result = rex.call("session.new_window", args).await?;
        let rollback = (
            "session.close_window",
            json!({"session_id":session,"window_id":field(&result,"window_id")?}),
        );
        adopt_pane(tab, root, rex, session, new_block(&result)?, rollback).await?;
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
        let args = json!({
            "session_id":session, "anchor_id":anchor, "direction":step.direction.rex(),
            "side":"after", "ratio":step.ratio, "layout":shell(step.cwd), "focus":true
        });
        let result = rex.call("session.new_split", args).await?;
        let block = new_block(&result)?;
        let rollback = (
            "block.close",
            json!({"session_id":session,"block_id":block}),
        );
        adopt_pane(tab, step.pane, rex, session, block, rollback).await?;
    }
    Ok(())
}

fn closed_blocks<'a>(
    old: &Tab,
    current: &Workspace,
    closed: &BTreeSet<String>,
    whole_tab: bool,
    window: &'a Window,
) -> Vec<&'a str> {
    window
        .blocks
        .iter()
        .map(String::as_str)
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
    session: &str,
    old: &Workspace,
    current: Option<&Workspace>,
    changes: &Changes,
) -> Result<()> {
    let Some(view) = rex.live_view(session).await? else {
        return Ok(());
    };
    let Some(workspace) = current else {
        let args = json!({"session_id":session,"undoable":false});
        rex.call("session.destroy", args).await?;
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
        if view.label != *label {
            let args = json!({"session_id":session,"label":label});
            rex.call("session.set_label", args).await?;
        }
    }
    for (id, tab) in &old.tabs {
        let present = workspace.tabs.get(id);
        let whole_tab = present.is_none() && changes.closed.contains(id);
        if present == Some(tab) {
            continue;
        }
        for window in &view.windows {
            if !window
                .blocks
                .iter()
                .any(|block| tab.panes.contains_key(block))
            {
                continue;
            }
            let window_id = &window.id;
            if let Some(now) = present
                && now.label != tab.label
                && window.label != now.label
            {
                let args = json!({"session_id":session,"window_id":window_id,"label":now.label});
                rex.call("session.set_window_label", args).await?;
            }
            let closed = closed_blocks(tab, workspace, &changes.closed, whole_tab, window);
            if closed.is_empty() {
                continue;
            }
            if whole_tab && closed.len() == window.blocks.len() {
                let args = json!({"session_id":session,"window_id":window_id});
                rex.call("session.close_window", args).await?;
                eprintln!("{session}: closed window {window_id}");
            } else {
                for block in closed {
                    let args = json!({"session_id":session,"block_id":block});
                    rex.call("block.close", args).await?;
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

async fn attempt(id: &str, operation: impl Future<Output = Result<()>>) -> Result<()> {
    if let Err(error) = timeout(RETRY_LIMIT, operation).await? {
        log_error(id, &error);
    }
    Ok(())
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
        match current {
            Some(w) if w == old || w.session != old.session => continue,
            None if !changes.closed.contains(id) => continue,
            _ => {}
        }
        let edit = edit_session(rex, name, session, old, current, changes);
        attempt(session, edit).await?;
    }
    for (id, workspace) in state {
        let old = previous.get(id);
        if should_adopt(workspace, old, adopt) {
            attempt(id, adopt_workspace(rex, id, workspace)).await?;
        }
        let Some(session) = workspace.session.as_deref() else {
            continue;
        };
        for (tab_id, tab) in &mut workspace.tabs {
            if !tab.native.is_empty() {
                let before = old.and_then(|w| w.tabs.get(tab_id));
                attempt(tab_id, adopt_tab(rex, session, tab_id, tab, before)).await?;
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
    let mut events = herdr::Events::subscribe().await?;
    let mut state = {
        let _lock = herdr::lock().await?;
        herdr::snapshot(&address).await?
    };
    let mut rex = timeout(RETRY_LIMIT, Control::open(server.server.clone())).await??;
    let sessions = timeout(RETRY_LIMIT, rex.sessions()).await??;
    let now = Instant::now();
    let mirrored = state
        .values()
        .filter_map(|workspace| workspace.session.clone());
    let live = sessions.into_iter().map(|session| session.session_id);
    let mut pending = Pending(live.chain(mirrored).map(|id| (id, now)).collect());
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
        let _lock = herdr::lock().await?;
        let mut current = herdr::snapshot(&address).await?;
        let deadline = Instant::now() + DEBOUNCE;
        while changes.awaiting_close(&state, &current) {
            let Ok(message) = tokio::time::timeout_at(deadline, events.next()).await else {
                break;
            };
            changes.record(&message?)?;
            current = herdr::snapshot(&address).await?;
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
        let Some(session) = ready else {
            continue;
        };
        let refresh = async {
            // Events schedule a refresh. Only Rex's current answer can retire a workspace.
            if let Some(view) = rex.live_view(&session).await? {
                reconcile(&mut state, &address, &server.name, &view, false).await?;
            } else if let Some(id) = workspace_for(&state, &session)
                && state[&id].fully_mirrored()
            {
                call("workspace.close", json!({"workspace_id":id})).await?;
                state.remove(&id);
            }
            Ok(())
        };
        attempt(&session, refresh).await?;
    }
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
        let window = Window {
            id: "window".into(),
            label: "".into(),
            focused: None,
            layout: Layout::Pane {
                id: "live".into(),
                cwd: None,
            },
            blocks: BTreeSet::from(["live".into()]),
        };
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
        assert_eq!(pending.ready().await, "second");
        assert_eq!(
            pending.next(),
            Some(("first", now + Duration::from_millis(170)))
        );
        assert_eq!(pending.0.len(), 1);
    }
}

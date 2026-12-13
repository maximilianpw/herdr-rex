use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use crate::{
    Direction,
    control::{Control, array, field},
    herdr::{self, Snapshot, Tab, Workspace, call},
    server::NamedServer,
    view::{Layout, Split, View, Window},
};

pub enum Change {
    Split(Direction),
    NewWindow,
    Close,
}

pub fn shell(cwd: Option<String>) -> Value {
    let mut layout = json!({"block":{"flavor":"com.superlogical.terminal.shell"}});
    if let Some(dir) = cwd {
        layout["block"]["options"] = json!({"cwd":dir});
    }
    layout
}

pub async fn new(server: NamedServer, label: Option<String>, cwd: Option<String>) -> Result<()> {
    let mut rex = Control::open(server.server).await?;
    let _lock = herdr::lock().await?;
    let mut query = json!({"initial_windows":[{"layout":shell(cwd)}]});
    if let Some(label) = label {
        query["label"] = label.into();
    }
    let created = rex.call("session.create", query).await?;
    mirror(rex, field(&created, "session_id")?, &server.name, None).await
}

pub async fn open(server: NamedServer, session: &str) -> Result<()> {
    let mut rex = Control::open(server.server).await?;
    let target = rex.resolve(Some(session), None).await?;
    let _lock = herdr::lock().await?;
    mirror(rex, field(&target, "session_id")?, &server.name, None).await
}

pub async fn mirror(
    mut rex: Control,
    session: &str,
    name: &str,
    action: Option<(Change, &str)>,
) -> Result<()> {
    let address = rex.server.address();
    let query = json!({"session_id":session});
    let mut attached = rex.call("session.attach", query.clone()).await?;
    let view = if let Some((action, block)) = action {
        let (method, args) = match action {
            Change::Close => {
                rex.call(
                    "block.close",
                    json!({"session_id":session,"block_id":block}),
                )
                .await?;
                return Ok(());
            }
            Change::Split(direction) => (
                "session.new_split",
                json!({
                    "session_id":session, "anchor_id":block, "direction":direction.rex(),
                    "side":"after", "layout":shell(None), "focus":true
                }),
            ),
            Change::NewWindow => (
                "session.new_window",
                json!({"session_id":session,"layout":shell(None)}),
            ),
        };

        rex.call(method, args).await?;
        rex.live_view(session)
            .await?
            .context("Rex session disappeared")?
    } else {
        let view = View::parse(session, attached["view"].take())?;
        let blocks = rex.call("session.list_blocks", query).await?;
        let mut skipped = Vec::new();
        for block in array(&blocks["blocks"]) {
            if block["placement"] != "placed" {
                skipped.push(format!("detached block {}", field(block, "block_id")?));
            }
        }
        skipped.extend(
            view.floating
                .iter()
                .map(|layer| format!("floating layer {layer}")),
        );
        if !skipped.is_empty() {
            eprintln!("Skipping {}", skipped.join(", "));
        }
        view
    };
    rex.close().await;
    let mut state = herdr::snapshot(&address).await?;
    reconcile(&mut state, &address, name, &view, true).await
}

pub fn workspace_for(state: &Snapshot, session: &str) -> Option<String> {
    state
        .iter()
        .find(|(_, w)| w.session.as_deref() == Some(session))
        .map(|(id, _)| id.clone())
}

async fn extend(tab: &mut Tab, steps: Vec<Split<'_>>, server: &str, session: &str) -> Result<()> {
    for split in steps {
        let anchor = &tab.panes[split.anchor];
        let params = json!({
            "target_pane_id":anchor, "direction":split.direction, "ratio":split.ratio, "focus":false
        });
        let result = call("pane.split", params).await?;
        let pane = field(&result["pane"], "pane_id")?;
        let block = split.pane;
        herdr::launch(pane, server, session, block).await?;
        tab.panes.insert(block.into(), pane.into());
    }
    Ok(())
}

async fn reuse(
    id: &str,
    tab: &mut Tab,
    window: &Window,
    server: &str,
    session: &str,
) -> Result<bool> {
    if tab.duplicate || !tab.panes.keys().all(|block| window.blocks.contains(block)) {
        return Ok(false);
    }
    if tab.panes.len() != window.blocks.len() {
        let old = Layout::export(id).await?;
        let mut steps = Vec::new();
        if !window.layout.extend(&old, &tab.panes, &mut steps) {
            return Ok(false);
        }
        extend(tab, steps, server, session).await?;
    }
    if tab.label != window.label {
        call("tab.rename", json!({"tab_id":id,"label":window.label})).await?;
        tab.label.clone_from(&window.label);
    }
    Ok(true)
}

pub async fn reconcile(
    state: &mut Snapshot,
    server: &str,
    name: &str,
    view: &View,
    focus: bool,
) -> Result<()> {
    let session = &view.session;
    ensure!(
        !focus || !view.windows.is_empty(),
        "session has no tiled blocks"
    );
    let label = if name == "local" {
        view.label.clone()
    } else {
        format!("{name}: {}", view.label)
    };
    let mut first = None;
    let workspace = if let Some(id) = workspace_for(state, session) {
        if state[&id].label != label {
            call("workspace.rename", json!({"workspace_id":id,"label":label})).await?;
            state.get_mut(&id).unwrap().label = label;
        }
        id
    } else {
        if view.windows.is_empty() {
            return Ok(());
        }
        let created = call("workspace.create", json!({"label":label,"focus":focus})).await?;
        let id = field(&created["workspace"], "workspace_id")?.to_owned();
        herdr::report_workspace(&id, server, session).await?;
        state.insert(
            id.clone(),
            Workspace {
                label,
                session: Some(session.clone()),
                ..Default::default()
            },
        );
        first = Some(created);
        id
    };
    let tabs = &mut state.get_mut(&workspace).unwrap().tabs;
    let mut unused: BTreeSet<_> = tabs
        .iter()
        .filter(|(_, tab)| !tab.panes.is_empty() && tab.native.is_empty())
        .map(|(id, _)| id.clone())
        .collect();
    let mut active = None;
    for window in &view.windows {
        let old = unused
            .iter()
            .filter(|id| tabs[*id].panes.keys().any(|b| window.blocks.contains(b)))
            .max_by_key(|id| tabs[*id].panes.len())
            .cloned();
        let id = if let Some(id) = &old
            && reuse(id, tabs.get_mut(id).unwrap(), window, server, session).await?
        {
            unused.remove(id);
            id.clone()
        } else {
            let created = if let Some(initial) = first.take() {
                let tab = field(&initial["tab"], "tab_id")?;
                call("tab.rename", json!({"tab_id":tab,"label":window.label})).await?;
                initial
            } else {
                let params = json!({"workspace_id":workspace,"label":window.label,"focus":false});
                call("tab.create", params).await?
            };
            let root = &created["root_pane"];
            let id = field(root, "tab_id")?.to_owned();
            let pane = field(root, "pane_id")?;
            let block = window.layout.root().0;
            let mut tab = Tab {
                label: window.label.clone(),
                ..Default::default()
            };
            herdr::launch(pane, server, session, block).await?;
            tab.panes.insert(block.into(), pane.into());
            let mut steps = Vec::new();
            window.layout.splits(&mut steps);
            extend(&mut tab, steps, server, session).await?;
            tabs.insert(id.clone(), tab);
            if let Some(old) = old {
                let list = call("tab.list", json!({"workspace_id":workspace})).await?;
                let index = array(&list["tabs"])
                    .iter()
                    .position(|t| t["tab_id"] == old)
                    .context("old tab disappeared")?;
                call("tab.move", json!({"tab_id":id,"insert_index":index})).await?;
            }
            id
        };
        if focus {
            if let Some(block) = &window.focused
                && let Some(pane) = tabs[&id].panes.get(block)
            {
                call("pane.focus", json!({"pane_id":pane})).await?;
            }
            if view.active.as_ref() == Some(&window.id) {
                active = Some(id);
            }
        }
    }
    for old in unused {
        call("tab.close", json!({"tab_id":old})).await?;
        tabs.remove(&old);
    }
    if focus {
        call("workspace.focus", json!({"workspace_id":workspace})).await?;
        if let Some(tab) = active {
            call("tab.focus", json!({"tab_id":tab})).await?;
        }
    }
    Ok(())
}

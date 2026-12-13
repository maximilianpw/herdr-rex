use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    Direction,
    control::field,
    herdr::{Panes, call},
};

pub struct View {
    pub session: String,
    pub label: String,
    pub active: Option<String>,
    pub windows: Vec<Window>,
    pub floating: Vec<String>,
}

pub struct Window {
    pub id: String,
    pub label: String,
    pub focused: Option<String>,
    pub layout: Layout,
    pub blocks: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Layout {
    Pane {
        #[serde(rename = "pane_id")]
        id: String,
        cwd: Option<String>,
    },
    Split(Box<Branch>),
}

#[derive(Deserialize)]
pub struct Branch {
    direction: Direction,
    ratio: f64,
    first: Layout,
    second: Layout,
}

pub struct Split<'a> {
    pub anchor: &'a str,
    pub pane: &'a str,
    pub direction: Direction,
    pub ratio: f64,
    pub cwd: Option<String>,
}

fn nullable_array<'a>(value: &'a Value, key: &str) -> Result<&'a [Value]> {
    match value.get(key) {
        Some(Value::Array(items)) => Ok(items),
        Some(Value::Null) => Ok(&[]),
        _ => anyhow::bail!("invalid Rex {key}"),
    }
}

impl View {
    // Validate the entire view before allowing a missing window to close a tab.
    pub fn parse(session: &str, view: Value) -> Result<Self> {
        ensure!(view["session_id"] == session, "unexpected Rex session");
        let mut windows = Vec::new();
        let mut floating = Vec::new();
        let mut seen = BTreeSet::new();
        for window in nullable_array(&view, "windows")? {
            let id = field(window, "window_id")?;
            for layer in nullable_array(window, "layers")? {
                if field(layer, "kind")? != "tiled" {
                    floating.push(field(layer, "layer_id")?.into());
                    continue;
                }
                let node = layer.get("layout").context("missing tiled layout")?;
                if node.is_null() {
                    continue;
                }

                let mut blocks = BTreeSet::new();
                let layout = Layout::from_rex(node, &mut blocks)?;
                ensure!(
                    blocks.iter().all(|block| seen.insert(block.clone())),
                    "duplicate Rex block"
                );
                windows.push(Window {
                    id: id.into(),
                    label: window["label"].as_str().unwrap_or(id).into(),
                    focused: window["focused_block_id"].as_str().map(str::to_owned),
                    layout,
                    blocks,
                });
            }
        }
        Ok(Self {
            session: session.into(),
            label: view["label"].as_str().unwrap_or(session).into(),
            active: view["active_window_id"].as_str().map(str::to_owned),
            windows,
            floating,
        })
    }
}

impl Layout {
    pub async fn export(tab: &str) -> Result<Self> {
        let mut result = call("layout.export", json!({"tab_id":tab})).await?;
        Ok(serde_json::from_value(result["layout"]["root"].take())?)
    }

    fn from_rex(node: &Value, blocks: &mut BTreeSet<String>) -> Result<Self> {
        match (node["block_id"].as_str(), &node["split"]) {
            (Some(id), Value::Null) => {
                ensure!(blocks.insert(id.into()), "duplicate Rex block");
                Ok(Self::Pane {
                    id: id.into(),
                    cwd: None,
                })
            }
            (None, split) if split.is_object() => {
                let ratio = split["ratio"].as_f64().context("missing split ratio")?;
                ensure!(ratio > 0.0 && ratio < 1.0, "invalid split ratio");
                Ok(Self::Split(Box::new(Branch {
                    direction: serde_json::from_value(split["direction"].clone())?,
                    ratio,
                    first: Self::from_rex(&split["before"], blocks)?,
                    second: Self::from_rex(&split["after"], blocks)?,
                })))
            }
            _ => anyhow::bail!("invalid Rex layout node"),
        }
    }

    pub fn root(&self) -> (&str, Option<String>) {
        match self {
            Self::Pane { id, cwd } => (id, cwd.clone()),
            Self::Split(branch) => branch.first.root(),
        }
    }

    pub fn splits<'a>(&'a self, steps: &mut Vec<Split<'a>>) {
        if let Self::Split(branch) = self {
            let (pane, cwd) = branch.second.root();
            steps.push(Split {
                anchor: branch.first.root().0,
                pane,
                direction: branch.direction,
                ratio: branch.ratio,
                cwd,
            });
            branch.first.splits(steps);
            branch.second.splits(steps);
        }
    }

    // Only a leaf can expand in place. A split around an existing group
    // needs a new tab, even if all its blocks are still present.
    pub fn extend<'a>(&'a self, old: &Self, panes: &Panes, steps: &mut Vec<Split<'a>>) -> bool {
        match (self, old) {
            (_, Self::Pane { id, .. }) if panes.get(self.root().0) == Some(id) => {
                self.splits(steps);
                true
            }
            (Self::Split(new), Self::Split(old)) if new.direction == old.direction => {
                new.first.extend(&old.first, panes, steps)
                    && new.second.extend(&old.second, panes, steps)
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            .map(|step| (step.anchor, step.pane, step.direction.rex(), step.ratio))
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

    fn leaf(id: &str) -> Value {
        json!({"block_id":id})
    }
    fn split(axis: &str, a: Value, b: Value) -> Value {
        json!({"split":{"direction":axis,"ratio":0.4,"before":a,"after":b}})
    }
    fn tree(value: Value) -> Layout {
        Layout::from_rex(&value, &mut BTreeSet::new()).unwrap()
    }

    #[test]
    fn only_expand_the_original_pane_in_place() {
        let old = tree(split("horizontal", leaf("p1"), leaf("p2")));
        let panes = Panes::from([("a".into(), "p1".into()), ("b".into(), "p2".into())]);
        let right = split(
            "vertical",
            split("horizontal", leaf("b"), leaf("c")),
            leaf("d"),
        );
        let target = tree(split("horizontal", leaf("a"), right));
        let mut steps = Vec::new();
        assert!(target.extend(&old, &panes, &mut steps));
        assert_eq!(
            steps
                .iter()
                .map(|s| (s.anchor, s.pane, s.direction.rex(), s.ratio))
                .collect::<Vec<_>>(),
            [("b", "d", "vertical", 0.4), ("b", "c", "horizontal", 0.4)]
        );
        let columns = split("horizontal", leaf("a"), leaf("b"));
        for axis in ["horizontal", "vertical"] {
            let below = tree(split(axis, columns.clone(), leaf("c")));
            assert!(!below.extend(&old, &panes, &mut Vec::new()));
            let before = tree(split(axis, leaf("c"), leaf("b")));
            assert!(!before.extend(&tree(leaf("p2")), &panes, &mut Vec::new()));
        }
    }

    #[test]
    fn invalid_views_do_not_authorize_tab_removal() {
        for layers in [
            json!({}),
            json!([{"kind":"tiled"}]),
            json!([{"kind":"tiled","layout":split("horizontal",leaf("a"),leaf("a"))}]),
        ] {
            let view = json!({"session_id":"s","windows":[{"window_id":"w","layers":layers}]});
            assert!(View::parse("s", view).is_err());
        }
        assert!(
            View::parse("s", json!({"session_id":"s","windows":null}))
                .unwrap()
                .windows
                .is_empty()
        );
    }
}

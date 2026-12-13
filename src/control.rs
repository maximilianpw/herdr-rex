use std::collections::VecDeque;

use anyhow::{Context, Result, bail, ensure};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

use crate::{
    Attach,
    server::{Server, Socket},
};

const CONTROL: &str = "rex.control.v1";
pub const TERMINAL: &str = "rex.data.terminal.v1";

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SessionChange {
    Reconcile,
    Destroy,
}

pub fn session_change(message: &Value) -> Option<(&str, SessionChange)> {
    let event = &message["payload"];
    let payload = &event["payload"];
    match event["type"].as_str()? {
        "session_created" => Some((
            payload["session"]["session_id"].as_str()?,
            SessionChange::Reconcile,
        )),
        "session_destroyed" => Some((payload["session_id"].as_str()?, SessionChange::Destroy)),
        "session_event" => match payload["event"]["type"].as_str()? {
            "session_view_changed"
            | "session_label_changed"
            | "window_label_changed"
            | "window_created"
            | "window_closed"
            | "block_created"
            | "block_closed" => Some((payload["session_id"].as_str()?, SessionChange::Reconcile)),
            _ => None,
        },
        _ => None,
    }
}

pub struct Control {
    pub server: Server,
    socket: Socket,
    id: u64,
    events: VecDeque<Value>,
}

impl Control {
    pub async fn open(server: Server) -> Result<Self> {
        let socket = server.connect("control", CONTROL).await?;
        let mut control = Self {
            server,
            socket,
            id: 0,
            events: VecDeque::new(),
        };
        control
            .send(
                json!({"type":"hello", "api_revision":31, "api_min_revision":31,
            "client":{"kind":"cli", "name":env!("CARGO_PKG_NAME"), "version":env!("CARGO_PKG_VERSION")}}),
            )
            .await?;
        let welcome = control.read().await?;
        ensure!(
            welcome["type"] == "welcome" && welcome["protocol"] == CONTROL,
            "invalid Rex control welcome"
        );
        Ok(control)
    }

    async fn send(&mut self, message: Value) -> Result<()> {
        self.socket.send(Message::text(message.to_string())).await?;
        Ok(())
    }

    pub async fn event(&mut self) -> Result<Value> {
        if let Some(message) = self.events.pop_front() {
            return Ok(message);
        }
        loop {
            let message = self.read().await?;
            if message["type"] == "event" {
                return Ok(message);
            }
        }
    }

    async fn read(&mut self) -> Result<Value> {
        loop {
            match self
                .socket
                .next()
                .await
                .context("Rex control connection ended")??
            {
                Message::Text(text) => return Ok(serde_json::from_str(&text)?),
                Message::Close(frame) => bail!("Rex control connection closed: {frame:?}"),
                _ => continue,
            }
        }
    }

    pub async fn call(&mut self, method: &str, payload: Value) -> Result<Value> {
        self.request(method, payload)
            .await?
            .context("Rex session no longer exists")
    }

    pub async fn live_view(&mut self, session: &str) -> Result<Option<Value>> {
        self.request("session.view", json!({"session_id":session}))
            .await
    }

    async fn request(&mut self, method: &str, payload: Value) -> Result<Option<Value>> {
        self.id += 1;
        let id = self.id.to_string();
        self.send(json!({"type":"request", "id":id, "method":method, "payload":payload}))
            .await?;
        loop {
            let mut response = self.read().await?;
            if response["type"] == "event" {
                self.events.push_back(response);
            } else if response["type"] == "response" && response["id"] == id {
                if method == "session.view" && response["error"]["code"] == "session_not_found" {
                    return Ok(None);
                }
                if let Some(message) = response["error"]["message"].as_str() {
                    bail!("{method}: {message}");
                }
                if method == "session.attach_all" {
                    let seq = response["seq"]
                        .as_u64()
                        .context("missing snapshot sequence")?;
                    self.events
                        .retain(|event| event["seq"].as_u64() > Some(seq));
                }
                return Ok(Some(response["payload"].take()));
            }
        }
    }

    pub async fn resolve(&mut self, session: Option<&str>, block: Option<&str>) -> Result<Value> {
        let resolved = self
            .call("target.resolve", target_query(session, block))
            .await?;
        let result = &resolved["results"][0];
        ensure!(
            result["status"] == "resolved",
            "target {}: {} {}",
            result["query"],
            result["status"],
            result["reason"].as_str().unwrap_or_default()
        );
        Ok(result["target"].clone())
    }

    pub async fn attach(&mut self, args: &Attach) -> Result<Block> {
        let target = self
            .resolve(args.session.as_deref(), args.block.as_deref())
            .await?;
        let session = target["session_id"]
            .as_str()
            .context("missing session ID")?;
        let payload = json!({"session_id": session});
        let attached = self.call("session.attach", payload).await?;
        let view = &attached["view"];
        let block = if args.block.is_some() {
            target["block_id"]
                .as_str()
                .context("missing block ID")?
                .to_owned()
        } else {
            focused_block(view)?.to_owned()
        };
        let label = array(&view["windows"])
            .iter()
            .flat_map(|window| array(&window["layers"]))
            .flat_map(|layer| array(&layer["blocks"]))
            .find(|entry| entry["block_id"] == block)
            .and_then(|entry| {
                let label = entry["label"].as_str()?;
                let flavor = entry["flavor"].as_str()?.rsplit('.').next()?;
                let suffix = block.get(block.len().saturating_sub(8)..)?;
                (label != flavor && label != format!("Block {suffix}")).then_some(label)
            })
            .map(str::to_owned);
        Ok(Block {
            client: attached["client_id"]
                .as_str()
                .context("missing client ID")?
                .into(),
            session: session.to_owned(),
            block,
            label,
        })
    }

    pub async fn close(&mut self) {
        let _ = self.socket.close(None).await;
    }
}

pub struct Block {
    pub client: String,
    pub session: String,
    pub block: String,
    pub label: Option<String>,
}

pub fn array(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

impl Block {
    pub fn event<'a>(&self, message: &'a Value) -> Option<&'a Value> {
        let payload = &message["payload"]["payload"];
        (payload["session_id"] == self.session
            && payload["event"]["payload"]["block_id"] == self.block)
            .then_some(&payload["event"])
    }

    pub fn claim(&self) -> Value {
        json!({"session_id": self.session, "block_ids":[self.block]})
    }

    pub fn terminal(&self, args: Value) -> Value {
        json!({"session_id":self.session,"block_id":self.block,"args":args})
    }

    pub fn ticket(&self) -> Value {
        json!({"session_id":self.session,"block_id":self.block,"data_ref_id":"terminal","subprotocol":TERMINAL})
    }
}

fn target_query(session: Option<&str>, block: Option<&str>) -> Value {
    let Some(block) = block else {
        return json!({"kinds":["session"],"queries":[session.unwrap_or_default()]});
    };
    let mut query = json!({"kinds":["block"],"queries":[block]});
    if let Some(session) = session {
        query["scope"] = json!({"session": session});
    }
    query
}

fn focused_block(view: &Value) -> Result<&str> {
    let active = view["active_window_id"]
        .as_str()
        .context("no active window")?;
    view["windows"]
        .as_array()
        .context("no windows")?
        .iter()
        .find(|window| window["window_id"] == active)
        .and_then(|window| window["focused_block_id"].as_str())
        .context("active window has no focused block")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_session_lifecycle_and_nested_layout_events() {
        use SessionChange::*;
        let created = json!({"payload":{"type":"session_created","payload":{"session":{"session_id":"work"}}}});
        let destroyed =
            json!({"payload":{"type":"session_destroyed","payload":{"session_id":"work"}}});
        assert_eq!(session_change(&created), Some(("work", Reconcile)));
        assert_eq!(session_change(&destroyed), Some(("work", Destroy)));
        let nested = |kind| json!({"payload":{"type":"session_event","payload":{"session_id":"work","event":{"type":kind}}}});
        for kind in [
            "session_view_changed",
            "session_label_changed",
            "window_label_changed",
            "window_created",
            "window_closed",
            "block_created",
            "block_closed",
        ] {
            assert_eq!(session_change(&nested(kind)), Some(("work", Reconcile)));
        }
        for kind in [
            "client_connected",
            "active_window_changed",
            "block_owner_changed",
            "block_event",
            "unknown",
        ] {
            assert_eq!(session_change(&nested(kind)), None);
        }
        assert_eq!(
            session_change(&json!({"payload":{"type":"session_moved"}})),
            None
        );
    }

    #[test]
    fn resolve_labels_ids_and_defaults() {
        assert_eq!(
            target_query(None, None),
            json!({"kinds":["session"],"queries":[""]})
        );
        assert_eq!(
            target_query(Some("work"), None),
            json!({"kinds":["session"],"queries":["work"]})
        );
        assert_eq!(
            target_query(None, Some("block:123")),
            json!({"kinds":["block"],"queries":["block:123"]})
        );
        assert_eq!(
            target_query(Some("session:123"), Some("logs")),
            json!({"kinds":["block"],"queries":["logs"],"scope":{"session":"session:123"}})
        );
    }

    #[test]
    fn focus_belongs_to_active_window() {
        let mut view = json!({"active_window_id":"second","windows":[
            {"window_id":"first","focused_block_id":"wrong"},
            {"window_id":"second","focused_block_id":"right"}]});
        assert_eq!(focused_block(&view).unwrap(), "right");
        view["windows"][1]["focused_block_id"] = Value::Null;
        assert!(focused_block(&view).is_err());
    }
}

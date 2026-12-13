use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{SinkExt, StreamExt};
use tokio::time::{Instant, sleep, timeout};
use tokio_tungstenite::tungstenite::{
    Message,
    protocol::{CloseFrame, frame::coding::CloseCode},
};

use crate::{
    control::{Block, Control, TERMINAL},
    display::Display,
    server::{Server, Socket},
};

fn hello(ticket: &str) -> Result<Vec<u8>> {
    let mut message = vec![1];
    URL_SAFE_NO_PAD.decode_vec(ticket, &mut message)?;
    ensure!(message.len() == 17, "invalid Rex ticket length");
    Ok(message)
}

#[derive(Debug, PartialEq)]
struct Welcome {
    token: [u8; 16],
    grace: Duration,
    nonce: u64,
}

impl Welcome {
    fn resume(&self, count: u64) -> Vec<u8> {
        let mut message = vec![2];
        message.extend(self.token);
        message.extend(count.to_le_bytes());
        message
    }
}

#[derive(Debug, PartialEq)]
enum Reply {
    Welcome(Welcome),
    Reject(&'static str),
}

fn decode(bytes: &[u8]) -> Result<Reply> {
    if let [0x82, reason] = bytes {
        return Ok(Reply::Reject(match reason {
            1 => "unknown or expired ticket or token",
            2 => "already connected",
            3 => "stream unavailable",
            4 => "connection limit reached",
            5 => "malformed handshake or invalid offset",
            6 => "server failure",
            7 => "wrong subprotocol",
            _ => "unknown rejection reason",
        }));
    }
    ensure!(
        bytes.len() == 32 && bytes[0] == 0x81 && bytes[17..20] == [0; 3],
        "invalid Rex data welcome"
    );
    let nonce = u64::from_le_bytes(bytes[24..].try_into()?);
    ensure!(nonce != 0, "zero Rex channel nonce");
    Ok(Reply::Welcome(Welcome {
        token: bytes[1..17].try_into()?,
        grace: Duration::from_millis(u32::from_le_bytes(bytes[20..24].try_into()?).into()),
        nonce,
    }))
}

async fn handshake(server: &Server, message: Vec<u8>) -> Result<(Socket, Reply)> {
    let mut socket = server.connect("data", TERMINAL).await?;
    socket.send(Message::binary(message)).await?;
    loop {
        match socket.next().await.context("no data welcome")?? {
            Message::Binary(bytes) => return Ok((socket, decode(&bytes)?)),
            Message::Close(Some(frame)) if frame.code == CloseCode::Again => {
                return Ok((socket, Reply::Reject("reconnect required")));
            }
            Message::Close(frame) => bail!("data handshake closed: {frame:?}"),
            _ => continue,
        }
    }
}

pub struct Data {
    pub socket: Socket,
    welcome: Welcome,
    consumed: u64,
    display: Display,
}

impl Data {
    pub async fn open(control: &mut Control, block: &Block) -> Result<Self> {
        for attempt in 0..2 {
            let response = control.call("data.connect", block.ticket()).await?;
            let message = hello(
                response["ticket"]
                    .as_str()
                    .context("missing Rex data ticket")?,
            )?;
            let (socket, reply) = handshake(&control.server, message).await?;
            match reply {
                Reply::Welcome(welcome) => {
                    return Ok(Self {
                        socket,
                        display: Display::new(welcome.nonce),
                        welcome,
                        consumed: 0,
                    });
                }
                Reply::Reject(reason) if attempt == 1 => {
                    bail!("Rex data handshake rejected: {reason}")
                }
                Reply::Reject(_) => sleep(Duration::from_millis(100)).await,
            }
        }
        unreachable!()
    }

    pub async fn consume(
        &mut self,
        bytes: &[u8],
        outer: (u16, u16),
        control: &mut Control,
        block: &Block,
    ) -> Result<Option<i64>> {
        let exit = self
            .display
            .consume(bytes, outer, control.formatted_terminal(block))
            .await?;
        self.consumed += bytes.len() as u64;
        Ok(exit)
    }

    pub async fn reconnect(
        &mut self,
        control: &mut Control,
        block: &Block,
        code: Option<CloseCode>,
    ) -> Result<()> {
        let deadline = Instant::now() + self.welcome.grace;
        if code != Some(CloseCode::Again) {
            while Instant::now() < deadline {
                let message = self.welcome.resume(self.consumed);
                match timeout(Duration::from_secs(5), handshake(&control.server, message)).await {
                    Ok(Ok((socket, Reply::Welcome(welcome)))) => {
                        ensure!(
                            welcome.nonce == self.welcome.nonce,
                            "Rex changed nonce on resume"
                        );
                        self.socket = socket;
                        self.welcome = welcome;
                        return Ok(());
                    }
                    Ok(Ok((_, Reply::Reject(_)))) => break,
                    _ => sleep(Duration::from_millis(200)).await,
                }
            }
        }
        *self = Self::open(control, block).await?;
        Ok(())
    }

    pub async fn close(&mut self) {
        let _ = self
            .socket
            .close(Some(CloseFrame {
                code: CloseCode::Normal,
                reason: "".into(),
            }))
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_and_resume_are_binary() {
        let ticket = hello("AAECAwQFBgcICQoLDA0ODw").unwrap();
        assert_eq!(
            ticket,
            [1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        );
        assert!(hello("AA").is_err());
        let welcome = Welcome {
            token: [255; 16],
            grace: Duration::from_secs(60),
            nonce: 42,
        };
        let message = welcome.resume(0x0807060504030201);
        assert_eq!(message[0], 2);
        assert_eq!(message[1..17], welcome.token);
        assert_eq!(message[17..], [1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn welcome_and_rejection() {
        let mut bytes = vec![0x81];
        bytes.extend([7; 16]);
        bytes.extend([0, 0, 0, 0x60, 0xea, 0, 0, 42, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            decode(&bytes).unwrap(),
            Reply::Welcome(Welcome {
                token: [7; 16],
                grace: Duration::from_secs(60),
                nonce: 298
            })
        );
        assert_eq!(
            decode(&[0x82, 3]).unwrap(),
            Reply::Reject("stream unavailable")
        );
        assert!(decode(&bytes[..31]).is_err());
        bytes[24..].fill(0);
        assert!(decode(&bytes).is_err());
    }
}

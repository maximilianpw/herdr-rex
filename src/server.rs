use std::{
    collections::BTreeMap, env, fs, io::ErrorKind, os::unix::fs::FileTypeExt, path::PathBuf,
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, UnixStream},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, client_async_tls,
    tungstenite::{client::IntoClientRequest, http::uri::Authority},
};

pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl Stream for UnixStream {}
impl Stream for TcpStream {}
pub type Socket = WebSocketStream<MaybeTlsStream<Box<dyn Stream>>>;

#[derive(Clone, Debug, PartialEq)]
pub enum Server {
    Unix(String),
    Tcp { authority: Authority, tls: bool },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    default: Option<String>,
    #[serde(default)]
    servers: BTreeMap<String, String>,
}

#[derive(Clone)]
pub struct NamedServer {
    pub name: String,
    pub server: Server,
}

pub struct Servers {
    entries: BTreeMap<String, Server>,
    default: Option<String>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

impl Servers {
    pub fn load() -> Result<Self> {
        let dir = env::var_os("HERDR_PLUGIN_CONFIG_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                env::var_os("XDG_CONFIG_HOME")
                    .filter(|dir| !dir.is_empty())
                    .map(PathBuf::from)
                    .or_else(|| env::home_dir().map(|home| home.join(".config")))
                    .map(|dir| dir.join("herdr-rex"))
            })
            .context("cannot locate herdr-rex config directory")?;
        let path = dir.join("config.toml");
        let text = match fs::read_to_string(&path) {
            Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
            result => result.with_context(|| format!("read {}", path.display()))?,
        };
        let local = env::var("REX_SERVER")
            .ok()
            .or_else(|| {
                env::var("XDG_RUNTIME_DIR")
                    .ok()
                    .map(|dir| format!("{dir}/rex/server.sock"))
            })
            .map(|value| Server::parse(&value))
            .transpose()?
            .filter(|server| match server {
                Server::Unix(path) => {
                    fs::metadata(path).is_ok_and(|info| info.file_type().is_socket())
                }
                Server::Tcp { .. } => true,
            });
        Self::parse(&text, local).with_context(|| format!("parse {}", path.display()))
    }

    fn parse(text: &str, local: Option<Server>) -> Result<Self> {
        let Config {
            mut default,
            servers,
        } = toml::from_str(text)?;
        let mut entries = BTreeMap::new();
        for (name, value) in servers {
            ensure!(valid_name(&name), "invalid Rex server name: {name:?}");
            let server = Server::parse(&value).with_context(|| format!("invalid server {name}"))?;
            entries.insert(name, server);
        }
        if let Some(name) = &default {
            ensure!(entries.contains_key(name), "unknown default server: {name}");
        } else if entries.len() == 1 {
            default = entries.keys().next().cloned();
        }
        if let Some(server) = local {
            entries.entry("local".into()).or_insert(server);
        }
        Ok(Self { entries, default })
    }

    pub fn resolve(&self, value: &str) -> Result<NamedServer> {
        if let Some(server) = self.entries.get(value) {
            return Ok(NamedServer {
                name: value.into(),
                server: server.clone(),
            });
        }
        ensure!(
            !valid_name(value)
                || fs::metadata(value).is_ok_and(|info| info.file_type().is_socket()),
            "unknown Rex server: {value}"
        );
        let server = Server::parse(value)?;
        let name = self
            .entries
            .iter()
            .find(|(_, entry)| **entry == server)
            .map(|(name, _)| name.clone())
            .unwrap_or_else(|| server.address());
        Ok(NamedServer { name, server })
    }

    pub fn single(&self, selected: Option<&str>) -> Result<NamedServer> {
        if let Some(name) = selected.or(self.default.as_deref()) {
            return self.resolve(name);
        }
        if self.entries.contains_key("local") {
            return self.resolve("local");
        }
        ensure!(
            !self.entries.is_empty(),
            "no Rex servers; configure one or supply --server"
        );
        anyhow::bail!(
            "choose a Rex server with --server: {}",
            self.entries.keys().cloned().collect::<Vec<_>>().join(", ")
        )
    }

    pub fn listing(self, selected: Option<&str>) -> Result<Vec<NamedServer>> {
        if let Some(value) = selected {
            return Ok(vec![self.resolve(value)?]);
        }
        Ok(self
            .entries
            .into_iter()
            .map(|(name, server)| NamedServer { name, server })
            .collect())
    }
}

impl Server {
    pub fn parse(value: &str) -> Result<Self> {
        ensure!(
            !value.chars().any(char::is_control),
            "invalid control character in server"
        );
        if let Some((scheme @ ("http" | "https"), host)) = value.split_once("://") {
            let tls = scheme == "https";
            let authority: Authority = host.strip_suffix('/').unwrap_or(host).parse()?;
            ensure!(
                !host.contains('@') && !authority.host().is_empty(),
                "expected a server host without credentials"
            );
            ensure!(
                authority.port_u16().is_some() || (tls && authority.as_str() == authority.host()),
                "expected http://host:port or https://host[:port]"
            );
            return Ok(Self::Tcp { authority, tls });
        }
        let path = value.strip_prefix("unix://").unwrap_or(value);
        ensure!(
            !path.is_empty() && !path.contains("://"),
            "expected a Unix socket path or HTTP(S) server"
        );
        Ok(Self::Unix(
            std::path::absolute(path)?
                .into_os_string()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF-8 socket path"))?,
        ))
    }

    pub fn address(&self) -> String {
        match self {
            Self::Unix(path) => path.clone(),
            Self::Tcp { authority, tls } => {
                format!("{}://{authority}", if *tls { "https" } else { "http" })
            }
        }
    }

    pub async fn connect(&self, endpoint: &str, protocol: &'static str) -> Result<Socket> {
        let (base, stream): (String, Box<dyn Stream>) = match self {
            Self::Unix(path) => (
                "ws://localhost".into(),
                Box::new(
                    UnixStream::connect(path)
                        .await
                        .with_context(|| format!("connect to {path}"))?,
                ),
            ),
            Self::Tcp { authority, tls } => {
                let host = authority.host().trim_matches(['[', ']']);
                let stream = TcpStream::connect((host, authority.port_u16().unwrap_or(443)))
                    .await
                    .with_context(|| format!("connect to {authority}"))?;
                stream.set_nodelay(true)?;
                (
                    format!("{}://{authority}", if *tls { "wss" } else { "ws" }),
                    Box::new(stream),
                )
            }
        };
        let mut request = format!("{base}/api/{endpoint}").into_client_request()?;
        request
            .headers_mut()
            .insert("Sec-WebSocket-Protocol", protocol.parse()?);
        Ok(client_async_tls(request, stream).await?.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rejects_bad_names_keys_defaults_and_addresses() {
        for text in [
            "server = '/old'",
            "default = 'missing'",
            "[servers]\n'bad.name' = '/sock'",
            "[servers]\n'' = '/sock'",
            "[servers]\nmac = 'http://missing-port'",
            "[other]",
        ] {
            assert!(Servers::parse(text, None).is_err(), "{text}");
        }
    }

    #[test]
    fn resolve_named_and_direct_servers() {
        let text = "[servers]\nhome_1 = 'unix:///home.sock'\nMac-2 = 'https://mac.example'";
        let servers = Servers::parse(text, None).unwrap();
        assert!(
            servers
                .single(None)
                .err()
                .unwrap()
                .to_string()
                .contains("Mac-2, home_1")
        );
        assert!(servers.resolve("unknown").is_err());
        assert_eq!(
            servers.resolve("home_1").unwrap().server.address(),
            "/home.sock"
        );
        assert_eq!(servers.resolve("/home.sock").unwrap().name, "home_1");
        assert_eq!(
            servers
                .resolve("http://host:7297")
                .unwrap()
                .server
                .address(),
            "http://host:7297"
        );
        let local = Some(Server::parse("/local.sock").unwrap());
        let many = Servers::parse(text, local.clone()).unwrap();
        assert_eq!(many.single(None).unwrap().name, "local");
        assert_eq!(many.listing(None).unwrap().len(), 3);
        let one = Servers::parse("[servers]\nonly = '/other'", local.clone()).unwrap();
        assert_eq!(one.single(None).unwrap().name, "only");
        let preferred = Servers::parse(&format!("default = 'Mac-2'\n{text}"), local).unwrap();
        assert_eq!(preferred.single(None).unwrap().name, "Mac-2");
        assert_eq!(preferred.single(Some("local")).unwrap().name, "local");
        assert_eq!(preferred.listing(Some("home_1")).unwrap().len(), 1);
    }

    #[test]
    fn server_addresses() {
        assert_eq!(
            Server::parse("unix:///chosen").unwrap().address(),
            "/chosen"
        );
        for value in ["https://example.org", "https://[::1]:8443", "/tmp/rex.sock"] {
            assert_eq!(Server::parse(value).unwrap().address(), value);
        }
        for value in [
            "",
            "unix://",
            "http://host",
            "ssh://host",
            "https://host/path",
            "https://user@host",
        ] {
            assert!(Server::parse(value).is_err(), "{value}");
        }
    }
}

mod attach;
mod control;
mod data;
mod display;
mod herdr;
mod input;
mod mirror;
mod server;
mod sessions;
mod terminal;
mod tty;
mod view;
mod watch;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use control::Control;
use input::{DetachKey, detach_key};
use mirror::Change;
use server::Servers;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Configured name, Unix socket path or HTTP(S) server address
    #[arg(long, global = true)]
    server: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Attach this terminal to a Rex block")]
    Attach(Attach),
    #[command(about = "List Rex sessions with window and block counts")]
    Sessions {
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Mirror a session in Herdr, or pick one interactively")]
    Open { session: Option<String> },
    #[command(about = "Keep a Rex server's sessions mirrored in Herdr without focusing them")]
    Watch {
        #[arg(long, help = "Turn new, untagged Herdr workspaces into Rex sessions")]
        adopt_new_workspaces: bool,
    },
    #[command(about = "Create and open a Rex shell session")]
    New {
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        cwd: Option<String>,
    },
    #[command(about = "Split the current Rex pane")]
    Split {
        #[arg(long, value_enum, default_value = "right")]
        direction: Direction,
        #[arg(long)]
        pane: Option<String>,
    },
    #[command(about = "Add a Rex window and a Herdr tab")]
    NewWindow {
        #[arg(long)]
        pane: Option<String>,
    },
    #[command(about = "Reconcile the current Rex session with its Herdr workspace")]
    Sync {
        #[arg(long)]
        pane: Option<String>,
    },
    #[command(about = "Close the current Rex block and its program")]
    Close {
        #[arg(long)]
        pane: Option<String>,
    },
    #[command(about = "Pick a session to open in Herdr")]
    Pick,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum Direction {
    #[serde(alias = "horizontal")]
    Right,
    #[serde(alias = "vertical")]
    Down,
}

impl Direction {
    fn rex(self) -> &'static str {
        match self {
            Self::Right => "horizontal",
            Self::Down => "vertical",
        }
    }
}

#[derive(clap::Args)]
struct Attach {
    #[arg(long)]
    session: Option<String>,
    #[arg(long)]
    block: Option<String>,
    /// Claim size ownership immediately instead of on first input
    #[arg(long, conflicts_with = "no_own")]
    own: bool,
    #[arg(long, help = "Never claim size ownership")]
    no_own: bool,
    #[arg(long, value_name="KEY", default_value="ctrl-]", value_parser=detach_key)]
    detach_key: DetachKey,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let Args { server, command } = Args::parse();
    let servers = Servers::load(matches!(command, Command::Watch { .. }))?;
    let selected = server.or_else(|| std::env::var("HERDR_REX_SERVER").ok());
    let selected = selected.as_deref();

    let (id, action) = match command {
        Command::Split { pane, direction } => (pane, Some(Change::Split(direction))),
        Command::Close { pane } => (pane, Some(Change::Close)),
        Command::NewWindow { pane } => (pane, Some(Change::NewWindow)),
        Command::Sync { pane } => (pane, None),
        Command::Attach(args) => {
            return attach::attach(Control::open(servers.single(selected)?.server).await?, args)
                .await;
        }
        Command::Sessions { json } => {
            return sessions::sessions(servers.listing(selected)?, json).await;
        }
        Command::Watch {
            adopt_new_workspaces,
        } => return watch::watch(servers.single(selected)?, adopt_new_workspaces).await,
        Command::New { label, cwd } => {
            return mirror::new(servers.single(selected)?, label, cwd).await;
        }
        Command::Open {
            session: Some(session),
        } => return mirror::open(servers.single(selected)?, &session).await,
        Command::Open { session: None } | Command::Pick => {
            return sessions::pick(servers.listing(selected)?).await;
        }
    };
    let _lock = herdr::lock().await?;
    let pane = herdr::ActivePane::get(id).await?;
    let server = servers.resolve(selected.unwrap_or(&pane.server.address()))?;
    if server.server != pane.server {
        bail!("selected server does not match the active Rex pane");
    }
    mirror::mirror(
        Control::open(pane.server).await?,
        &pane.session,
        &server.name,
        action.map(|change| (change, pane.block.as_str())),
    )
    .await
}

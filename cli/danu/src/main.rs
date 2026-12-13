use clap::{Parser, Subcommand};

use danu_arch::{
    data_storage::{DataStorage, DataStorageFile},
    nodeids::NodeID,
    tasks::wait_ms,
    web_rtc::connection::{ConnectionConfig, HostLogin},
};
use danu_modules::{
    dht_router::broker::DHTRouter,
    dht_storage::broker::DHTStorage,
    flo::realm::RealmID,
    network::{broker::NetworkIn, signal::SIGNAL_VERSION},
};
use danu_node::{node::Node, version::VERSION_STRING};
use page::{Page, PageCommands};
use realm::{RealmCommands, RealmHandler};

mod page;
mod realm;

/// The default configuration directory.
const DEFAULT_CONFIG: &str = "./danu-config";
/// The default configuration directory of the danu binary.
const LEGACY_CONFIG: &str = "./flnode";

/// Danu node CLI binary
#[derive(Parser, Debug, Clone)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// Path to the configuration directory
    #[arg(short, long, default_value = DEFAULT_CONFIG)]
    config: String,

    /// Set the name of the node - reverts to a random value if not given
    #[arg(short, long)]
    name: Option<String>,

    /// Uptime interval - to stress test disconnections
    #[arg(short, long)]
    uptime_sec: Option<usize>,

    /// Signalling server URL
    #[arg(short, long, default_value = "wss://signal.fledg.re")]
    signal_url: String,

    /// Stun server - by default points to Google's
    #[arg(long, default_value = "stun:stun.l.google.com:19302")]
    stun_url: String,

    /// Turn server - by default points to danu's open Turn server.
    /// username:password@turn:domain:port, with more URLs of the same server
    /// separated by commas, each `turn:` or `turns:` with an optional
    /// `?transport=udp|tcp`
    #[arg(long, default_value = "something:something@turn:web.fledg.re:3478,turn:web.fledg.re:3478?transport=tcp")]
    turn_url: String,

    /// Disables all stun and turn servers for local tests
    #[arg(long, default_value = "false")]
    disable_turn_stun: bool,

    /// Verbosity of the logger
    #[clap(flatten)]
    verbosity: clap_verbosity_flag::Verbosity<clap_verbosity_flag::InfoLevel>,

    /// Log frequency in seconds
    #[arg(long, default_value = "5")]
    log_freq: u32,

    /// Update frequency of dht_storage in seconds
    #[arg(long, default_value = "60")]
    dht_storage_freq: u32,

    /// Log gossip messages
    #[arg(long, default_value = "false")]
    log_gossip: bool,

    /// Log random router
    #[arg(long, default_value = "false")]
    log_random: bool,

    /// Log dht-storage stats
    #[arg(long, default_value = "false")]
    log_dht_storage: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug, Clone)]
enum Commands {
    /// Handles Realms
    Realm {
        #[command(subcommand)]
        command: RealmCommands,
    },
    /// Adds, removes, and edits pages
    Page {
        #[command(subcommand)]
        command: PageCommands,
    },
    /// Lists cryptographic keys stored
    Crypto {},
    /// Prints the statistics of the different modules and then quits
    Stats {},
}

struct Danu {
    node: Node,
    ds: DHTStorage,
    dr: DHTRouter,
    args: Args,
    realm_ids: Option<Vec<RealmID>>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    let mut logger = env_logger::Builder::new();
    logger.filter_module("danu", args.verbosity.clone().log_level_filter());
    logger.parse_env("RUST_LOG");
    logger.try_init().expect("Failed to initialize logger");

    if args.config == DEFAULT_CONFIG {
        migrate_config_dir(DEFAULT_CONFIG, LEGACY_CONFIG);
    }
    let storage = DataStorageFile::new(args.config.clone(), "danu".into()).migrate_from("fledger");
    let mut node_config = Node::get_config(storage.clone_box())?;
    if let Some(name) = &args.name {
        node_config.info.name = name.clone();
    }

    log::info!(
        "Starting app with version {}/{}",
        SIGNAL_VERSION,
        VERSION_STRING
    );

    let cc = if args.disable_turn_stun {
        ConnectionConfig::from_signal(&args.signal_url)
    } else {
        ConnectionConfig::new(
            args.signal_url.clone(),
            Some(HostLogin::from_url(&args.stun_url)),
            Some(HostLogin::from_login_url(&args.turn_url)?),
        )
    };
    log::debug!("Connecting to websocket at {:?}", cc);
    let node = Node::start_network(Box::new(storage), node_config, cc).await?;
    Danu::run(node, args).await
}

pub enum DanuState {
    Connected(usize),
    DHTAvailable,
    Sync(usize),
    Duration(usize),
    Forever,
}

impl Danu {
    async fn run(node: Node, args: Args) -> anyhow::Result<()> {
        let nc = &node.node_config.info;
        log::info!("Started node {}: {}", nc.get_id(), nc.name);

        let mut f = Danu {
            ds: node.dht_storage.as_ref().unwrap().clone(),
            dr: node.dht_router.as_ref().unwrap().clone(),
            node,
            args,
            realm_ids: None,
        };

        match f.args.command.clone() {
            Some(cmd) => match cmd {
                Commands::Realm { command } => RealmHandler::run(f, command).await,
                Commands::Crypto {} => todo!(),
                Commands::Stats {} => todo!(),
                Commands::Page { command } => Page::run(f, command).await,
            },
            None => f.loop_node(DanuState::Forever).await,
        }
    }

    pub async fn loop_node(&mut self, state: DanuState) -> anyhow::Result<()> {
        let mut count: usize = 0;
        self.node
            .broker_net
            .emit_msg_in(NetworkIn::WSUpdateListRequest)?;
        match state {
            DanuState::Connected(i) => log::info!("Waiting for {i} connected nodes"),
            DanuState::DHTAvailable => log::info!("Waiting for a DHT to be available"),
            DanuState::Sync(_) => log::info!("Synching with neighbours"),
            DanuState::Duration(i) => log::info!("Just hanging around {i} seconds"),
            DanuState::Forever => log::info!("Looping forever"),
        }

        let mut stats = self.dr.stats.borrow().clone();
        loop {
            count += 1;

            wait_ms(1000).await;

            if match state {
                DanuState::Connected(i) => self.dr.stats.borrow().active >= i,
                DanuState::DHTAvailable => !self.ds.stats.borrow().realm_stats.is_empty(),
                DanuState::Sync(i) => {
                    if self.dr.stats.borrow().active == 0
                        || self.ds.stats.borrow().realm_stats.is_empty()
                    {
                        count = 0;
                    } else {
                        self.ds.sync()?;
                        self.ds.propagate()?;
                    }
                    count > i
                }
                DanuState::Duration(i) => count >= i,
                DanuState::Forever => {
                    self.log(count as u32).await?;
                    false
                }
            } {
                return Ok(());
            }
            if (count as u32).is_multiple_of(self.args.dht_storage_freq) {
                self.ds.sync()?;
            }
            let stats_new = self.dr.stats.borrow().clone();
            if stats != stats_new {
                stats = stats_new;
                let active = stats.bucket_nodes.iter().flatten().collect::<Vec<_>>();
                let rest = stats
                    .all_nodes
                    .iter()
                    .filter(|id| !active.contains(id))
                    .collect::<Vec<_>>();
                println!(
                    "dht-connections:   active({}): {}\n                 inactive({}): {}",
                    stats.active,
                    self.print_nodes(active),
                    rest.len(),
                    self.print_nodes(rest)
                );
            }
        }
    }

    fn print_nodes(&self, ids: Vec<&NodeID>) -> String {
        let mut ret = vec![];
        for id in ids {
            let mut one = format!("{id}");
            if let Ok(list) = self.node.nodes_info_all() {
                if let Some(info) = list.get(id) {
                    one += &format!("('{}')", info.name);
                }
            }
            ret.push(one);
        }
        ret.join(" - ")
    }

    pub async fn log(&mut self, i: u32) -> anyhow::Result<()> {
        if i % self.args.log_freq == self.args.log_freq - 1 {
            if self.args.log_random {
                log::info!(
                    "Nodes are: {}",
                    self.node
                        .nodes_online()?
                        .iter()
                        .map(|n| format!("{}/{}", n.name, n.get_id()))
                        .collect::<Vec<_>>()
                        .join(" - ")
                );
            }

            if self.args.log_gossip {
                log::debug!(
                    "Chat messages are: {:?}",
                    self.node.gossip.as_ref().unwrap().chat_events()
                );
            }

            if self.args.log_dht_storage {
                if let Some(ds) = self.node.dht_storage.as_mut() {
                    let rids = ds
                        .stats
                        .borrow()
                        .realm_stats
                        .keys()
                        .cloned()
                        .collect::<Vec<_>>();
                    if rids.is_empty() {
                        log::info!("No realms found.");
                        ds.get_realm_ids().await?;
                        return Ok(());
                    }
                    let print = if let Some(rids_old) = &self.realm_ids {
                        rids_old != &rids
                    } else {
                        true
                    };
                    if print {
                        log::info!(
                            "Realm-IDs are: {}",
                            rids.iter()
                                .map(|rid| format!("{rid}"))
                                .collect::<Vec<_>>()
                                .join(" :: ")
                        );
                        self.realm_ids = Some(rids);
                    }
                };
            }
        }

        Ok(())
    }
}

/// Renames the configuration directory `old` to `new` if only `old` exists,
/// so a node started with the default configuration keeps its keys.
fn migrate_config_dir(new: &str, old: &str) {
    let (new, old) = (std::path::Path::new(new), std::path::Path::new(old));
    if !new.exists() && old.is_dir() {
        match std::fs::rename(old, new) {
            Ok(_) => log::info!("Moved the configuration from {old:?} to {new:?}"),
            Err(e) => log::warn!("Couldn't move the configuration from {old:?} to {new:?}: {e:?}"),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn migrate_config() -> anyhow::Result<()> {
        let tmp = std::env::temp_dir().join(format!("danu-cli-{}", std::process::id()));
        let (new, old) = (tmp.join("danu-config"), tmp.join("flnode"));
        std::fs::create_dir_all(&old)?;
        std::fs::write(old.join("fledger_config.yaml"), "keys")?;
        let (n, o) = (new.to_str().unwrap(), old.to_str().unwrap());

        migrate_config_dir(n, o);
        assert_eq!(
            "keys",
            std::fs::read_to_string(new.join("fledger_config.yaml"))?
        );
        assert!(!old.exists());

        // An existing new directory is never overwritten.
        std::fs::create_dir_all(&old)?;
        migrate_config_dir(n, o);
        assert!(old.exists());
        std::fs::remove_dir_all(&tmp)?;
        Ok(())
    }
}

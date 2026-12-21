use std::collections::HashMap;

use danu_arch::{
    broker::{SubsystemHandler, TranslateFrom, TranslateInto},
    nodeids::{NodeID, U256},
    platform_async_trait,
};
use rand::seq::IndexedRandom;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::{
    nodeconfig::NodeInfo,
    router::messages::{NetworkWrapper, RouterIn, RouterOut},
    timer::TimerMessage,
};

use super::{
    broker::{DHTRouterIn, DHTRouterOut, MODULE_NAME},
    kademlia::*,
};

/// These are the messages which will be exchanged between the nodes for this
/// module.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ModuleMessage {
    /// Request if a node is alive or not
    Ping,
    /// Answer for a Ping
    Pong,
    /// Request the IDs of all connected nodes
    ConnectedIDsRequest,
    /// Returns all connected IDs,
    ConnectedIDsReply(Vec<NodeID>),
    /// A message going only to direct neighbours.
    Neighbour(NetworkWrapper),
    /// Sends the message to the closest node and emits messages
    /// on the path.
    Closest(NodeID, U256, NetworkWrapper),
    /// Sends the message to a specific node, using Kademlia routing.
    /// TODO: should also emit msgs, e.g., a reply for a request of a Flo
    /// should get an opportunity for cache in all nodes it passes through.
    /// No messages are emitted during routing.
    Direct(NodeID, NodeID, NetworkWrapper),
    /// Like Closest, but each node on the path forwards the message itself
    /// after receiving it as [DHTRouterOut::MessageHop].
    ClosestHop(NodeID, U256, NetworkWrapper),
}

/// The messages here represent all possible interactions with this module.
#[derive(Debug, Clone)]
pub(super) enum InternIn {
    DHTRouter(DHTRouterIn),
    Network(RouterOut),
    Tick,
}

#[derive(Debug, Clone)]
pub(super) enum InternOut {
    DHTRouter(DHTRouterOut),
    Network(RouterIn),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stats {
    pub all_nodes: Vec<NodeID>,
    pub bucket_nodes: Vec<Vec<NodeID>>,
    pub active: usize,
}

/// The message handling part, but only for DHTRouter messages.
#[derive(Debug)]
pub(super) struct Intern {
    core: Kademlia,
    tx: Option<watch::Sender<Stats>>,
    // This is different than core.active, because there can be connections from other
    // modules, or connections from another node.
    connected: Vec<NodeID>,
    infos: HashMap<NodeID, NodeInfo>,
}

impl Intern {
    /// Returns a new routing module.
    pub(super) fn new(cfg: Config) -> (Self, watch::Receiver<Stats>) {
        let (tx, rx) = watch::channel(Stats::default());
        (
            Self {
                core: Kademlia::new(cfg),
                tx: Some(tx),
                connected: vec![],
                infos: HashMap::new(),
            },
            rx,
        )
    }

    // Processes a node to node message and returns zero or more
    // MessageOut.
    fn process_node_message(&mut self, from: NodeID, msg: NetworkWrapper) -> Vec<InternOut> {
        let mut out = match msg.unwrap_yaml(MODULE_NAME) {
            Some(msg) => match msg {
                ModuleMessage::Ping => vec![(ModuleMessage::Pong).wrapper_network(from)],
                ModuleMessage::Pong => vec![],
                ModuleMessage::Closest(orig, key, msg) => {
                    self.message_closest(orig, from, key, msg)
                }
                ModuleMessage::ClosestHop(orig, key, msg) => {
                    self.message_closest_hop(orig, from, key, msg)
                }
                ModuleMessage::Direct(orig, dst, msg) => self.message_direct(orig, from, dst, msg),
                ModuleMessage::Neighbour(network_wrapper) => {
                    vec![DHTRouterOut::MessageNeighbour(from, network_wrapper).into()]
                }
                ModuleMessage::ConnectedIDsRequest => {
                    vec![ModuleMessage::ConnectedIDsReply(self.core.active_nodes())
                        .wrapper_network(from)]
                }
                ModuleMessage::ConnectedIDsReply(nodes) => {
                    self.core.add_nodes(nodes);
                    vec![]
                }
            },
            None => vec![],
        };
        if self.core.node_active(&from) {
            out.push(self.node_list());
        }
        out
    }

    fn msg_dht(&mut self, msg: DHTRouterIn) -> Vec<InternOut> {
        match msg {
            DHTRouterIn::MessageBroadcast(msg) => self
                .core
                .active_nodes()
                .iter()
                .map(|dst| ModuleMessage::Neighbour(msg.clone()).wrapper_network(*dst))
                .collect(),
            DHTRouterIn::MessageClosest(key, msg) => self.new_closest(key, msg),
            DHTRouterIn::MessageDirect(key, msg) => self.new_direct(key, msg),
            DHTRouterIn::MessageClosestHop(key, msg) => self
                .next_hop(&key, None)
                .map(|next_hop| {
                    vec![ModuleMessage::ClosestHop(self.core.config.root, key, msg)
                        .wrapper_network(next_hop)]
                })
                .unwrap_or_default(),
            DHTRouterIn::ForwardHop(orig, next_hop, key, msg) => {
                vec![ModuleMessage::ClosestHop(orig, key, msg).wrapper_network(next_hop)]
            }
            DHTRouterIn::MessageNeighbour(dst, network_wrapper) => {
                if !self.connected.contains(&dst) {
                    log::warn!(
                        "{} doesn't have a connection to {} anymore to send message {network_wrapper:?}",
                        self.core.config.root,
                        self.get_id_info(&dst)
                    );
                }
                vec![ModuleMessage::Neighbour(network_wrapper).wrapper_network(dst)]
            }
        }
    }

    fn get_id_info(&self, id: &NodeID) -> String {
        if let Some(info) = self.infos.get(id) {
            format!("{id}/{}", info.name)
        } else {
            format!("{id}")
        }
    }

    fn msg_network(&mut self, msg: RouterOut) -> Vec<InternOut> {
        // log::info!("msg_network({msg})");
        match msg {
            RouterOut::NodeInfoAvailable(node_infos) => self.add_node_infos(node_infos),
            RouterOut::NodeIDsConnected(connected) => {
                self.connected = connected.0.clone();
                self.core.add_nodes(connected.0);
            }
            RouterOut::NetworkWrapperFromNetwork(from, network_wrapper) => {
                return self.process_node_message(from, network_wrapper)
            }
            RouterOut::SystemConfig(conf) => {
                return conf
                    .system_realm
                    .map(|rid| vec![InternOut::DHTRouter(DHTRouterOut::SystemRealm(rid))])
                    .unwrap_or(vec![])
            }
            RouterOut::Disconnected(id) => {
                self.core.node_disconnected(&id);
                return vec![self.node_list()];
            }
            RouterOut::Connected(id) => {
                self.core.add_node(id);
            }
            _ => {}
        }
        vec![]
    }

    // Stores the new node list, excluding the ID of this node.
    fn add_node_infos(&mut self, infos: Vec<NodeInfo>) {
        for info in &infos {
            self.infos.insert(info.get_id(), info.clone());
        }
        self.core
            .add_nodes(infos.iter().map(|i| i.get_id()).collect());
    }

    /// The active nodes, for the modules using this router.
    fn node_list(&self) -> InternOut {
        InternOut::DHTRouter(DHTRouterOut::NodeList(self.core.active_nodes()))
    }

    // One second passes - and return messages for nodes to ping.
    fn tick(&mut self) -> Vec<InternOut> {
        let ping_delete = self.core.tick();
        let node_list = (!ping_delete.deleted.is_empty()).then(|| self.node_list());
        // if !ping_delete.deleted.is_empty() {
        //     log::info!(
        //         "{} deleted {} nodes",
        //         self.core.config.root,
        //         ping_delete.deleted.len()
        //     );
        // }
        ping_delete
            .ping
            .iter()
            .map(|&id| ModuleMessage::Ping.wrapper_network(id))
            .chain(
                self.core
                    .active_nodes()
                    .iter()
                    .map(|id| ModuleMessage::ConnectedIDsRequest.wrapper_network(*id)),
            )
            .chain(node_list)
            .collect()
    }

    fn closest_or_connected(&self, key: U256, last: Option<&U256>) -> Vec<U256> {
        if self.connected.contains(&key) {
            vec![key]
        } else {
            self.core.route_closest(&key, last)
        }
    }

    fn new_closest(&self, key: U256, msg: NetworkWrapper) -> Vec<InternOut> {
        if let Some(&next_hop) = self.closest_or_connected(key, None).first() {
            vec![
                ModuleMessage::Closest(self.core.config.root, key, msg.clone())
                    .wrapper_network(next_hop),
            ]
        } else {
            // log::trace!(
            //     "{}: key {key} is already at its closest node",
            //     self.core.config.root
            // );
            vec![]
        }
    }

    fn new_direct(&self, dst: NodeID, msg: NetworkWrapper) -> Vec<InternOut> {
        if let Some(&next_hop) = self.closest_or_connected(dst, None).first() {
            vec![
                ModuleMessage::Direct(self.core.config.root, dst, msg.clone())
                    .wrapper_network(next_hop),
            ]
        } else {
            // log::trace!(
            //     "{}: couldn't send new request because no hop to {dst} available",
            //     self.core.config.root
            // );
            vec![]
        }
    }

    fn next_hop(&self, key: &U256, last_hop: Option<&NodeID>) -> Option<NodeID> {
        self.closest_or_connected(*key, last_hop).first().cloned()
    }

    fn message_arrived(
        &self,
        orig: NodeID,
        last_hop: NodeID,
        key: U256,
        msg: NetworkWrapper,
    ) -> Vec<InternOut> {
        if key == self.core.config.root {
            vec![DHTRouterOut::MessageDest(orig, last_hop, msg).into()]
        } else {
            vec![DHTRouterOut::MessageClosest(orig, last_hop, key, msg).into()]
        }
    }

    fn message_closest(
        &self,
        orig: NodeID,
        last_hop: NodeID,
        key: U256,
        msg: NetworkWrapper,
    ) -> Vec<InternOut> {
        match self.next_hop(&key, Some(&last_hop)) {
            Some(next_hop) => vec![
                ModuleMessage::Closest(orig, key, msg.clone()).wrapper_network(next_hop),
                DHTRouterOut::MessageRouting(orig, last_hop, next_hop, key, msg).into(),
            ],
            None => self.message_arrived(orig, last_hop, key, msg),
        }
    }

    // Like message_closest, but lets the storage forward the message.
    fn message_closest_hop(
        &self,
        orig: NodeID,
        last_hop: NodeID,
        key: U256,
        msg: NetworkWrapper,
    ) -> Vec<InternOut> {
        match self.next_hop(&key, Some(&last_hop)) {
            Some(next_hop) => {
                vec![DHTRouterOut::MessageHop(orig, last_hop, next_hop, key, msg).into()]
            }
            None => self.message_arrived(orig, last_hop, key, msg),
        }
    }

    fn message_direct(
        &self,
        orig: NodeID,
        last: NodeID,
        dst: NodeID,
        msg: NetworkWrapper,
    ) -> Vec<InternOut> {
        if dst == self.core.config.root {
            return vec![DHTRouterOut::MessageDest(orig, last, msg).into()];
        }
        let next_hops = self.closest_or_connected(dst, Some(&last));
        if next_hops.is_empty() {
            // log::debug!("{}: cannot hop to {}", self.core.config.root, dst);
            vec![]
        } else {
            next_hops
                .choose(&mut rand::rng())
                .map(|next_hop| {
                    vec![ModuleMessage::Direct(orig, dst, msg).wrapper_network(*next_hop)]
                })
                .unwrap_or(vec![])
        }
    }

    fn update_stats(&mut self) {
        self.tx.clone().map(|tx| {
            tx.send(Stats {
                all_nodes: self
                    .core
                    .active_nodes()
                    .iter()
                    .chain(self.core.cache_nodes().iter())
                    .cloned()
                    .collect::<Vec<_>>(),
                bucket_nodes: self.core.bucket_nodes(),
                active: self.core.active_nodes().len(),
            })
            .is_err()
            .then(|| self.tx = None)
        });
    }
}

#[platform_async_trait()]
impl SubsystemHandler<InternIn, InternOut> for Intern {
    async fn messages(&mut self, msgs: Vec<InternIn>) -> Vec<InternOut> {
        let _id = self.core.config.root;
        let out = msgs
            .into_iter()
            .inspect(|msg| log::trace!("{_id}: DHTRouterIn: {msg:?}"))
            .flat_map(|msg| match msg {
                InternIn::Tick => self.tick(),
                InternIn::DHTRouter(dht_msg) => self.msg_dht(dht_msg),
                InternIn::Network(net_msg) => self.msg_network(net_msg),
            })
            .inspect(|msg| log::trace!("{_id}: DHTRouterOut: {msg:?}"))
            .collect();
        self.update_stats();
        out
    }
}

impl ModuleMessage {
    pub(super) fn wrapper_network(&self, dst: NodeID) -> InternOut {
        InternOut::Network(RouterIn::NetworkWrapperToNetwork(
            dst,
            NetworkWrapper::wrap_yaml(MODULE_NAME, self).unwrap(),
        ))
    }

    fn _from_wrapper(msg: NetworkWrapper) -> Option<ModuleMessage> {
        msg.unwrap_yaml(MODULE_NAME)
    }
}

impl From<DHTRouterOut> for InternOut {
    fn from(value: DHTRouterOut) -> Self {
        InternOut::DHTRouter(value)
    }
}

impl TranslateFrom<TimerMessage> for InternIn {
    fn translate(msg: TimerMessage) -> Option<Self> {
        (msg == TimerMessage::TenSeconds).then_some(InternIn::Tick)
    }
}

impl TranslateInto<TimerMessage> for InternOut {
    fn translate(self) -> Option<TimerMessage> {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use danu_arch::{nodeids::U256, start_logging_filter_level};

    use super::*;

    const LOG_LVL: log::LevelFilter = log::LevelFilter::Info;

    #[tokio::test]
    async fn test_depth() -> anyhow::Result<()> {
        start_logging_filter_level(vec![], LOG_LVL);

        let root = U256::from_str("00").unwrap();
        let node1 = U256::from_str("80").unwrap();
        let node2 = U256::from_str("81").unwrap();
        let node3 = U256::from_str("40").unwrap();
        let node4 = U256::from_str("41").unwrap();

        let infos: Vec<NodeInfo> = [node1, node2, node3, node4]
            .iter()
            .map(|&id| NodeInfo::new_from_id(id))
            .collect();

        let mut msg = Intern::new(Config {
            root,
            k: 1,
            ping_interval: 2,
            ping_timeout: 4,
        });

        let out = msg
            .0
            .messages(vec![
                InternIn::Network(RouterOut::NodeInfoAvailable(infos)),
                InternIn::Tick,
            ])
            .await;
        assert_eq!(4, out.len());

        Ok(())
    }
}

#[cfg(test)]
mod hop_tests {
    use std::str::FromStr;

    use danu_arch::nodeids::{NodeIDs, U256};

    use super::*;

    fn intern(root: &str, connected: &[&str]) -> Intern {
        let mut i = Intern::new(Config {
            root: U256::from_str(root).unwrap(),
            k: 1,
            ping_interval: 2,
            ping_timeout: 4,
        })
        .0;
        let ids: Vec<NodeID> = connected
            .iter()
            .map(|s| U256::from_str(s).unwrap())
            .collect();
        i.msg_network(RouterOut::NodeIDsConnected(NodeIDs::from(ids)));
        i
    }

    fn payload() -> NetworkWrapper {
        NetworkWrapper::wrap_yaml("Test", &"payload".to_string()).unwrap()
    }

    fn sent_modules(out: &[InternOut]) -> Vec<(NodeID, ModuleMessage)> {
        out.iter()
            .filter_map(|o| match o {
                InternOut::Network(RouterIn::NetworkWrapperToNetwork(dst, w)) => {
                    w.unwrap_yaml(MODULE_NAME).map(|m| (*dst, m))
                }
                _ => None,
            })
            .collect()
    }

    fn node_lists(out: &[InternOut]) -> Vec<Vec<NodeID>> {
        out.iter()
            .filter_map(|o| match o {
                InternOut::DHTRouter(DHTRouterOut::NodeList(nodes)) => Some(nodes.clone()),
                _ => None,
            })
            .collect()
    }

    /// dht_storage only learns about the nodes through NodeList, so a
    /// disconnect must send it, too.
    #[tokio::test]
    async fn disconnect_sends_node_list() {
        let (a, b) = (U256::from_str("80").unwrap(), U256::from_str("40").unwrap());
        let mut i = intern("00", &["80", "40"]);
        for id in [a, b] {
            i.messages(vec![InternIn::Network(RouterOut::NetworkWrapperFromNetwork(
                id,
                NetworkWrapper::wrap_yaml(MODULE_NAME, &ModuleMessage::Pong).unwrap(),
            ))])
            .await;
        }
        assert_eq!(2, i.core.active_nodes().len());

        let out = i
            .messages(vec![InternIn::Network(RouterOut::Disconnected(a))])
            .await;
        assert_eq!(vec![vec![b]], node_lists(&out));
    }

    /// A node which stops answering pings is removed by the tick, which
    /// must send the NodeList as well.
    #[tokio::test]
    async fn tick_removal_sends_node_list() {
        let (a, b) = (U256::from_str("80").unwrap(), U256::from_str("40").unwrap());
        let mut i = intern("00", &["80", "40"]);
        let pong = |id| {
            InternIn::Network(RouterOut::NetworkWrapperFromNetwork(
                id,
                NetworkWrapper::wrap_yaml(MODULE_NAME, &ModuleMessage::Pong).unwrap(),
            ))
        };
        i.messages(vec![pong(a), pong(b)]).await;
        let mut lists = vec![];
        for _ in 0..10 {
            lists.extend(node_lists(&i.messages(vec![InternIn::Tick, pong(b)]).await));
        }
        assert_eq!(vec![b], i.core.active_nodes());
        assert!(lists.iter().any(|l| l == &vec![b]), "{lists:?}");
    }

    #[tokio::test]
    async fn closest_hop_is_not_forwarded() {
        let from = U256::from_str("80").unwrap();
        let target = U256::from_str("40").unwrap();
        let orig = U256::from_str("c0").unwrap();
        let mut i = intern("00", &["80", "40"]);
        let w = ModuleMessage::ClosestHop(orig, target, payload());
        let out = i
            .messages(vec![InternIn::Network(
                RouterOut::NetworkWrapperFromNetwork(
                    from,
                    NetworkWrapper::wrap_yaml(MODULE_NAME, &w).unwrap(),
                ),
            )])
            .await;
        let hops: Vec<_> = out
            .iter()
            .filter_map(|o| match o {
                InternOut::DHTRouter(DHTRouterOut::MessageHop(o, l, n, k, m)) => {
                    Some((*o, *l, *n, *k, m.clone()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(vec![(orig, from, target, target, payload())], hops);
        assert!(sent_modules(&out).iter().all(|(_, m)| !matches!(
            m,
            ModuleMessage::Closest(..) | ModuleMessage::ClosestHop(..)
        )));
    }

    #[tokio::test]
    async fn forward_hop_sends_closest_hop() {
        let orig = U256::from_str("c0").unwrap();
        let next = U256::from_str("40").unwrap();
        let key = U256::from_str("41").unwrap();
        let mut i = intern("00", &["40"]);
        let out = i
            .messages(vec![InternIn::DHTRouter(DHTRouterIn::ForwardHop(
                orig,
                next,
                key,
                payload(),
            ))])
            .await;
        assert_eq!(1, out.len());
        assert_eq!(
            vec![(next, ModuleMessage::ClosestHop(orig, key, payload()))],
            sent_modules(&out)
        );
    }

    #[tokio::test]
    async fn closest_hop_at_closest_node() {
        let from = U256::from_str("80").unwrap();
        let orig = U256::from_str("c0").unwrap();
        let key = U256::from_str("01").unwrap();
        let mut i = intern("00", &[]);
        let w = ModuleMessage::ClosestHop(orig, key, payload());
        let out = i
            .messages(vec![InternIn::Network(
                RouterOut::NetworkWrapperFromNetwork(
                    from,
                    NetworkWrapper::wrap_yaml(MODULE_NAME, &w).unwrap(),
                ),
            )])
            .await;
        assert!(out.iter().any(|o| matches!(o,
            InternOut::DHTRouter(DHTRouterOut::MessageClosest(o, l, k, m))
                if *o == orig && *l == from && *k == key && *m == payload())));
        assert!(sent_modules(&out).is_empty());
    }

    #[tokio::test]
    async fn closest_hop_starts_from_self() {
        let key = U256::from_str("40").unwrap();
        let root = U256::from_str("00").unwrap();
        let mut i = intern("00", &["40"]);
        let out = i
            .messages(vec![InternIn::DHTRouter(DHTRouterIn::MessageClosestHop(
                key,
                payload(),
            ))])
            .await;
        assert_eq!(
            vec![(key, ModuleMessage::ClosestHop(root, key, payload()))],
            sent_modules(&out)
        );
    }
}

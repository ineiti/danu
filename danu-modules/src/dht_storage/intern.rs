use std::collections::{HashMap, HashSet, VecDeque};

use danu_arch::{
    broker::SubsystemHandler,
    data_storage::DataStorage,
    nodeids::{NodeID, U256},
    platform_async_trait,
};
use danu_crypto::tofrombytes::ToFromBytes;
use itertools::Itertools;
use serde::{Deserialize, Serialize};

use crate::{
    dht_router::{
        broker::{DHTRouterIn, DHTRouterOut},
        kademlia::KNode,
    },
    flo::{
        auth::AuthData,
        flo::{Flo, FloContent, FloID, FloRevision},
        realm::{FloRealm, GlobalID, RealmID},
    },
    router::messages::NetworkWrapper,
};

use super::{
    broker::{DHTStorageIn, DHTStorageOut, MODULE_NAME},
    core::*,
};

/// The messages here represent all possible interactions with this module.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub(super) enum InternIn {
    Routing(DHTRouterOut),
    Storage(DHTStorageIn),
}

#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub(super) enum InternOut {
    Routing(DHTRouterIn),
    Storage(DHTStorageOut),
}

/// These messages are sent to the closest node given in the DHTRouting message.
/// Per default, the 'key' value of the DHTRouting will be filled with the FloID.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum MessageClosest {
    // Stores the given Flo in the closest node, which keeps it even if it
    // scores low and sends it to its closest neighbours, and in all nodes on
    // the route which keep it.
    StoreFlo(Flo),
    // Request a Flo. The FloID is in the DHTRouting::Request. The revision
    // is the newest version already sent to the reader by the nodes on the
    // route: a node only answers with a newer version.
    ReadFlo(RealmID, Option<FloRevision>),
    // Request Cuckoos for the given ID. The FloID is in the DHTRouting::Request.
    GetCuckooIDs(RealmID),
    // Store the Cuckoo-ID in the relevant Flo. The DHTRouting::Request(key) is the
    // parent Flo, and the given GlobalID is the ID of the Cuckoo and the RealmID of the
    // parent Flo and the Cuckoo.
    StoreCuckooID(GlobalID),
}

/// These messages are sent directly to the requester of the MessageNodeClosest.
/// As in this case there is no 'key', the IDs need to be transmitted completely.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum MessageDest {
    // Returns the result of the requested Flo, including any available Cuckoo-IDs.
    FloValue(FloCuckoo),
    // Indicates this Flo is not in the closest node.
    UnknownFlo(GlobalID),
    // The Cuckoo-IDs stored next to the Flo composed of the GlobalID
    CookooIDs(GlobalID, Vec<FloID>),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum MessageNeighbour {
    RequestRealmIDs,
    AvailableRealmIDs(Vec<RealmID>),
    RequestFloMetas(RealmID),
    AvailableFlos(RealmID, Vec<FloMeta>),
    RequestFlos(RealmID, Vec<FloID>),
    Flos(Vec<FloCuckoo>),
    /// Asks for the hash of the Flos passing the requester's filter.
    RequestFloHash(RealmID, SyncFilter),
    /// The hash of the Flos passing the filter, for the requester.
    FloHash(RealmID, SyncFilter, U256),
    /// Like RequestFloMetas, but only for the Flos passing the filter.
    RequestFloMetasFiltered(RealmID, SyncFilter),
    /// A Flo sent by the node closest to it, to be kept by the receiver even
    /// if it scores low.
    StoreReplica(Flo),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RealmStats {
    pub real_size: usize,
    pub size: u64,
    pub flos: usize,
    pub distribution: Vec<usize>,
    pub config: RealmConfig,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Stats {
    pub realm_stats: HashMap<RealmID, RealmStats>,
    pub system_realms: Vec<RealmID>,
}

/// Where a Flo to store comes from.
#[derive(Debug, Clone, Copy, PartialEq)]
enum StoreFrom {
    /// From a neighbour, a reader, or passing on its route: kept if it
    /// scores high enough.
    Network,
    /// Created on this node: sent to the closest node, even if not kept.
    Local,
    /// This node is the closest to the Flo: kept, and sent to the
    /// neighbours closest to it.
    Closest,
    /// Created on this node, which is the closest to it as far as it
    /// knows: kept and replicated like [StoreFrom::Closest], and routed
    /// like [StoreFrom::Local] in case the router knows a closer node.
    LocalClosest,
    /// Sent by the closest node: kept.
    Replica,
}

/// The message handling part, but only for DHTStorage messages.
pub struct Messages {
    realms: HashMap<RealmID, RealmStorage>,
    /// FloAuths which couldn't be verified yet, because they depend on Auths
    /// which haven't arrived. They are retried with each new Flo.
    pending_auths: HashMap<RealmID, Vec<Flo>>,
    /// Realms which can't be created yet, because they are signed through
    /// Auths which haven't arrived. Their Auths wait in `pending_auths`.
    pending_realms: HashMap<RealmID, FloRealm>,
    /// Flos forwarded while waiting for an Auth, so they're forwarded only
    /// once.
    forwarded: VecDeque<(FloID, FloRevision)>,
    /// The hash of the last FloMetas received from a neighbour, for which
    /// nothing was missing.
    last_synced: HashMap<(NodeID, RealmID, SyncFilter), U256>,
    /// The filter of the last RequestFloMetasFiltered sent to a neighbour.
    requested_filter: HashMap<(NodeID, RealmID), SyncFilter>,
    /// Flos received from a neighbour which weren't stored, so they're not
    /// requested again. Cleared when a FloAuth arrives in the realm, and
    /// every [Self::REJECTED_RESET] syncs.
    rejected: HashMap<RealmID, HashSet<(FloID, FloRevision)>>,
    /// Syncs since the rejected Flos were last cleared.
    syncs: u32,
    /// Flos requested from a neighbour and not received yet, with the
    /// neighbour and the tick of the request, so each Flo is requested from
    /// one neighbour at a time.
    in_flight: HashMap<(RealmID, FloID), (NodeID, u64)>,
    /// Number of SyncFromNeighbors so far.
    ticks: u64,
    /// Read counts changed since the realms were last saved.
    reads_dirty: bool,
    /// Flos fetched because they're read often, with the tick of the fetch,
    /// so each is fetched at most once every [Self::FETCH_PAUSE] syncs.
    fetched: HashMap<(RealmID, FloID), u64>,
    nodes: Vec<NodeID>,
    config: DHTConfig,
    ds: Box<dyn DataStorage + Send>,
}

impl Messages {
    /// Returns a new chat module.
    pub fn new(ds: Box<dyn DataStorage + Send>, config: DHTConfig) -> Self {
        let str = ds.get(MODULE_NAME).unwrap_or("".into());
        let realms = serde_yaml::from_str(&str).unwrap_or(HashMap::new());
        Self {
            realms,
            pending_auths: HashMap::new(),
            pending_realms: HashMap::new(),
            forwarded: VecDeque::new(),
            last_synced: HashMap::new(),
            requested_filter: HashMap::new(),
            rejected: HashMap::new(),
            syncs: 0,
            in_flight: HashMap::new(),
            ticks: 0,
            reads_dirty: false,
            fetched: HashMap::new(),
            config,
            nodes: vec![],
            ds,
        }
    }

    fn msg_dht_router(&mut self, msg: DHTRouterOut) -> Vec<InternOut> {
        match msg {
            DHTRouterOut::MessageRouting(origin, _last_hop, _next_hop, key, msg) => msg
                .unwrap_yaml(MODULE_NAME)
                .map(|mn| self.msg_routing(false, origin, key, mn)),
            DHTRouterOut::MessageClosest(origin, _last_hop, key, msg) => msg
                .unwrap_yaml(MODULE_NAME)
                .map(|mn| self.msg_routing(true, origin, key, mn)),
            DHTRouterOut::MessageHop(origin, _last_hop, next_hop, key, msg) => {
                Some(self.msg_hop(origin, next_hop, key, msg))
            }
            DHTRouterOut::MessageDest(_origin, _last_hop, msg) => {
                msg.unwrap_yaml(MODULE_NAME).map(|mn| self.msg_dest(mn))
            }
            DHTRouterOut::NodeList(nodes) => {
                let first_node = self.nodes.is_empty() && !nodes.is_empty();
                self.last_synced.retain(|(id, _, _), _| nodes.contains(id));
                self.requested_filter
                    .retain(|(id, _), _| nodes.contains(id));
                self.in_flight.retain(|_, (id, _)| nodes.contains(id));
                self.nodes = nodes;
                if first_node {
                    return vec![MessageNeighbour::RequestRealmIDs
                        .into_broadcast()
                        .expect("Sending Sync")];
                }
                None
            }
            DHTRouterOut::MessageNeighbour(origin, msg) => msg
                .unwrap_yaml(MODULE_NAME)
                .map(|mn| self.msg_neighbour(origin, mn)),
            DHTRouterOut::SystemRealm(realm_id) => {
                if !self.config.realms.contains(&realm_id) {
                    self.config.realms.push(realm_id);
                }
                None
            }
        }
        .unwrap_or(vec![])
    }

    fn msg_dht_storage(&mut self, msg: DHTStorageIn) -> Vec<InternOut> {
        // log::warn!("Storing {msg:?}");
        match msg {
            DHTStorageIn::StoreFlo(flo) => self.store_flo_from(flo, StoreFrom::Local),
            // Only a miss counts: reads answered locally would raise the
            // score of Flos this node keeps anyway.
            DHTStorageIn::ReadFlo(id) => vec![match self.read_flo(&id) {
                Some(df) => DHTStorageOut::FloValue(df.clone()).into(),
                None => {
                    self.count_read(id.realm_id(), id.flo_id());
                    MessageClosest::ReadFlo(id.realm_id().clone(), None)
                        .to_hop(id.flo_id().clone().into())
                        .expect("Creating ReadFlo message")
                }
            }],
            DHTStorageIn::ReadCuckooIDs(id) => {
                let mut out: Vec<InternOut> = self
                    .realms
                    .get(id.realm_id())
                    .and_then(|realm| realm.get_cuckoo_ids(id.flo_id()))
                    .map(|cids| vec![DHTStorageOut::CuckooIDs(id.clone(), cids).into()])
                    .unwrap_or_default();
                out.push(
                    MessageClosest::GetCuckooIDs(id.realm_id().clone())
                        .to_intern_out(id.flo_id().clone().into())
                        .expect("Creating GetCuckoos"),
                );
                out
            }
            DHTStorageIn::SyncFromNeighbors => {
                self.syncs += 1;
                if self.syncs >= Self::REJECTED_RESET {
                    self.syncs = 0;
                    self.rejected.clear();
                }
                self.ticks += 1;
                if self.reads_dirty {
                    self.reads_dirty = false;
                    self.save();
                }
                let ticks = self.ticks;
                self.fetched
                    .retain(|_, tick| ticks - *tick < Self::FETCH_PAUSE);
                self.in_flight
                    .retain(|_, (_, tick)| ticks - *tick < Self::IN_FLIGHT_TICKS);
                let mut out = vec![MessageNeighbour::RequestRealmIDs
                    .into_broadcast()
                    .expect("Creating Request broadcast")];
                for (rid, realm) in &self.realms {
                    let filter = realm.sync_filter();
                    out.extend(self.nodes.iter().filter_map(|node| {
                        MessageNeighbour::RequestFloHash(rid.clone(), filter.clone())
                            .into_neighbour(*node)
                    }));
                }
                out
            }
            DHTStorageIn::GetRealms => {
                vec![DHTStorageOut::RealmIDs(self.realms.keys().cloned().collect()).into()]
            }
            DHTStorageIn::GetFlos => {
                vec![DHTStorageOut::FloValues(
                    self.realms
                        .iter()
                        .flat_map(|realm| realm.1.get_all_flo_cuckoos())
                        .collect::<Vec<_>>(),
                )
                .into()]
            }
            DHTStorageIn::PropagateFlos => {
                MessageNeighbour::AvailableRealmIDs(self.realms.keys().cloned().collect())
                    .into_broadcast()
                    .map_or(vec![], |msg| vec![msg])
            }
            DHTStorageIn::GetStats => {
                vec![self.get_stats()]
            }
        }
    }

    fn msg_routing(
        &mut self,
        closest: bool,
        origin: NodeID,
        key: U256,
        msg: MessageClosest,
    ) -> Vec<InternOut> {
        let fid: FloID = key.into();
        match msg {
            MessageClosest::StoreFlo(flo) => {
                let from = if closest {
                    StoreFrom::Closest
                } else {
                    StoreFrom::Network
                };
                return self.store_flo_from(flo, from);
            }
            MessageClosest::ReadFlo(rid, sent) => {
                return self.read_route(origin, key, rid, sent).0;
            }
            MessageClosest::GetCuckooIDs(rid) => {
                let parent = GlobalID::new(rid.clone(), fid.clone());
                return self
                    .realms
                    .get(&rid)
                    .and_then(|realm| realm.get_cuckoo_ids(&fid))
                    .map_or(vec![], |ids| {
                        MessageDest::CookooIDs(parent, ids)
                            .to_intern_out(origin)
                            .map_or(vec![], |msg| vec![msg])
                    });
            }
            MessageClosest::StoreCuckooID(gid) => {
                if let Some(realm) = self.realms.get_mut(gid.realm_id()) {
                    realm.store_cuckoo_id(&fid, gid.flo_id().clone())
                }
            }
        }
        vec![]
    }

    /// Handles a message routed hop by hop: a ReadFlo is answered if this
    /// node stores a newer version than the one already sent, and every
    /// message is passed on to the next hop.
    fn msg_hop(
        &mut self,
        origin: NodeID,
        next_hop: NodeID,
        key: U256,
        msg: NetworkWrapper,
    ) -> Vec<InternOut> {
        let (mut out, msg) = match msg.unwrap_yaml(MODULE_NAME) {
            Some(MessageClosest::ReadFlo(rid, sent)) => {
                let (out, carried) = self.read_route(origin, key, rid.clone(), sent);
                let fwd =
                    NetworkWrapper::wrap_yaml(MODULE_NAME, &MessageClosest::ReadFlo(rid, carried))
                        .unwrap_or(msg);
                (out, fwd)
            }
            _ => (vec![], msg),
        };
        out.push(InternOut::Routing(DHTRouterIn::ForwardHop(
            origin, next_hop, key, msg,
        )));
        out
    }

    /// Answers a ReadFlo to `origin` if a version newer than `sent` is
    /// stored. Returns the answer and the newest version sent to `origin`.
    fn read_route(
        &mut self,
        origin: NodeID,
        key: U256,
        rid: RealmID,
        sent: Option<FloRevision>,
    ) -> (Vec<InternOut>, Option<FloRevision>) {
        let fid: FloID = key.into();
        self.count_read(&rid, &fid);
        match self
            .realms
            .get(&rid)
            .and_then(|realm| realm.get_flo_cuckoo(&fid))
        {
            Some(fc) if sent.is_none_or(|v| fc.0.version() > v) => {
                let version = fc.0.version();
                (
                    MessageDest::FloValue(fc)
                        .to_intern_out(origin)
                        .into_iter()
                        .collect(),
                    Some(version),
                )
            }
            _ => (self.fetch_popular(&rid, &fid), sent),
        }
    }

    /// Fetches the Flo `fid`, which is not stored here, if it is read often
    /// enough to be kept, and wasn't fetched recently.
    fn fetch_popular(&mut self, rid: &RealmID, fid: &FloID) -> Vec<InternOut> {
        let Some(realm) = self.realms.get(rid) else {
            return vec![];
        };
        let key = (rid.clone(), fid.clone());
        if realm.get_flo_cuckoo(fid).is_some()
            || realm.reads(fid) < Self::FETCH_READS
            || !realm.would_keep(fid)
            || self.fetched.contains_key(&key)
            || self.fetched.len() >= Self::MAX_FETCHED
        {
            return vec![];
        }
        self.fetched.insert(key, self.ticks);
        MessageClosest::ReadFlo(rid.clone(), None)
            .to_hop(fid.clone().into())
            .into_iter()
            .collect()
    }

    /// Counts a read of `fid` if this node stores the realm `rid`.
    fn count_read(&mut self, rid: &RealmID, fid: &FloID) {
        if let Some(realm) = self.realms.get_mut(rid) {
            realm.count_read(fid);
            self.reads_dirty = true;
        }
    }

    /// Persists all realms.
    fn save(&mut self) {
        serde_yaml::to_string(&self.realms)
            .ok()
            .map(|s| (*self.ds).set(MODULE_NAME, &s));
    }

    fn msg_dest(&mut self, msg: MessageDest) -> Vec<InternOut> {
        match msg {
            MessageDest::FloValue(fc) => {
                // log::info!("{} stores {:?}", self.config.our_id, flo.0);
                let (flo, cuckoos) = fc;
                // Several nodes on the route can answer: only a newer
                // version than the stored one is passed on.
                let known = self
                    .realms
                    .get(&flo.realm_id())
                    .is_some_and(|realm| realm.has_flo(&flo));
                // A valid Flo might not fit in the storage.
                let valid = self.verifies(&flo);
                self.store_flo(flo.clone());
                if let Some(realm) = self.realms.get_mut(&flo.realm_id()) {
                    realm.store_cuckoo_ids(&flo.flo_id(), cuckoos.clone())
                }
                // Never pass on a Flo which doesn't verify. A Flo creating its
                // realm only verifies once stored.
                let stored = self
                    .read_flo(&flo.global_id())
                    .is_some_and(|fc| fc.0 == flo);
                ((valid || stored) && !known)
                    .then(|| DHTStorageOut::FloValue((flo, cuckoos)).into())
            }
            MessageDest::UnknownFlo(key) => Some(DHTStorageOut::ValueMissing(key).into()),
            MessageDest::CookooIDs(gid, cids) => Some(DHTStorageOut::CuckooIDs(gid, cids).into()),
        }
        .map_or(vec![], |msg| vec![msg])
    }

    fn msg_neighbour(&mut self, origin: NodeID, msg: MessageNeighbour) -> Vec<InternOut> {
        // log::trace!("{} syncs {:?}", self.config.our_id, msg);
        // if let Sync::RequestFloMetas(rid) = &msg {
        //     log::trace!(
        //         "{} receives ReqFloMet from {} and will reply: {}",
        //         self.config.our_id,
        //         origin,
        //         self.realms
        //             .get(rid)
        //             .map(|realm| realm
        //                 .get_flo_metas()
        //                 .iter()
        //                 .map(|fm| format!("{}", fm.id))
        //                 .sorted()
        //                 .collect::<Vec<_>>()
        //                 .join(" - "))
        //             .unwrap_or("".to_string())
        //     );
        // }
        let mut intern = vec![];
        let mut msgs = match msg {
            MessageNeighbour::RequestRealmIDs => vec![MessageNeighbour::AvailableRealmIDs(
                self.realms.keys().cloned().collect(),
            )],
            MessageNeighbour::AvailableRealmIDs(realm_ids) => {
                let accepted_realms = realm_ids
                    .into_iter()
                    .filter(|rid| self.config.accepts_realm(rid))
                    .collect::<Vec<_>>();
                // Known realms are synced through RequestFloHash.
                accepted_realms
                    .iter()
                    .filter(|id| !self.realms.contains_key(id))
                    .filter(|id| {
                        !self
                            .in_flight
                            .contains_key(&((*id).clone(), (***id).into()))
                    })
                    .flat_map(|rid| {
                        [
                            MessageNeighbour::RequestFlos(rid.clone(), vec![(**rid).into()]),
                            MessageNeighbour::RequestFloMetas(rid.clone()),
                        ]
                    })
                    .collect()
            }
            MessageNeighbour::RequestFloMetas(realm_id) => self
                .realms
                .get(&realm_id)
                .map(|realm| realm.get_flo_metas())
                .map_or(vec![], |fm| {
                    vec![MessageNeighbour::AvailableFlos(realm_id, fm)]
                }),
            MessageNeighbour::AvailableFlos(realm_id, flo_metas) => {
                let rejected = self.rejected.get(&realm_id);
                let wanted = flo_metas
                    .iter()
                    .filter(|m| !rejected.is_some_and(|r| r.contains(&(m.id.clone(), m.version))))
                    .cloned()
                    .collect::<Vec<_>>();
                match self
                    .realms
                    .get(&realm_id)
                    .map(|realm| realm.sync_available(&wanted))
                {
                    Some(Some(needed)) => vec![MessageNeighbour::RequestFlos(realm_id, needed)],
                    Some(None) => {
                        if let Some(filter) = self.requested_filter.get(&(origin, realm_id.clone()))
                        {
                            self.last_synced
                                .insert((origin, realm_id, filter.clone()), metas_hash(&flo_metas));
                        }
                        vec![]
                    }
                    None => vec![],
                }
            }
            MessageNeighbour::RequestFloHash(realm_id, filter) => self
                .realms
                .get(&realm_id)
                .map(|realm| realm.flo_hash(&origin, &filter))
                .map_or(vec![], |hash| {
                    vec![MessageNeighbour::FloHash(realm_id, filter, hash)]
                }),
            MessageNeighbour::FloHash(realm_id, filter, hash) => {
                let needs_sync = self.realms.get(&realm_id).is_some_and(|realm| {
                    filter == realm.sync_filter()
                        && hash != realm.flo_hash(&self.config.our_id, &filter)
                        && self
                            .last_synced
                            .get(&(origin, realm_id.clone(), filter.clone()))
                            != Some(&hash)
                });
                if needs_sync {
                    self.requested_filter
                        .insert((origin, realm_id.clone()), filter.clone());
                    vec![MessageNeighbour::RequestFloMetasFiltered(realm_id, filter)]
                } else {
                    vec![]
                }
            }
            MessageNeighbour::RequestFloMetasFiltered(realm_id, filter) => self
                .realms
                .get(&realm_id)
                .map(|realm| realm.get_flo_metas_filtered(&origin, &filter))
                .map_or(vec![], |fm| {
                    vec![MessageNeighbour::AvailableFlos(realm_id, fm)]
                }),
            MessageNeighbour::RequestFlos(realm_id, flo_ids) => self
                .realms
                .get(&realm_id)
                .map(|realm| {
                    flo_ids
                        .iter()
                        .filter_map(|id| realm.get_flo_cuckoo(id))
                        .collect::<Vec<_>>()
                })
                .map_or(vec![], |flos| vec![MessageNeighbour::Flos(flos)]),
            MessageNeighbour::StoreReplica(flo) => {
                intern.extend(self.store_flo_from(flo, StoreFrom::Replica));
                vec![]
            }
            MessageNeighbour::Flos(flo_cuckoos) => {
                for (flo, cuckoos) in flo_cuckoos {
                    self.in_flight.remove(&(flo.realm_id(), flo.flo_id()));
                    intern.extend(self.store_flo(flo.clone()));
                    self.remember_rejected(&flo);
                    if let Some(realm) = self.realms.get_mut(&flo.realm_id()) {
                        cuckoos
                            .into_iter()
                            .for_each(|cuckoo| realm.store_cuckoo_id(&flo.flo_id(), cuckoo))
                    }
                }
                self.request_missing_auths()
            }
        }
        .into_iter()
        .filter_map(|msg| self.claim(origin, msg))
        .filter_map(|msg| msg.into_neighbour(origin))
        .collect::<Vec<_>>();
        msgs.extend(intern);
        msgs
    }

    /// Reads after which a Flo not stored here is fetched.
    pub(super) const FETCH_READS: u32 = 4;
    /// Syncs after which a Flo can be fetched again: one hour.
    pub(super) const FETCH_PAUSE: u64 = 60;
    /// The maximum number of Flos fetched per [Self::FETCH_PAUSE].
    pub(super) const MAX_FETCHED: usize = 1000;

    /// Syncs after which an unanswered RequestFlos is dropped, so the Flos
    /// can be requested from another neighbour.
    const IN_FLIGHT_TICKS: u64 = 2;

    /// Removes from a RequestFlos to `origin` the Flos already requested,
    /// and records the others as in flight. Returns None if nothing is
    /// left to request.
    fn claim(&mut self, origin: NodeID, msg: MessageNeighbour) -> Option<MessageNeighbour> {
        let MessageNeighbour::RequestFlos(realm_id, ids) = msg else {
            return Some(msg);
        };
        let ids = ids
            .into_iter()
            .filter(|id| {
                let key = (realm_id.clone(), id.clone());
                if self.in_flight.contains_key(&key) {
                    return false;
                }
                self.in_flight.insert(key, (origin, self.ticks));
                true
            })
            .collect::<Vec<_>>();
        (!ids.is_empty()).then(|| MessageNeighbour::RequestFlos(realm_id, ids))
    }

    /// Syncs after which the rejected Flos are requested again: one hour.
    const REJECTED_RESET: u32 = 60;
    /// The maximum number of rejected Flos remembered per realm.
    const MAX_REJECTED: usize = 1000;

    /// Remembers `flo` if it arrived from a neighbour but wasn't stored.
    fn remember_rejected(&mut self, flo: &Flo) {
        if self
            .realms
            .get(&flo.realm_id())
            .is_none_or(|realm| realm.has_flo(flo))
        {
            return;
        }
        let rejected = self.rejected.entry(flo.realm_id()).or_default();
        if rejected.len() >= Self::MAX_REJECTED {
            rejected.clear();
        }
        rejected.insert((flo.flo_id(), flo.version()));
    }

    fn read_flo(&self, id: &GlobalID) -> Option<FloCuckoo> {
        self.realms
            .get(id.realm_id())
            .and_then(|realm| realm.get_flo_cuckoo(id.flo_id()))
    }

    fn verifies(&self, flo: &Flo) -> bool {
        let pending = self.pending_auths.get(&flo.realm_id());
        self.realms
            .get(&flo.realm_id())
            .is_some_and(|realm| realm.accepts(flo, pending.map_or(&[], |p| p)))
    }

    fn store_flo(&mut self, flo: Flo) -> Vec<InternOut> {
        self.store_flo_from(flo, StoreFrom::Network)
    }

    /// The number of nodes keeping each Flo: the closest node and the
    /// neighbours it sends a [MessageNeighbour::StoreReplica] to.
    pub(super) const REPLICAS: usize = 3;

    /// Stores `flo` received `from`. A Flo created here goes through the
    /// closest node, unless this node is the closest one.
    fn store_flo_from(&mut self, flo: Flo, from: StoreFrom) -> Vec<InternOut> {
        let from = match from {
            StoreFrom::Local if self.is_closest(&flo.flo_id()) => StoreFrom::LocalClosest,
            _ => from,
        };
        let mut res = self.upsert_flo(flo.clone(), from);
        if let Some(parent) = flo.flo_config().cuckoo_parent() {
            res.extend(vec![MessageClosest::StoreCuckooID(flo.global_id())
                .to_intern_out(*parent.clone())
                .expect("Storing new Cuckoo")])
        }
        res
    }

    // Try really hard to store the flo.
    // Either its realm is already known, or it is a new realm.
    // When 'true' is returned, then the flo has been stored.
    fn upsert_flo(&mut self, flo: Flo, from: StoreFrom) -> Vec<InternOut> {
        let force = matches!(
            from,
            StoreFrom::Closest | StoreFrom::LocalClosest | StoreFrom::Replica
        );
        let mut replicate = false;
        // log::info!("{}: store_flo", self.config.our_id);
        // log::trace!(
        //     "{} store_flo {}({}/{}) {}",
        //     self.config.our_id,
        //     flo.flo_type(),
        //     flo.flo_id(),
        //     flo.realm_id(),
        //     flo.version()
        // );
        // log::info!(
        //     "{} has realm: {}",
        //     self.config.our_id,
        //     self.realms.get(&flo.realm_id()).is_some()
        // );
        // log::info!(
        //     "Can create FloRealm of {}/{:?}: {:?}",
        //     flo.flo_type(),
        //     flo.data(),
        //     TryInto::<FloRealm>::try_into(flo.clone())
        // );
        let new_flo: bool;
        let mut forward = false;
        let mut route = false;
        let mut new_realm = false;
        if let Some(realm) = self.realms.get_mut(&flo.realm_id()) {
            let pending = self.pending_auths.entry(flo.realm_id()).or_default();
            let valid = realm.accepts(&flo, pending);
            route = matches!(from, StoreFrom::Local | StoreFrom::LocalClosest) && valid;
            replicate = matches!(from, StoreFrom::Closest | StoreFrom::LocalClosest) && valid;
            new_flo = if force {
                realm.force_flo(flo.clone(), pending)
            } else {
                realm.upsert_flo_with(flo.clone(), pending)
            };
            // A Flo signed through an Auth this node doesn't have yet might
            // verify at the node closest to it.
            let key = (flo.flo_id(), flo.version());
            forward = !new_flo
                && !realm.has_flo(&flo)
                && !self.forwarded.contains(&key)
                && !RealmStorage::missing_auths(Some(realm), &flo, pending).is_empty();
            if forward {
                if self.forwarded.len() >= Self::MAX_FORWARDED {
                    self.forwarded.pop_front();
                }
                self.forwarded.push_back(key);
            }
            if new_flo {
                Self::retry_pending(realm, pending);
                if flo.flo_type() == AuthData::FLO_TYPE {
                    self.rejected.remove(&flo.realm_id());
                }
            } else if flo.flo_type() == AuthData::FLO_TYPE
                && !realm.has_flo(&flo)
                && !pending.iter().any(|p| p.flo_id() == flo.flo_id())
            {
                if pending.len() >= Self::MAX_PENDING_AUTHS {
                    pending.remove(0);
                }
                pending.push(flo.clone());
            }
        } else {
            new_flo = true;
            new_realm = self.upsert_unknown_realm(flo.clone());
        }
        let mut ret = vec![];
        // The closest node and its replicas don't route a stored Flo again.
        if forward || route || (!force && new_flo) {
            ret.push(
                MessageClosest::StoreFlo(flo.clone())
                    .to_intern_out(flo.flo_id().into())
                    .expect("Storing new DHT"),
            );
        }
        if replicate {
            ret.extend(
                self.replica_nodes(&flo.flo_id())
                    .into_iter()
                    .filter_map(|node| {
                        MessageNeighbour::StoreReplica(flo.clone()).into_neighbour(node)
                    }),
            );
        }
        if new_realm {
            ret.push(InternOut::Storage(DHTStorageOut::RealmIDs(
                self.realms.keys().cloned().collect::<Vec<_>>(),
            )))
        }

        // A replica is stored without sending anything, but must be saved too.
        if new_flo || !ret.is_empty() {
            self.save();
            ret.push(self.get_stats());
        }
        ret
    }

    /// True if no neighbour shares more leading bits with `id` than this
    /// node: the router then has no node to send a Flo with this ID to.
    fn is_closest(&self, id: &FloID) -> bool {
        let depth = KNode::get_depth(&self.config.our_id, id);
        !self
            .nodes
            .iter()
            .any(|node| KNode::get_depth(node, id) > depth)
    }

    /// The neighbours closest to `id` by XOR distance, which keep a replica
    /// of a Flo this node is closest to.
    fn replica_nodes(&self, id: &FloID) -> Vec<NodeID> {
        self.nodes
            .iter()
            .filter(|node| **node != self.config.our_id)
            .sorted_by_key(|node| {
                node.as_ref()
                    .iter()
                    .zip(id.as_ref().iter())
                    .map(|(a, b)| a ^ b)
                    .collect::<Vec<u8>>()
            })
            .take(Self::REPLICAS - 1)
            .cloned()
            .collect()
    }

    /// The maximum number of FloAuths kept per realm until they can be
    /// verified.
    const MAX_PENDING_AUTHS: usize = 64;

    /// The maximum number of Flos remembered as forwarded while waiting for
    /// an Auth.
    const MAX_FORWARDED: usize = 256;

    /// The maximum number of realms kept until their Auths arrived.
    const MAX_PENDING_REALMS: usize = 16;

    /// Stores the pending FloAuths which verify now.
    fn retry_pending(realm: &mut RealmStorage, pending: &mut Vec<Flo>) {
        loop {
            let candidates = pending.clone();
            let before = pending.len();
            pending.retain(|flo| !realm.upsert_flo_with(flo.clone(), &candidates));
            if pending.len() == before {
                break;
            }
        }
    }

    fn get_stats(&mut self) -> InternOut {
        let stats = Stats::from_realms(&self.realms, self.config.realms.clone());
        InternOut::Storage(DHTStorageOut::Stats(stats))
    }

    /// Handles a Flo of a realm this node doesn't have yet: the realm itself,
    /// or an Auth it is signed through. Returns true if the realm is created.
    fn upsert_unknown_realm(&mut self, flo: Flo) -> bool {
        let rid = flo.realm_id();
        if !self.config.accepts_realm(&rid) {
            return false;
        }
        if let Ok(realm) = TryInto::<FloRealm>::try_into(flo.clone()) {
            let newer = self
                .pending_realms
                .get(&rid)
                .is_none_or(|p| realm.flo().version() > p.flo().version());
            if newer {
                if self.pending_realms.len() >= Self::MAX_PENDING_REALMS {
                    let first = self.pending_realms.keys().next().cloned();
                    first.map(|id| self.pending_realms.remove(&id));
                }
                self.pending_realms.insert(rid.clone(), realm);
            }
        } else if flo.flo_type() == AuthData::FLO_TYPE && self.pending_realms.contains_key(&rid) {
            let pending = self.pending_auths.entry(rid.clone()).or_default();
            if !pending.contains(&flo) {
                if pending.len() >= Self::MAX_PENDING_AUTHS {
                    pending.remove(0);
                }
                pending.push(flo);
            }
        }
        let Some(realm) = self.pending_realms.get(&rid).cloned() else {
            return false;
        };
        if self.create_realm(realm).is_err() {
            return false;
        }
        self.pending_realms.remove(&rid);
        true
    }

    /// Requests for the Auths the pending realms are signed through.
    fn request_missing_auths(&self) -> Vec<MessageNeighbour> {
        self.pending_realms
            .iter()
            .filter_map(|(rid, realm)| {
                let pending = self.pending_auths.get(rid).map_or(&[][..], |p| p);
                let missing = std::iter::once(realm.flo())
                    .chain(pending.iter())
                    .flat_map(|flo| RealmStorage::missing_auths(None, flo, pending))
                    .filter(|id| !pending.iter().any(|p| &p.flo_id() == id))
                    .unique()
                    .collect::<Vec<_>>();
                (!missing.is_empty()).then(|| MessageNeighbour::RequestFlos(rid.clone(), missing))
            })
            .collect()
    }

    fn create_realm(&mut self, realm: FloRealm) -> anyhow::Result<()> {
        if !self.config.accepts_realm(&realm.realm_id()) {
            return Err(CoreError::RealmNotAccepted.into());
        }
        // log::debug!(
        //     "{} creating realm {}/{}",
        //     self.config.our_id,
        //     realm.realm_id(),
        //     realm.version()
        // );
        let id = realm.flo().realm_id();
        let pending = self.pending_auths.entry(id.clone()).or_default();
        let mut dsc = RealmStorage::new_with(self.config.clone(), realm, pending)?;
        Self::retry_pending(&mut dsc, pending);
        self.realms.insert(id.clone(), dsc);
        // log::info!("Realm {}: {}", id, self.realms.get(&id).is_some());
        Ok(())
    }
}

#[platform_async_trait()]
impl SubsystemHandler<InternIn, InternOut> for Messages {
    async fn messages(&mut self, inputs: Vec<InternIn>) -> Vec<InternOut> {
        let _id = self.config.our_id;
        inputs
            .into_iter()
            .inspect(|msg| log::trace!("DHTStorageIn: {msg:?}"))
            .flat_map(|msg| match msg {
                InternIn::Routing(dhtrouting_out) => self.msg_dht_router(dhtrouting_out),
                InternIn::Storage(dhtstorage_in) => self.msg_dht_storage(dhtstorage_in),
            })
            .inspect(|msg| log::trace!("DHTStorageOut: {msg:?}"))
            .collect()
    }
}

impl Stats {
    fn from_realms(realms: &HashMap<RealmID, RealmStorage>, system_realms: Vec<RealmID>) -> Self {
        Self {
            realm_stats: realms
                .iter()
                .map(|(id, realm)| (id.clone(), RealmStats::from_realm(realm)))
                .collect(),
            system_realms,
        }
    }
}

impl RealmStats {
    fn from_realm(realm: &RealmStorage) -> Self {
        Self {
            real_size: realm.size(),
            size: realm.size,
            flos: realm.flo_count(),
            distribution: realm.flo_distribution(),
            config: realm.realm_config().clone(),
        }
    }
}

impl MessageClosest {
    fn to_intern_out(&self, dst: NodeID) -> Option<InternOut> {
        NetworkWrapper::wrap_yaml(MODULE_NAME, self)
            .ok()
            .map(|msg_wrap| InternOut::Routing(DHTRouterIn::MessageClosest(dst, msg_wrap)))
    }
}

impl MessageClosest {
    /// Routes the message hop by hop, so each node on the route can
    /// handle it before passing it on.
    fn to_hop(&self, dst: NodeID) -> Option<InternOut> {
        NetworkWrapper::wrap_yaml(MODULE_NAME, self)
            .ok()
            .map(|msg_wrap| InternOut::Routing(DHTRouterIn::MessageClosestHop(dst, msg_wrap)))
    }
}

impl MessageDest {
    fn to_intern_out(&self, dst: NodeID) -> Option<InternOut> {
        NetworkWrapper::wrap_yaml(MODULE_NAME, self)
            .ok()
            .map(|msg_wrap| InternOut::Routing(DHTRouterIn::MessageDirect(dst, msg_wrap)))
    }
}

impl From<DHTStorageOut> for InternOut {
    fn from(value: DHTStorageOut) -> Self {
        InternOut::Storage(value)
    }
}

impl MessageNeighbour {
    fn into_neighbour(self, dst: NodeID) -> Option<InternOut> {
        (match &self {
            MessageNeighbour::AvailableRealmIDs(realm_ids) => realm_ids.len(),
            MessageNeighbour::AvailableFlos(_, flo_metas) => flo_metas.len(),
            MessageNeighbour::RequestFlos(_, flo_ids) => flo_ids.len(),
            MessageNeighbour::Flos(items) => items.len(),
            _ => 1,
        } > 0)
            .then(|| {
                NetworkWrapper::wrap_yaml(MODULE_NAME, &self)
                    .ok()
                    .map(|msg_wrap| {
                        InternOut::Routing(DHTRouterIn::MessageNeighbour(dst, msg_wrap))
                    })
            })
            .flatten()
    }

    fn into_broadcast(self) -> Option<InternOut> {
        (match &self {
            MessageNeighbour::AvailableRealmIDs(realm_ids) => realm_ids.len(),
            MessageNeighbour::AvailableFlos(_, flo_metas) => flo_metas.len(),
            MessageNeighbour::RequestFlos(_, flo_ids) => flo_ids.len(),
            MessageNeighbour::Flos(items) => items.len(),
            _ => 1,
        } > 0)
            .then(|| {
                NetworkWrapper::wrap_yaml(MODULE_NAME, &self)
                    .ok()
                    .map(|msg_wrap| InternOut::Routing(DHTRouterIn::MessageBroadcast(msg_wrap)))
            })
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use danu_arch::{data_storage::DataStorageTemp, start_logging};
    use danu_crypto::access::Condition;

    use crate::{
        flo::realm::Realm,
        testing::wallet::{FloTesting, Wallet},
    };

    use super::*;

    mod hash_sync {
        use super::*;

        /// A realm whose Flo has the RealmID as FloID, like in production.
        pub(super) fn realm() -> anyhow::Result<FloRealm> {
            FloRealm::new(
                "root",
                Condition::Pass.to_link(),
                RealmConfig {
                    max_space: 100_000,
                    max_flo_size: 10_000,
                },
            )
        }

        pub(super) fn node(fr: &FloRealm, flos: &[Flo]) -> (Messages, NodeID) {
            let id = NodeID::rnd();
            let mut msg = Messages::new(DataStorageTemp::new_box(), DHTConfig::default(id));
            msg.msg_dht_storage(DHTStorageIn::StoreFlo(fr.clone().into()));
            for flo in flos {
                msg.msg_dht_storage(DHTStorageIn::StoreFlo(flo.clone()));
            }
            (msg, id)
        }

        pub(super) fn flos(fr: &FloRealm, n: usize) -> Vec<Flo> {
            (0..n)
                .map(|i| FloTesting::new(fr.realm_id(), &format!("flo{i}")).into())
                .collect()
        }

        pub(super) fn neighbour_msgs(out: &[InternOut]) -> Vec<(NodeID, MessageNeighbour)> {
            out.iter()
                .filter_map(|o| match o {
                    InternOut::Routing(DHTRouterIn::MessageNeighbour(dst, nw)) => {
                        nw.unwrap_yaml(MODULE_NAME).map(|m| (*dst, m))
                    }
                    _ => None,
                })
                .collect()
        }

        /// Delivers the neighbour messages of `out` to `to`, coming from
        /// `from`.
        pub(super) fn deliver(
            to: &mut Messages,
            from: NodeID,
            out: &[InternOut],
        ) -> Vec<InternOut> {
            out.iter()
                .filter_map(|o| match o {
                    InternOut::Routing(DHTRouterIn::MessageNeighbour(_, nw)) => {
                        Some(to.msg_dht_router(DHTRouterOut::MessageNeighbour(from, nw.clone())))
                    }
                    _ => None,
                })
                .flatten()
                .collect()
        }

        /// `a` syncs from `b` until no more messages are sent. Returns all
        /// neighbour messages exchanged.
        fn round(
            a: &mut Messages,
            a_id: NodeID,
            b: &mut Messages,
            b_id: NodeID,
        ) -> Vec<MessageNeighbour> {
            let mut seen = vec![];
            let mut out = a.msg_dht_storage(DHTStorageIn::SyncFromNeighbors);
            for i in 0..20 {
                let msgs = neighbour_msgs(&out);
                if msgs.is_empty() {
                    break;
                }
                seen.extend(msgs.into_iter().map(|(_, m)| m));
                out = if i % 2 == 0 {
                    deliver(b, a_id, &out)
                } else {
                    deliver(a, b_id, &out)
                };
            }
            seen
        }

        fn has_filtered_request(msgs: &[MessageNeighbour]) -> bool {
            msgs.iter()
                .any(|m| matches!(m, MessageNeighbour::RequestFloMetasFiltered(_, _)))
        }

        fn connect(a: &mut Messages, b_id: NodeID) {
            a.msg_dht_router(DHTRouterOut::NodeList(vec![b_id]));
        }

        /// A Flo the realm rejects: `size * 3` is bigger than its `max_space`.
        pub(super) fn too_large(fr: &FloRealm) -> Flo {
            FloTesting::new(fr.realm_id(), &"x".repeat(40_000)).into()
        }

        /// Sends `msg` from `from` to `to`, and returns the neighbour
        /// messages `to` answers with.
        pub(super) fn send(
            to: &mut Messages,
            from: NodeID,
            msg: MessageNeighbour,
        ) -> Vec<MessageNeighbour> {
            let out = msg.into_neighbour(to.config.our_id).unwrap();
            neighbour_msgs(&deliver(to, from, &[out]))
                .into_iter()
                .map(|(_, m)| m)
                .collect()
        }

        /// `b` offers `bad` to `a`: returns true if `a` asks for it.
        pub(super) fn requests(a: &mut Messages, b_id: NodeID, fr: &FloRealm, bad: &Flo) -> bool {
            let mut metas = a.realms[&fr.realm_id()].get_flo_metas();
            metas.push(FloMeta {
                id: bad.flo_id(),
                cuckoos: 0,
                version: bad.version(),
            });
            send(a, b_id, MessageNeighbour::AvailableFlos(fr.realm_id(), metas))
                .iter()
                .any(|m| matches!(m, MessageNeighbour::RequestFlos(_, ids) if ids.contains(&bad.flo_id())))
        }

        /// `a` gets `bad` from `b`, and doesn't store it.
        pub(super) fn reject(a: &mut Messages, b_id: NodeID, bad: &Flo) {
            send(a, b_id, MessageNeighbour::Flos(vec![(bad.clone(), vec![])]));
            assert!(a.read_flo(&bad.global_id()).is_none());
        }

        #[test]
        fn rejected_flo_not_requested_again() -> anyhow::Result<()> {
            let fr = realm()?;
            let (mut a, _) = node(&fr, &[]);
            let b_id = NodeID::rnd();
            connect(&mut a, b_id);
            let bad = too_large(&fr);
            assert!(requests(&mut a, b_id, &fr, &bad));
            reject(&mut a, b_id, &bad);
            assert!(!requests(&mut a, b_id, &fr, &bad));
            Ok(())
        }

        #[test]
        fn rejected_flo_retried_after_an_hour() -> anyhow::Result<()> {
            let fr = realm()?;
            let (mut a, _) = node(&fr, &[]);
            let b_id = NodeID::rnd();
            connect(&mut a, b_id);
            let bad = too_large(&fr);
            reject(&mut a, b_id, &bad);
            for _ in 0..59 {
                a.msg_dht_storage(DHTStorageIn::SyncFromNeighbors);
            }
            assert!(!requests(&mut a, b_id, &fr, &bad));
            a.msg_dht_storage(DHTStorageIn::SyncFromNeighbors);
            assert!(requests(&mut a, b_id, &fr, &bad));
            Ok(())
        }

        #[test]
        fn rejected_flo_retried_after_new_auth() -> anyhow::Result<()> {
            let fr = realm()?;
            let (mut a, _) = node(&fr, &[]);
            let b_id = NodeID::rnd();
            connect(&mut a, b_id);
            let bad = too_large(&fr);
            reject(&mut a, b_id, &bad);
            let (auth, _) = crate::flo::auth::FloAuth::genesis(fr.realm_id());
            a.msg_dht_storage(DHTStorageIn::StoreFlo(auth.flo().clone()));
            assert!(a.read_flo(&auth.global_id()).is_some());
            assert!(requests(&mut a, b_id, &fr, &bad));
            Ok(())
        }

        #[test]
        fn yaml_roundtrip_min_score() -> anyhow::Result<()> {
            let m = MessageNeighbour::FloHash(
                RealmID::rnd(),
                SyncFilter::MinScore(EvictionRule::Depth, 7),
                U256::rnd(),
            );
            let y = serde_yaml::to_string(&m)?;
            let back: MessageNeighbour =
                serde_yaml::from_str(&y).map_err(|e| anyhow::anyhow!("{e}: {y}"))?;
            assert_eq!(m, back);
            Ok(())
        }

        #[test]
        fn sync_requests_hash_not_metas() -> anyhow::Result<()> {
            let fr = realm()?;
            let (mut a, _) = node(&fr, &[]);
            let n1 = NodeID::rnd();
            connect(&mut a, n1);
            let msgs = neighbour_msgs(&a.msg_dht_storage(DHTStorageIn::SyncFromNeighbors));
            assert!(msgs.contains(&(
                n1,
                MessageNeighbour::RequestFloHash(fr.realm_id(), SyncFilter::All)
            )));
            assert!(!msgs
                .iter()
                .any(|(_, m)| matches!(m, MessageNeighbour::RequestFloMetas(_))));
            Ok(())
        }

        #[test]
        fn equal_sets_stop_at_hash() -> anyhow::Result<()> {
            let fr = realm()?;
            let fs = flos(&fr, 2);
            let (mut a, a_id) = node(&fr, &fs);
            let (mut b, b_id) = node(&fr, &fs);
            connect(&mut a, b_id);
            let msgs = round(&mut a, a_id, &mut b, b_id);
            assert_eq!(2, msgs.len(), "{msgs:?}");
            assert!(matches!(msgs[1], MessageNeighbour::FloHash(_, _, _)));
            Ok(())
        }

        #[test]
        fn missing_flo_is_fetched() -> anyhow::Result<()> {
            let fr = realm()?;
            let fs = flos(&fr, 3);
            let (mut a, a_id) = node(&fr, &fs[0..2]);
            let (mut b, b_id) = node(&fr, &fs);
            connect(&mut a, b_id);
            let msgs = round(&mut a, a_id, &mut b, b_id);
            assert!(has_filtered_request(&msgs));
            assert!(a.read_flo(&fs[2].global_id()).is_some());
            let msgs = round(&mut a, a_id, &mut b, b_id);
            assert!(!has_filtered_request(&msgs), "{msgs:?}");
            Ok(())
        }

        #[test]
        fn superset_records_last_synced() -> anyhow::Result<()> {
            let fr = realm()?;
            let fs = flos(&fr, 3);
            let (mut a, a_id) = node(&fr, &fs);
            let (mut b, b_id) = node(&fr, &fs[0..2]);
            connect(&mut a, b_id);
            assert!(has_filtered_request(&round(&mut a, a_id, &mut b, b_id)));
            assert!(!has_filtered_request(&round(&mut a, a_id, &mut b, b_id)));
            Ok(())
        }

        #[test]
        fn old_request_flo_metas_answered() -> anyhow::Result<()> {
            let fr = realm()?;
            let (mut b, b_id) = node(&fr, &flos(&fr, 2));
            let req = MessageNeighbour::RequestFloMetas(fr.realm_id())
                .into_neighbour(b_id)
                .unwrap();
            let msgs = neighbour_msgs(&deliver(&mut b, NodeID::rnd(), &[req]));
            assert!(
                matches!(&msgs[..], [(_, MessageNeighbour::AvailableFlos(_, m))] if m.len() == 3)
            );
            Ok(())
        }

        #[test]
        fn filtered_metas_keep_unevictable() -> anyhow::Result<()> {
            let fr = realm()?;
            let (mut b, b_id) = node(&fr, &flos(&fr, 2));
            let req = MessageNeighbour::RequestFloMetasFiltered(
                fr.realm_id(),
                SyncFilter::MinScore(EvictionRule::Depth, 255),
            )
            .into_neighbour(b_id)
            .unwrap();
            let msgs = neighbour_msgs(&deliver(&mut b, NodeID::rnd(), &[req]));
            assert!(
                matches!(&msgs[..], [(_, MessageNeighbour::AvailableFlos(_, m))]
                    if m.len() == 1 && m[0].id == fr.flo_id()),
                "{msgs:?}"
            );
            Ok(())
        }

        #[test]
        fn stale_filter_ignored() -> anyhow::Result<()> {
            let fr = realm()?;
            let (mut a, a_id) = node(&fr, &flos(&fr, 2));
            let msg = MessageNeighbour::FloHash(
                fr.realm_id(),
                SyncFilter::MinScore(EvictionRule::Depth, 7),
                U256::rnd(),
            )
            .into_neighbour(a_id)
            .unwrap();
            assert!(neighbour_msgs(&deliver(&mut a, NodeID::rnd(), &[msg])).is_empty());
            Ok(())
        }

        #[test]
        fn disconnect_drops_state() -> anyhow::Result<()> {
            let fr = realm()?;
            let fs = flos(&fr, 3);
            let (mut a, a_id) = node(&fr, &fs);
            let (mut b, b_id) = node(&fr, &fs[0..2]);
            connect(&mut a, b_id);
            round(&mut a, a_id, &mut b, b_id);
            a.msg_dht_router(DHTRouterOut::NodeList(vec![]));
            connect(&mut a, b_id);
            assert!(has_filtered_request(&round(&mut a, a_id, &mut b, b_id)));
            Ok(())
        }
    }

    mod read_route {
        use danu_crypto::{signer::SignerTrait, signer_ed25519::SignerEd25519};

        use super::hash_sync::{node, realm};
        use super::*;
        use crate::dht_router::kademlia::KNode;
        use crate::flo::{
            blob::{Blob, BlobPath, FloBlob},
            flo::FloData,
        };

        /// Two versions of one Flo in the realm `fr`.
        pub(super) fn versions(fr: &FloRealm) -> anyhow::Result<(Flo, Flo)> {
            let (s_a, s_w) = (SignerEd25519::new(), SignerEd25519::new());
            let c_w = Condition::Verifier(s_w.verifier());
            let fw = FloBlob::from_type_conds(
                fr.realm_id(),
                FloConfig::new(Cuckoo::None),
                Condition::Verifier(s_a.verifier()).to_link(),
                c_w.to_link(),
                Blob::new("test"),
            )?;
            let fw1 = fw.edit_data_signers(c_w, |b| b.set_path("1".into()), &[&s_w])?;
            Ok((fw.flo().clone(), fw1.flo().clone()))
        }

        pub(super) fn wrap(msg: &MessageClosest) -> NetworkWrapper {
            NetworkWrapper::wrap_yaml(MODULE_NAME, msg).unwrap()
        }

        /// Delivers a ReadFlo to `a` as a route node.
        pub(super) fn hop(
            a: &mut Messages,
            reader: NodeID,
            next: NodeID,
            rid: &RealmID,
            id: &FloID,
            sent: Option<FloRevision>,
        ) -> Vec<InternOut> {
            a.msg_dht_router(DHTRouterOut::MessageHop(
                reader,
                NodeID::rnd(),
                next,
                **id,
                wrap(&MessageClosest::ReadFlo(rid.clone(), sent)),
            ))
        }

        pub(super) fn forward(
            reader: NodeID,
            next: NodeID,
            rid: &RealmID,
            id: &FloID,
            sent: Option<FloRevision>,
        ) -> InternOut {
            InternOut::Routing(DHTRouterIn::ForwardHop(
                reader,
                next,
                **id,
                wrap(&MessageClosest::ReadFlo(rid.clone(), sent)),
            ))
        }

        pub(super) fn answer(reader: NodeID, flo: &Flo) -> InternOut {
            MessageDest::FloValue((flo.clone(), vec![]))
                .to_intern_out(reader)
                .unwrap()
        }

        fn values(out: &[InternOut]) -> usize {
            out.iter()
                .filter(|o| matches!(o, InternOut::Storage(DHTStorageOut::FloValue(_))))
                .count()
        }

        #[test]
        fn route_reads_counted() -> anyhow::Result<()> {
            let fr = realm()?;
            let (_, v1) = versions(&fr)?;
            let missing = hash_sync::flos(&fr, 1).remove(0);
            let (mut a, _) = node(&fr, std::slice::from_ref(&v1));
            let rid = fr.realm_id();
            for id in [v1.flo_id(), missing.flo_id()] {
                for _ in 0..2 {
                    hop(&mut a, NodeID::rnd(), NodeID::rnd(), &rid, &id, None);
                }
                assert_eq!(2, a.realms[&rid].reads(&id));
            }
            Ok(())
        }

        #[test]
        fn closest_reads_counted() -> anyhow::Result<()> {
            let fr = realm()?;
            let (_, v1) = versions(&fr)?;
            let (mut a, _) = node(&fr, std::slice::from_ref(&v1));
            a.msg_dht_router(DHTRouterOut::MessageClosest(
                NodeID::rnd(),
                NodeID::rnd(),
                v1.flo_id().into(),
                wrap(&MessageClosest::ReadFlo(fr.realm_id(), None)),
            ));
            assert_eq!(1, a.realms[&fr.realm_id()].reads(&v1.flo_id()));
            Ok(())
        }

        #[test]
        fn local_read_of_stored_not_counted() -> anyhow::Result<()> {
            let fr = realm()?;
            let (_, v1) = versions(&fr)?;
            let (mut a, _) = node(&fr, std::slice::from_ref(&v1));
            a.msg_dht_storage(DHTStorageIn::ReadFlo(v1.global_id()));
            assert_eq!(0, a.realms[&fr.realm_id()].reads(&v1.flo_id()));
            Ok(())
        }

        #[test]
        fn local_read_of_missing_counted() -> anyhow::Result<()> {
            let fr = realm()?;
            let (_, v1) = versions(&fr)?;
            let (mut a, _) = node(&fr, &[]);
            a.msg_dht_storage(DHTStorageIn::ReadFlo(v1.global_id()));
            assert_eq!(1, a.realms[&fr.realm_id()].reads(&v1.flo_id()));
            Ok(())
        }

        #[test]
        fn unknown_realm_read_only_forwarded() -> anyhow::Result<()> {
            let fr = realm()?;
            let (v0, _) = versions(&fr)?;
            let mut a = Messages::new(
                DataStorageTemp::new_box(),
                DHTConfig::default(NodeID::rnd()),
            );
            let (reader, next) = (NodeID::rnd(), NodeID::rnd());
            let (rid, id) = (fr.realm_id(), v0.flo_id());
            let out = hop(&mut a, reader, next, &rid, &id, None);
            assert_eq!(vec![forward(reader, next, &rid, &id, None)], out);
            assert!(a.realms.is_empty());
            assert!(
                a.msg_dht_storage(DHTStorageIn::ReadFlo(v0.global_id()))
                    .len()
                    == 1
            );
            Ok(())
        }

        #[test]
        fn sync_saves_counts() -> anyhow::Result<()> {
            let fr = realm()?;
            let (_, v1) = versions(&fr)?;
            let (mut a, _) = node(&fr, std::slice::from_ref(&v1));
            let rid = fr.realm_id();
            hop(
                &mut a,
                NodeID::rnd(),
                NodeID::rnd(),
                &rid,
                &v1.flo_id(),
                None,
            );
            let reload = |a: &Messages| Messages::new(a.ds.clone(), a.config.clone());
            assert_eq!(0, reload(&a).realms[&rid].reads(&v1.flo_id()));
            a.msg_dht_storage(DHTStorageIn::SyncFromNeighbors);
            assert_eq!(1, reload(&a).realms[&rid].reads(&v1.flo_id()));
            Ok(())
        }

        #[test]
        fn idle_syncs_keep_counts() -> anyhow::Result<()> {
            let fr = realm()?;
            let (_, v1) = versions(&fr)?;
            let (mut a, _) = node(&fr, std::slice::from_ref(&v1));
            let rid = fr.realm_id();
            for _ in 0..3 {
                hop(
                    &mut a,
                    NodeID::rnd(),
                    NodeID::rnd(),
                    &rid,
                    &v1.flo_id(),
                    None,
                );
            }
            for _ in 0..1000 {
                a.msg_dht_storage(DHTStorageIn::SyncFromNeighbors);
            }
            assert_eq!(3, a.realms[&rid].reads(&v1.flo_id()));
            let b = Messages::new(a.ds.clone(), a.config.clone());
            assert_eq!(3, b.realms[&rid].reads(&v1.flo_id()));
            Ok(())
        }

        fn fetches(out: &[InternOut]) -> Vec<(U256, MessageClosest)> {
            out.iter()
                .filter_map(|o| match o {
                    InternOut::Routing(DHTRouterIn::MessageClosestHop(key, w)) => {
                        w.unwrap_yaml(MODULE_NAME).map(|m| (*key, m))
                    }
                    _ => None,
                })
                .collect()
        }

        /// A Flo of `fr` at `depth` from `id`.
        fn flo_at(fr: &FloRealm, id: &NodeID, depth: usize, seed: &mut usize) -> Flo {
            loop {
                *seed += 1;
                let flo: Flo = FloTesting::new(fr.realm_id(), &format!("depth{seed}")).into();
                if KNode::get_depth(id, &flo.flo_id()) == depth {
                    return flo;
                }
            }
        }

        /// A node with a full realm of Flos at `depth`, so it only keeps
        /// Flos scoring more than `depth`.
        fn full_node(depth: usize, seed: &mut usize) -> anyhow::Result<(Messages, FloRealm)> {
            let fr = FloRealm::new(
                "root",
                Condition::Pass.to_link(),
                RealmConfig {
                    max_space: 20_000,
                    max_flo_size: 10_000,
                },
            )?;
            let (mut a, id) = node(&fr, &[]);
            let rid = fr.realm_id();
            while a.realms[&rid].sync_filter() == SyncFilter::All {
                a.msg_dht_storage(DHTStorageIn::StoreFlo(flo_at(&fr, &id, depth, seed)));
            }
            assert_eq!(
                SyncFilter::MinScore(EvictionRule::Depth, depth as u64 + 1),
                a.realms[&rid].sync_filter()
            );
            Ok((a, fr))
        }

        #[test]
        fn passing_reads_fetch_once() -> anyhow::Result<()> {
            let fr = realm()?;
            let f = hash_sync::flos(&fr, 1).remove(0);
            let (mut a, _) = node(&fr, &[]);
            let (rid, id) = (fr.realm_id(), f.flo_id());
            let read =
                |a: &mut Messages| fetches(&hop(a, NodeID::rnd(), NodeID::rnd(), &rid, &id, None));
            for _ in 0..3 {
                assert!(read(&mut a).is_empty());
            }
            assert_eq!(
                vec![(
                    id.clone().into(),
                    MessageClosest::ReadFlo(rid.clone(), None)
                )],
                read(&mut a)
            );
            for _ in 0..4 {
                assert!(read(&mut a).is_empty());
            }
            for _ in 0..Messages::FETCH_PAUSE - 1 {
                a.msg_dht_storage(DHTStorageIn::SyncFromNeighbors);
            }
            assert!(read(&mut a).is_empty());
            a.msg_dht_storage(DHTStorageIn::SyncFromNeighbors);
            assert_eq!(1, read(&mut a).len());
            Ok(())
        }

        #[test]
        fn stored_flo_not_fetched() -> anyhow::Result<()> {
            let fr = realm()?;
            let f = hash_sync::flos(&fr, 1).remove(0);
            let (mut a, _) = node(&fr, std::slice::from_ref(&f));
            for _ in 0..8 {
                let out = hop(
                    &mut a,
                    NodeID::rnd(),
                    NodeID::rnd(),
                    &fr.realm_id(),
                    &f.flo_id(),
                    Some(f.version()),
                );
                assert!(fetches(&out).is_empty());
            }
            Ok(())
        }

        fn routed_stores(out: &[InternOut]) -> Vec<FloID> {
            out.iter()
                .filter_map(|o| match o {
                    InternOut::Routing(DHTRouterIn::MessageClosest(_, w)) => {
                        match w.unwrap_yaml(MODULE_NAME) {
                            Some(MessageClosest::StoreFlo(flo)) => Some(flo.flo_id()),
                            _ => None,
                        }
                    }
                    _ => None,
                })
                .collect()
        }

        /// A node sharing more leading bits with `key` than `id` does, if
        /// `closer`, else at most as many.
        fn node_near(id: &NodeID, key: &FloID, closer: bool) -> NodeID {
            loop {
                let n = NodeID::rnd();
                if (KNode::get_depth(&n, key) > KNode::get_depth(id, key)) == closer {
                    return n;
                }
            }
        }

        /// The nodes a StoreReplica is sent to.
        fn replicas(out: &[InternOut]) -> Vec<NodeID> {
            out.iter()
                .filter_map(|o| match o {
                    InternOut::Routing(DHTRouterIn::MessageNeighbour(n, w)) => {
                        match w.unwrap_yaml(MODULE_NAME) {
                            Some(MessageNeighbour::StoreReplica(_)) => Some(*n),
                            _ => None,
                        }
                    }
                    _ => None,
                })
                .sorted()
                .collect()
        }

        /// The `n` nodes closest to `key` by XOR distance.
        fn closest(nodes: &[NodeID], key: &FloID, n: usize) -> Vec<NodeID> {
            nodes
                .iter()
                .sorted_by_key(|id| {
                    id.as_ref()
                        .iter()
                        .zip(key.as_ref().iter())
                        .map(|(a, b)| a ^ b)
                        .collect::<Vec<u8>>()
                })
                .take(n)
                .cloned()
                .sorted()
                .collect()
        }

        fn store_wrapper(f: &Flo) -> NetworkWrapper {
            NetworkWrapper::wrap_yaml(MODULE_NAME, &MessageClosest::StoreFlo(f.clone())).unwrap()
        }

        #[test]
        fn closest_node_forces_and_replicates() -> anyhow::Result<()> {
            let mut seed = 0;
            let (mut a, fr) = full_node(3, &mut seed)?;
            let our_id = a.config.our_id;
            let f = flo_at(&fr, &our_id, 0, &mut seed);
            let nodes: Vec<NodeID> = (0..5).map(|_| NodeID::rnd()).collect();
            a.msg_dht_router(DHTRouterOut::NodeList(nodes.clone()));
            let (origin, key) = (NodeID::rnd(), f.flo_id().into());
            let out = a.msg_dht_router(DHTRouterOut::MessageClosest(
                origin,
                origin,
                key,
                store_wrapper(&f),
            ));
            assert!(a.read_flo(&f.global_id()).is_some());
            assert_eq!(closest(&nodes, &f.flo_id(), 2), replicas(&out));
            assert!(routed_stores(&out).is_empty());
            Ok(())
        }

        #[test]
        fn replica_is_forced() -> anyhow::Result<()> {
            let mut seed = 0;
            let (mut a, fr) = full_node(3, &mut seed)?;
            let our_id = a.config.our_id;
            let f = flo_at(&fr, &our_id, 0, &mut seed);
            a.msg_dht_router(DHTRouterOut::NodeList(vec![NodeID::rnd(), NodeID::rnd()]));
            let out = a.msg_neighbour(NodeID::rnd(), MessageNeighbour::StoreReplica(f.clone()));
            assert!(a.read_flo(&f.global_id()).is_some());
            assert!(replicas(&out).is_empty());
            assert!(routed_stores(&out).is_empty());
            Ok(())
        }

        /// A replica produces no messages, but must be saved all the same.
        #[test]
        fn replica_is_saved() -> anyhow::Result<()> {
            let fr = realm()?;
            let (v0, v1) = versions(&fr)?;
            let (mut a, _) = node(&fr, std::slice::from_ref(&v0));
            a.msg_dht_router(DHTRouterOut::NodeList(vec![NodeID::rnd()]));
            let out = a.msg_neighbour(NodeID::rnd(), MessageNeighbour::StoreReplica(v1.clone()));
            assert!(replicas(&out).is_empty());
            assert!(routed_stores(&out).is_empty());
            assert_eq!(Some(v1.version()), a.read_flo(&v1.global_id()).map(|(f, _)| f.version()));

            let reloaded = Messages::new(a.ds.clone(), a.config.clone());
            assert_eq!(
                Some(v1.version()),
                reloaded.read_flo(&v1.global_id()).map(|(f, _)| f.version())
            );
            Ok(())
        }

        #[test]
        fn passing_node_not_forced() -> anyhow::Result<()> {
            let mut seed = 0;
            let (mut a, fr) = full_node(3, &mut seed)?;
            let our_id = a.config.our_id;
            let f = flo_at(&fr, &our_id, 0, &mut seed);
            a.msg_dht_router(DHTRouterOut::NodeList(vec![NodeID::rnd(), NodeID::rnd()]));
            let origin = NodeID::rnd();
            let out = a.msg_dht_router(DHTRouterOut::MessageRouting(
                origin,
                origin,
                NodeID::rnd(),
                f.flo_id().into(),
                store_wrapper(&f),
            ));
            assert!(a.read_flo(&f.global_id()).is_none());
            assert!(replicas(&out).is_empty());
            Ok(())
        }

        /// The router doesn't send a Flo on if its creator is the closest
        /// node, so the creator keeps and replicates it.
        #[test]
        fn local_store_at_closest_forces() -> anyhow::Result<()> {
            let mut seed = 0;
            let (mut a, fr) = full_node(3, &mut seed)?;
            let our_id = a.config.our_id;
            let f = flo_at(&fr, &our_id, 0, &mut seed);
            let nodes: Vec<NodeID> = (0..3)
                .map(|_| node_near(&our_id, &f.flo_id(), false))
                .collect();
            a.msg_dht_router(DHTRouterOut::NodeList(nodes.clone()));
            let out = a.msg_dht_storage(DHTStorageIn::StoreFlo(f.clone()));
            assert!(a.read_flo(&f.global_id()).is_some());
            assert_eq!(closest(&nodes, &f.flo_id(), 2), replicas(&out));
            // Still routed, in case the router knows a closer node.
            assert_eq!(vec![f.flo_id()], routed_stores(&out));
            Ok(())
        }

        /// A node creating a Flo it can't keep still sends it to the
        /// closest node.
        #[test]
        fn local_store_routes_unkept_flo() -> anyhow::Result<()> {
            let mut seed = 0;
            let (mut a, fr) = full_node(3, &mut seed)?;
            let our_id = a.config.our_id;
            let f = flo_at(&fr, &our_id, 0, &mut seed);
            a.msg_dht_router(DHTRouterOut::NodeList(vec![node_near(
                &our_id,
                &f.flo_id(),
                true,
            )]));
            let out = a.msg_dht_storage(DHTStorageIn::StoreFlo(f.clone()));
            assert!(replicas(&out).is_empty());
            assert!(a.read_flo(&f.global_id()).is_none());
            assert_eq!(vec![f.flo_id()], routed_stores(&out));
            Ok(())
        }

        /// A Flo arriving from the network which this node doesn't keep
        /// isn't routed again.
        #[test]
        fn unkept_network_flo_not_rerouted() -> anyhow::Result<()> {
            let mut seed = 0;
            let (mut a, fr) = full_node(3, &mut seed)?;
            let our_id = a.config.our_id;
            let f = flo_at(&fr, &our_id, 0, &mut seed);
            let out = a.msg_neighbour(
                NodeID::rnd(),
                MessageNeighbour::Flos(vec![(f.clone(), vec![])]),
            );
            assert!(a.read_flo(&f.global_id()).is_none());
            assert!(routed_stores(&out).is_empty());
            Ok(())
        }

        #[test]
        fn unkeepable_not_fetched() -> anyhow::Result<()> {
            let mut seed = 0;
            let (mut a, fr) = full_node(3, &mut seed)?;
            let our_id = a.config.our_id;
            let f = flo_at(&fr, &our_id, 0, &mut seed);
            for _ in 0..Messages::FETCH_READS * 2 {
                let out = hop(
                    &mut a,
                    NodeID::rnd(),
                    NodeID::rnd(),
                    &fr.realm_id(),
                    &f.flo_id(),
                    None,
                );
                assert!(fetches(&out).is_empty());
            }
            Ok(())
        }

        #[test]
        fn fetched_flo_kept() -> anyhow::Result<()> {
            let mut seed = 0;
            let (mut a, fr) = full_node(2, &mut seed)?;
            let our_id = a.config.our_id;
            let rid = fr.realm_id();
            let f = flo_at(&fr, &our_id, 1, &mut seed);
            let mut fetched = vec![];
            for _ in 0..Messages::FETCH_READS {
                let out = hop(
                    &mut a,
                    NodeID::rnd(),
                    NodeID::rnd(),
                    &rid,
                    &f.flo_id(),
                    None,
                );
                fetched.extend(fetches(&out));
            }
            assert_eq!(1, fetched.len());
            a.msg_dest(MessageDest::FloValue((f.clone(), vec![])));
            assert!(a.read_flo(&f.global_id()).is_some());
            Ok(())
        }

        #[test]
        fn reader_emits_new_realm() -> anyhow::Result<()> {
            let fr = realm()?;
            let mut a = Messages::new(
                DataStorageTemp::new_box(),
                DHTConfig::default(NodeID::rnd()),
            );
            let flo: Flo = fr.clone().into();
            let out = a.msg_dest(MessageDest::FloValue((flo.clone(), vec![])));
            assert_eq!(1, values(&out));
            assert!(a.read_flo(&flo.global_id()).is_some());
            Ok(())
        }

        #[test]
        fn fetches_bounded() -> anyhow::Result<()> {
            let fr = realm()?;
            let f = hash_sync::flos(&fr, 1).remove(0);
            let (mut a, _) = node(&fr, &[]);
            for _ in 0..Messages::MAX_FETCHED {
                a.fetched.insert((fr.realm_id(), FloID::rnd()), 0);
            }
            for _ in 0..Messages::FETCH_READS {
                let out = hop(
                    &mut a,
                    NodeID::rnd(),
                    NodeID::rnd(),
                    &fr.realm_id(),
                    &f.flo_id(),
                    None,
                );
                assert!(fetches(&out).is_empty());
            }
            assert_eq!(Messages::MAX_FETCHED, a.fetched.len());
            Ok(())
        }

        #[test]
        fn read_starts_hop() -> anyhow::Result<()> {
            let fr = realm()?;
            let (mut a, _) = node(&fr, &[]);
            let (v0, _) = versions(&fr)?;
            let out = a.msg_dht_storage(DHTStorageIn::ReadFlo(v0.global_id()));
            assert_eq!(
                vec![InternOut::Routing(DHTRouterIn::MessageClosestHop(
                    v0.flo_id().into(),
                    wrap(&MessageClosest::ReadFlo(fr.realm_id(), None))
                ))],
                out
            );
            Ok(())
        }

        #[test]
        fn route_node_answers_and_forwards() -> anyhow::Result<()> {
            let fr = realm()?;
            let (v0, v1) = versions(&fr)?;
            let (mut a, _) = node(&fr, std::slice::from_ref(&v1));
            let (reader, next) = (NodeID::rnd(), NodeID::rnd());
            let (rid, id) = (fr.realm_id(), v1.flo_id());
            let out = hop(&mut a, reader, next, &rid, &id, None);
            assert_eq!(
                vec![
                    answer(reader, &v1),
                    forward(reader, next, &rid, &id, Some(v1.version()))
                ],
                out
            );
            assert!(v0.version() < v1.version());
            Ok(())
        }

        #[test]
        fn route_node_same_version_only_forwards() -> anyhow::Result<()> {
            let fr = realm()?;
            let (_, v1) = versions(&fr)?;
            let (mut a, _) = node(&fr, std::slice::from_ref(&v1));
            let (reader, next) = (NodeID::rnd(), NodeID::rnd());
            let (rid, id) = (fr.realm_id(), v1.flo_id());
            let out = hop(&mut a, reader, next, &rid, &id, Some(v1.version()));
            assert_eq!(
                vec![forward(reader, next, &rid, &id, Some(v1.version()))],
                out
            );
            Ok(())
        }

        #[test]
        fn route_node_older_version_keeps_carried() -> anyhow::Result<()> {
            let fr = realm()?;
            let (v0, v1) = versions(&fr)?;
            let (mut a, _) = node(&fr, std::slice::from_ref(&v0));
            let (reader, next) = (NodeID::rnd(), NodeID::rnd());
            let (rid, id) = (fr.realm_id(), v1.flo_id());
            let out = hop(&mut a, reader, next, &rid, &id, Some(v1.version()));
            assert_eq!(
                vec![forward(reader, next, &rid, &id, Some(v1.version()))],
                out
            );
            Ok(())
        }

        #[test]
        fn route_node_without_flo_forwards_unchanged() -> anyhow::Result<()> {
            let fr = realm()?;
            let (v0, _) = versions(&fr)?;
            let (reader, next) = (NodeID::rnd(), NodeID::rnd());
            let (rid, id) = (fr.realm_id(), v0.flo_id());
            let (mut a, _) = node(&fr, &[]);
            let out = hop(&mut a, reader, next, &rid, &id, Some(v0.version()));
            assert_eq!(
                vec![forward(reader, next, &rid, &id, Some(v0.version()))],
                out
            );
            let mut b = Messages::new(
                DataStorageTemp::new_box(),
                DHTConfig::default(NodeID::rnd()),
            );
            let out = hop(&mut b, reader, next, &rid, &id, None);
            assert_eq!(vec![forward(reader, next, &rid, &id, None)], out);
            Ok(())
        }

        #[test]
        fn closest_node_answers_only_newer() -> anyhow::Result<()> {
            let fr = realm()?;
            let (_, v1) = versions(&fr)?;
            let (mut a, _) = node(&fr, std::slice::from_ref(&v1));
            let reader = NodeID::rnd();
            let closest = |a: &mut Messages, sent| {
                a.msg_dht_router(DHTRouterOut::MessageClosest(
                    reader,
                    NodeID::rnd(),
                    v1.flo_id().into(),
                    wrap(&MessageClosest::ReadFlo(fr.realm_id(), sent)),
                ))
            };
            assert!(closest(&mut a, Some(v1.version())).is_empty());
            assert_eq!(vec![answer(reader, &v1)], closest(&mut a, None));
            Ok(())
        }

        #[test]
        fn reader_emits_only_newer() -> anyhow::Result<()> {
            let fr = realm()?;
            let (v0, v1) = versions(&fr)?;
            let (mut a, _) = node(&fr, &[]);
            let value = |flo: &Flo| MessageDest::FloValue((flo.clone(), vec![]));
            assert_eq!(1, values(&a.msg_dest(value(&v0))));
            assert_eq!(0, values(&a.msg_dest(value(&v0))));
            assert_eq!(1, values(&a.msg_dest(value(&v1))));
            assert_eq!(0, values(&a.msg_dest(value(&v0))));
            assert_eq!(Some(v1.clone()), a.read_flo(&v1.global_id()).map(|fc| fc.0));
            Ok(())
        }

        #[test]
        fn reader_drops_unverified() -> anyhow::Result<()> {
            let fr = realm()?;
            let (v0, v1) = versions(&fr)?;
            let mut forged = v1.clone();
            if let FloData::Written { data, .. } = &mut forged.data {
                *data = v0.data().clone();
            } else {
                panic!("v1 should be written data");
            }
            let (mut a, _) = node(&fr, &[]);
            let out = a.msg_dest(MessageDest::FloValue((forged.clone(), vec![])));
            assert_eq!(0, values(&out));
            assert!(a.read_flo(&forged.global_id()).is_none());
            Ok(())
        }
    }

    mod fetch_once {
        use super::hash_sync::{node, *};
        use super::*;

        /// `a` holds only the realm, and has two neighbours offering `fs`.
        fn setup() -> anyhow::Result<(Messages, FloRealm, Vec<Flo>, NodeID, NodeID)> {
            let fr = realm()?;
            let fs = flos(&fr, 3);
            let (mut a, _) = node(&fr, &[]);
            let (b1, b2) = (NodeID::rnd(), NodeID::rnd());
            a.msg_dht_router(DHTRouterOut::NodeList(vec![b1, b2]));
            Ok((a, fr, fs, b1, b2))
        }

        /// `from` offers the realm with `fs` to `a`: returns the requested
        /// FloIDs.
        fn offer(a: &mut Messages, from: NodeID, fr: &FloRealm, fs: &[Flo]) -> Vec<FloID> {
            let (b, _) = node(fr, fs);
            let metas = b.realms[&fr.realm_id()].get_flo_metas();
            requested(&send(
                a,
                from,
                MessageNeighbour::AvailableFlos(fr.realm_id(), metas),
            ))
        }

        fn requested(msgs: &[MessageNeighbour]) -> Vec<FloID> {
            msgs.iter()
                .flat_map(|m| match m {
                    MessageNeighbour::RequestFlos(_, ids) => ids.clone(),
                    _ => vec![],
                })
                .collect()
        }

        #[test]
        fn flos_requested_from_one_neighbour() -> anyhow::Result<()> {
            let (mut a, fr, fs, b1, b2) = setup()?;
            assert_eq!(3, offer(&mut a, b1, &fr, &fs).len());
            assert!(offer(&mut a, b2, &fr, &fs).is_empty());
            Ok(())
        }

        #[test]
        fn realm_requested_from_one_neighbour() -> anyhow::Result<()> {
            let fr = realm()?;
            let mut a = Messages::new(
                DataStorageTemp::new_box(),
                DHTConfig::default(NodeID::rnd()),
            );
            let (b1, b2) = (NodeID::rnd(), NodeID::rnd());
            a.msg_dht_router(DHTRouterOut::NodeList(vec![b1, b2]));
            let msg = MessageNeighbour::AvailableRealmIDs(vec![fr.realm_id()]);
            assert_eq!(2, send(&mut a, b1, msg.clone()).len());
            assert!(send(&mut a, b2, msg).is_empty());
            Ok(())
        }

        #[test]
        fn unanswered_request_times_out() -> anyhow::Result<()> {
            let (mut a, fr, fs, b1, b2) = setup()?;
            offer(&mut a, b1, &fr, &fs);
            a.msg_dht_storage(DHTStorageIn::SyncFromNeighbors);
            assert!(offer(&mut a, b2, &fr, &fs).is_empty());
            a.msg_dht_storage(DHTStorageIn::SyncFromNeighbors);
            assert_eq!(3, offer(&mut a, b2, &fr, &fs).len());
            Ok(())
        }

        #[test]
        fn received_flo_no_longer_in_flight() -> anyhow::Result<()> {
            let (mut a, fr, _, b1, b2) = setup()?;
            let bad = too_large(&fr);
            assert!(requests(&mut a, b1, &fr, &bad));
            reject(&mut a, b1, &bad);
            let (auth, _) = crate::flo::auth::FloAuth::genesis(fr.realm_id());
            a.msg_dht_storage(DHTStorageIn::StoreFlo(auth.flo().clone()));
            assert!(requests(&mut a, b2, &fr, &bad));
            Ok(())
        }

        #[test]
        fn disconnect_frees_requests() -> anyhow::Result<()> {
            let (mut a, fr, fs, b1, b2) = setup()?;
            offer(&mut a, b1, &fr, &fs);
            a.msg_dht_router(DHTRouterOut::NodeList(vec![b2]));
            assert_eq!(3, offer(&mut a, b2, &fr, &fs).len());
            Ok(())
        }
    }

    #[test]
    fn test_choice() -> anyhow::Result<()> {
        let our_id = NodeID::rnd();
        let mut dht = Messages::new(Box::new(DataStorageTemp::new()), DHTConfig::default(our_id));

        let mut wallet = Wallet::new();
        let realm = wallet.get_realm();
        dht.msg_dht_storage(DHTStorageIn::StoreFlo(realm.flo().clone()));
        let out = dht.msg_dht_storage(DHTStorageIn::ReadFlo(realm.global_id()));
        assert_eq!(1, out.len());
        assert_eq!(
            *out.first().unwrap(),
            InternOut::Storage(DHTStorageOut::FloValue((realm.flo().clone(), vec![])))
        );
        Ok(())
    }

    #[test]
    fn serialize() -> anyhow::Result<()> {
        let fr = FloRealm::from_type(
            RealmID::rnd(),
            Condition::Pass.to_link(),
            Realm::new(
                "root".into(),
                RealmConfig {
                    max_space: 1000,
                    max_flo_size: 1000,
                },
            ),
        )?;

        let out = NetworkWrapper::wrap_yaml(
            MODULE_NAME,
            &MessageDest::FloValue((fr.flo().clone(), vec![])),
        )
        .unwrap();

        if let MessageDest::FloValue(flo) = out.unwrap_yaml(MODULE_NAME).unwrap() {
            let fr2 = TryInto::<FloRealm>::try_into(flo.0)?;
            assert_eq!(fr, fr2);
        } else {
            return Err(anyhow::anyhow!("Didn't find message"));
        }
        Ok(())
    }

    // Verify that a cuckoo page is correctly stored and retrievable as a cuckoo page.
    #[test]
    fn store_cuckoos() -> anyhow::Result<()> {
        start_logging();
        let mut msg = Messages::new(
            DataStorageTemp::new_box(),
            DHTConfig::default(NodeID::rnd()),
        );
        let fr = FloRealm::from_type(
            RealmID::rnd(),
            Condition::Pass.to_link(),
            Realm::new(
                "root".into(),
                RealmConfig {
                    max_space: 10000,
                    max_flo_size: 1000,
                },
            ),
        )?;
        msg.msg_dht_storage(DHTStorageIn::StoreFlo(fr.clone().into()));

        let fb_root = FloTesting::new_cuckoo(fr.realm_id(), "data", Cuckoo::Duration(100000));
        msg.msg_dht_storage(DHTStorageIn::StoreFlo(fb_root.clone().into()));
        let fb_cu =
            FloTesting::new_cuckoo(fr.realm_id(), "data2", Cuckoo::Parent(fb_root.flo_id()));
        let ans = msg.msg_dht_storage(DHTStorageIn::StoreFlo(fb_cu.clone().into()));
        log::info!("{ans:?}");

        let ans = msg.msg_dht_storage(DHTStorageIn::ReadCuckooIDs(fb_root.global_id()));
        if let Some(InternOut::Storage(DHTStorageOut::CuckooIDs(_, cs))) = ans.first() {
            assert_eq!(Some(&fb_cu.flo_id()), cs.first());
        } else {
            panic!("Answer should be CuckooIDs");
        }

        Ok(())
    }

    /// What a peer sends is only passed on if it verifies.
    #[test]
    fn network_value_is_verified() -> anyhow::Result<()> {
        use crate::flo::{auth::FloAuth, flo::FloData};
        use danu_crypto::{access::ConditionLink, signer::SignerTrait};

        let mut msg = Messages::new(
            DataStorageTemp::new_box(),
            DHTConfig::default(NodeID::rnd()),
        );
        let fr = FloRealm::from_type(
            RealmID::rnd(),
            Condition::Pass.to_link(),
            Realm::new(
                "root".into(),
                RealmConfig {
                    max_space: 100_000,
                    max_flo_size: 10_000,
                },
            ),
        )?;
        msg.msg_dht_storage(DHTStorageIn::StoreFlo(fr.clone().into()));
        let (fa0, k) = FloAuth::genesis(fr.realm_id());
        let k_cond = Condition::Verifier(k.verifier());
        let fa1 = fa0.set(
            k_cond,
            ConditionLink::Fail,
            ConditionLink::Fail,
            None,
            &[&k],
        )?;
        let mut forged = fa1.flo().clone();
        forged.writer.cond = ConditionLink::Pass;
        let value = |flo: &Flo| (flo.clone(), vec![]);
        let out = |flo: &Flo| InternOut::Storage(DHTStorageOut::FloValue(value(flo)));

        // Not stored yet, and from an unknown realm.
        assert!(msg
            .msg_dest(MessageDest::FloValue(value(&forged)))
            .is_empty());
        let mut other = fa1.flo().clone();
        other.realm = RealmID::rnd();
        assert!(msg
            .msg_dest(MessageDest::FloValue(value(&other)))
            .is_empty());

        let genuine = msg.msg_dest(MessageDest::FloValue(value(fa1.flo())));
        assert_eq!(vec![out(fa1.flo())], genuine);
        // With a stored version, nothing older or forged is passed on.
        for flo in [&forged, fa0.flo()] {
            assert!(msg.msg_dest(MessageDest::FloValue(value(flo))).is_empty());
        }

        // Data can be tampered with, too.
        let mut data = fa1.flo().clone();
        data.data = FloData::Initial(fa0.flo().data().clone());
        assert!(msg.msg_dest(MessageDest::FloValue(value(&data))).is_empty());
        assert_eq!(
            Some(fa1.flo().clone()),
            msg.read_flo(&fa1.flo().global_id()).map(|fc| fc.0)
        );
        Ok(())
    }

    /// A Flo which verifies but doesn't fit in the storage is passed on.
    #[test]
    fn network_value_without_space() -> anyhow::Result<()> {
        let mut msg = Messages::new(
            DataStorageTemp::new_box(),
            DHTConfig::default(NodeID::rnd()),
        );
        let fr = FloRealm::from_type(
            RealmID::rnd(),
            Condition::Pass.to_link(),
            Realm::new(
                "root".into(),
                RealmConfig {
                    max_space: 1000,
                    max_flo_size: 1000,
                },
            ),
        )?;
        msg.msg_dht_storage(DHTStorageIn::StoreFlo(fr.clone().into()));
        let big: Flo = FloTesting::new(fr.realm_id(), &"x".repeat(2000)).into();
        let fc = (big.clone(), vec![]);
        let got = msg.msg_dest(MessageDest::FloValue(fc.clone()));
        assert_eq!(vec![InternOut::Storage(DHTStorageOut::FloValue(fc))], got);
        assert!(msg.read_flo(&big.global_id()).is_none());
        Ok(())
    }

    /// A realm whose data is signed through Auth `x`, with `x`.
    fn realm_through_auth() -> anyhow::Result<(Flo, Flo)> {
        use crate::flo::auth::FloAuth;
        use danu_crypto::{
            access::ConditionLink, signer::SignerTrait, signer_ed25519::SignerEd25519,
        };

        let (k, a) = (SignerEd25519::new(), SignerEd25519::new());
        let v = |s: &danu_crypto::signer::Signer| Condition::Verifier(s.verifier());
        let config = RealmConfig {
            max_space: 100_000,
            max_flo_size: 10_000,
        };
        let realm = FloRealm::new("root", v(&k).to_link(), config)?;
        let (x, kx) = FloAuth::genesis(realm.realm_id());
        let x = x.set(v(&kx), v(&k).to_link(), v(&a).to_link(), None, &[&kx])?;
        let realm = realm.update_writer_signers(v(&k), ConditionLink::Auth(x.auth_id()), &[&k])?;
        let as_x = Condition::Auth(x.auth_id(), x.auth_version(), Box::new(v(&a)));
        let realm = realm.edit_data_signers(as_x, |r| r.set_service("s", FloID::rnd()), &[&a])?;
        Ok((realm.flo().clone(), x.flo().clone()))
    }

    fn node() -> Messages {
        Messages::new(
            DataStorageTemp::new_box(),
            DHTConfig::default(NodeID::rnd()),
        )
    }

    /// Delivers the neighbour messages between `a` and `b`, starting with `b`
    /// asking `a` for its realms, until there are no more.
    fn sync(a: &mut Messages, b: &mut Messages) {
        let mut queue = vec![(true, MessageNeighbour::RequestRealmIDs)];
        for _ in 0..20 {
            let mut next = vec![];
            for (to_a, msg) in queue.drain(..) {
                let (to, from) = if to_a { (&mut *a, &*b) } else { (&mut *b, &*a) };
                let origin = from.config.our_id;
                for out in to.msg_neighbour(origin, msg) {
                    if let InternOut::Routing(DHTRouterIn::MessageNeighbour(_, wrap)) = out {
                        if let Some(mn) = wrap.unwrap_yaml(MODULE_NAME) {
                            next.push((!to_a, mn));
                        }
                    }
                }
            }
            if next.is_empty() {
                return;
            }
            queue = next;
        }
    }

    /// BUG-2: a realm signed through an Auth is joined once the Auth arrives.
    #[test]
    fn realm_signed_through_auth() -> anyhow::Result<()> {
        let (realm, x) = realm_through_auth()?;
        let realm_gid = GlobalID::new(realm.realm_id(), realm.flo_id());

        let mut first = node();
        first.msg_dht_storage(DHTStorageIn::StoreFlo(realm.clone()));
        assert!(first.read_flo(&realm_gid).is_none(), "x is missing");
        first.msg_dht_storage(DHTStorageIn::StoreFlo(x.clone()));
        assert!(first.read_flo(&realm_gid).is_some());
        assert!(first.read_flo(&x.global_id()).is_some());

        let mut joining = node();
        sync(&mut first, &mut joining);
        let joined = joining.read_flo(&realm_gid).map(|(flo, _)| flo);
        assert_eq!(Some(realm), joined);
        assert!(joining.read_flo(&x.global_id()).is_some());
        Ok(())
    }

    /// Whether `out` forwards a Flo to the node closest to it.
    fn forwards(out: &[InternOut]) -> bool {
        out.iter()
            .any(|o| matches!(o, InternOut::Routing(DHTRouterIn::MessageClosest(..))))
    }

    /// BUG-3: a Flo signed through an unknown Auth is forwarded, but not one
    /// which can't verify anyway.
    #[test]
    fn forwards_flo_waiting_for_auth() -> anyhow::Result<()> {
        use crate::flo::{auth::FloAuth, flo::FloWrapper};
        use danu_crypto::{
            access::ConditionLink, signer::SignerTrait, signer_ed25519::SignerEd25519,
        };

        let mut node = node();
        let fr = FloRealm::from_type(
            RealmID::rnd(),
            Condition::Pass.to_link(),
            Realm::new(
                "root".into(),
                RealmConfig {
                    max_space: 100_000,
                    max_flo_size: 10_000,
                },
            ),
        )?;
        node.msg_dht_storage(DHTStorageIn::StoreFlo(fr.clone().into()));
        let rid = fr.realm_id();

        let a = SignerEd25519::new();
        let v = |s: &danu_crypto::signer::Signer| Condition::Verifier(s.verifier());
        let (x, kx) = FloAuth::genesis(rid.clone());
        let x = x.set(v(&kx), v(&kx).to_link(), v(&a).to_link(), None, &[&kx])?;
        let target = FloWrapper::from_type_conds(
            rid.clone(),
            FloConfig::new(Cuckoo::None),
            ConditionLink::Fail,
            ConditionLink::Auth(x.auth_id()),
            "zero".to_string(),
        )?;
        let as_x = Condition::Auth(x.auth_id(), x.auth_version(), Box::new(v(&a)));
        let written = target.edit_data_signers(as_x, |d| *d = "one".into(), &[&a])?;

        let out = node.msg_dht_storage(DHTStorageIn::StoreFlo(written.flo().clone()));
        assert!(
            node.read_flo(&written.global_id()).is_none(),
            "x is missing"
        );
        assert!(forwards(&out), "waits for x");
        let out = node.msg_dht_storage(DHTStorageIn::StoreFlo(written.flo().clone()));
        assert!(
            !forwards(&out),
            "only once, so two nodes without x don't loop"
        );

        let mut tampered = written.flo().clone();
        if let crate::flo::flo::FloData::Written { data, .. } = &mut tampered.data {
            *data = "two".to_string().to_rmp_bytes();
        }
        node.msg_dht_storage(DHTStorageIn::StoreFlo(x.flo().clone()));
        let out = node.msg_dht_storage(DHTStorageIn::StoreFlo(tampered));
        assert!(!forwards(&out), "can't verify");
        Ok(())
    }

    /// Two Auths changed through each other, arriving one by one: the first
    /// waits until the second arrives.
    #[test]
    fn pending_auths() -> anyhow::Result<()> {
        use crate::flo::auth::FloAuth;
        use danu_crypto::{
            access::ConditionLink, signer::SignerTrait, signer_ed25519::SignerEd25519,
        };

        let mut msg = Messages::new(
            DataStorageTemp::new_box(),
            DHTConfig::default(NodeID::rnd()),
        );
        let fr = FloRealm::from_type(
            RealmID::rnd(),
            Condition::Pass.to_link(),
            Realm::new(
                "root".into(),
                RealmConfig {
                    max_space: 100_000,
                    max_flo_size: 10_000,
                },
            ),
        )?;
        msg.msg_dht_storage(DHTStorageIn::StoreFlo(fr.clone().into()));
        let rid = fr.realm_id();

        let (a, b, a2, b2) = (
            SignerEd25519::new(),
            SignerEd25519::new(),
            SignerEd25519::new(),
            SignerEd25519::new(),
        );
        let v = |s: &danu_crypto::signer::Signer| Condition::Verifier(s.verifier());
        let (x, kx) = FloAuth::genesis(rid.clone());
        let (y, ky) = FloAuth::genesis(rid.clone());
        let x = x.set(
            v(&kx),
            ConditionLink::Auth(y.auth_id()),
            v(&a).to_link(),
            None,
            &[&kx],
        )?;
        let y = y.set(
            v(&ky),
            ConditionLink::Auth(x.auth_id()),
            v(&b).to_link(),
            None,
            &[&ky],
        )?;
        let as_auth =
            |fa: &FloAuth, s| Condition::Auth(fa.auth_id(), fa.auth_version(), Box::new(v(s)));
        let x = x.set_open(as_auth(&y, &b), v(&a2).to_link(), &[&b])?;
        let y = y.set_open(as_auth(&x, &a2), v(&b2).to_link(), &[&a2])?;

        msg.msg_dht_storage(DHTStorageIn::StoreFlo(x.flo().clone()));
        assert!(msg.read_flo(&x.global_id()).is_none(), "Y is missing");
        msg.msg_dht_storage(DHTStorageIn::StoreFlo(y.flo().clone()));
        assert!(msg.read_flo(&y.global_id()).is_some());
        assert!(msg.read_flo(&x.global_id()).is_some());
        Ok(())
    }
}

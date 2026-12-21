use std::{cell::RefCell, collections::HashMap};

use danu_macro::VersionedSerde;
use itertools::Itertools;
use serde::{Deserialize, Serialize};

use danu_arch::{
    nodeids::{NodeID, U256},
    tasks::now,
};
use danu_crypto::{
    access::{AuthResolver, BadgeID, ConditionLink, FloAuthID},
    tofrombytes::ToFromBytes,
};
use thiserror::Error;

use crate::{
    dht_router::kademlia::KNode,
    flo::{
        auth::AuthData,
        crypto::BadgeCond,
        flo::{Flo, FloContent, FloID, FloRevision},
        realm::{FloRealm, RealmID},
    },
};

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct RealmConfig {
    /// 16 exa bytes should be enough for everybody
    pub max_space: u64,
    pub max_flo_size: u32,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct FloMeta {
    pub id: FloID,
    pub cuckoos: u32,
    pub version: FloRevision,
}

/// Which Flos a node wants to get from its neighbours.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
pub enum SyncFilter {
    /// The realm has free space: all Flos.
    All,
    /// The realm is full: only Flos scoring at least this much with the
    /// rule, plus the Flos which are never evicted.
    MinScore(EvictionRule, u64),
}

/// The hash of the `metas`, independent of their order.
pub fn metas_hash(metas: &[FloMeta]) -> U256 {
    let mut sorted = metas.to_vec();
    sorted.sort_by_key(|m| *m.id);
    U256::hash_data(&rmp_serde::to_vec(&sorted).expect("Serializing FloMetas"))
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct DHTConfig {
    #[serde(default = "NodeID::rnd")]
    pub our_id: NodeID,
    // Realms allowed in this instance. If the Vec is empty, all new realms are
    // allowed.
    pub realms: Vec<RealmID>,
    // Flos owned by this instance, which will not be removed.
    pub owned: Vec<FloID>,
    // How long the get_ methods will wait before returning a timeout.
    pub timeout: u64,
    // Decides which Flos are evicted first when a realm is full.
    #[serde(default)]
    pub eviction: EvictionRule,
}

/// Scores the Flos of a realm: the Flo with the lowest score is evicted
/// first. The same score decides which Flos a node asks its neighbours for.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum EvictionRule {
    /// The number of leading bits the requester's ID and the FloID share.
    #[default]
    Depth,
}

impl EvictionRule {
    /// A larger score means the Flo is more worth keeping for the node with
    /// ID `requester`.
    fn score(&self, requester: &NodeID, fs: &FloStorage, _now: i64) -> u64 {
        match self {
            EvictionRule::Depth => KNode::get_depth(requester, &fs.flo.flo_id()) as u64,
        }
    }
}

impl DHTConfig {
    pub fn default(our_id: NodeID) -> Self {
        Self {
            our_id,
            realms: vec![],
            owned: vec![],
            timeout: 1000,
            eviction: EvictionRule::Depth,
        }
    }
}

pub type FloCuckoo = (Flo, Vec<FloID>);

/// The current Flo configuration. Plain (not `VersionedSerde`): it evolves
/// alongside `Flo` itself, not independently — a future `Flo` version
/// (`FloV3`, ...) that needs a new config shape gets its own frozen
/// `FloConfigV2` living next to that historical `Flo` version, with the
/// upgrade handled by that version's `From<FloVN> for Flo` impl, the same way
/// `From<FloV1> for Flo` upgrades today's `FloConfigV1` (see `flo_v1.rs`).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct FloConfig {
    /// Linking a Flo to a foreign flo - how long and to whom it links.
    pub cuckoo: Cuckoo,
    /// How to calculate the ID
    pub calc_id: FloConfigID,
}

/// How the [FloID] of a Flo is calculated, see the documentation of
/// [crate::flo::flo].
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub enum FloConfigID {
    /// A fresh Flo: the nonce allows two Flos with the same genesis to have
    /// different IDs.
    Nonce(U256),
    /// A Flo converted from a FloV1, with the information needed to verify
    /// the V1 parts.
    V1 {
        nonce: U256,
        force_id: Option<U256>,
        admin_len: u32,
    },
}

impl FloConfig {
    /// A config with a random nonce.
    pub fn new(cuckoo: Cuckoo) -> Self {
        Self::nonce(cuckoo, U256::rnd())
    }

    /// A config with the given nonce.
    pub fn nonce(cuckoo: Cuckoo, nonce: U256) -> Self {
        Self {
            cuckoo,
            calc_id: FloConfigID::Nonce(nonce),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Default)]
pub enum Cuckoo {
    Duration(u32),
    Parent(FloID),
    #[default]
    None,
}

/// The DHTStorageCore structure holds a configuration and the storage
/// needed to persist over reloads of the node.
#[derive(VersionedSerde, Debug, Clone, PartialEq)]
pub struct RealmStorage {
    dht_config: DHTConfig,
    realm_config: RealmConfig,
    realm_id: RealmID,
    flos: HashMap<FloID, FloStorage>,
    distances: HashMap<usize, Vec<FloID>>,
    pub size: u64,
    /// How often this node saw each Flo being read, stored here or not.
    #[serde(default)]
    reads: HashMap<FloID, u32>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
struct FloStorage {
    flo: Flo,
    cuckoos: Vec<FloID>,
    time_create: i64,
    time_update: i64,
    time_read: i64,
    reads: i64,
}

#[derive(Error, Debug)]
pub enum CoreError {
    #[error("No Flo with a domain stored")]
    DomainMissing,
    #[error("Domain without history")]
    DomainNoHistory,
    #[error("Domain is not a root domain")]
    DomainNotRoot,
    #[error("This realm is not accepted")]
    RealmNotAccepted,
}

impl RealmStorage {
    pub fn new(dht_config: DHTConfig, realm: FloRealm) -> anyhow::Result<Self> {
        Self::new_with(dht_config, realm, &[])
    }

    /// Creates the storage of `realm`, which may be signed through the
    /// FloAuths in `candidates`. The candidates aren't stored.
    pub fn new_with(
        dht_config: DHTConfig,
        realm: FloRealm,
        candidates: &[Flo],
    ) -> anyhow::Result<Self> {
        let candidates = Self::of_realm(&realm.realm_id(), candidates);
        realm
            .flo()
            .verify_with(&StorageResolver::new(&HashMap::new(), &candidates))?;
        let realm_config = realm.cache().get_config();
        let realm_id = realm.flo().realm_id();
        let mut s = Self {
            dht_config,
            realm_config,
            realm_id,
            flos: HashMap::new(),
            distances: HashMap::new(),
            size: 0,
            reads: HashMap::new(),
        };
        s.put(realm.flo().clone());
        Ok(s)
    }

    /// The Auths `flo` is signed through which neither this storage nor
    /// `candidates` provide. Only the first missing one of each signature is
    /// found, so this is called again once they arrived.
    pub fn missing_auths(stored: Option<&Self>, flo: &Flo, candidates: &[Flo]) -> Vec<FloID> {
        let empty = HashMap::new();
        let candidates = Self::of_realm(&flo.realm_id(), candidates);
        let stored = stored.map_or(&empty, |s| &s.flos);
        let recorder = MissingAuths {
            inner: &StorageResolver::new(stored, &candidates),
            missing: RefCell::new(vec![]),
        };
        let _ = flo.verify_with(&recorder);
        recorder.missing.into_inner().into_iter().unique().collect()
    }

    fn of_realm(realm: &RealmID, flos: &[Flo]) -> Vec<Flo> {
        flos.iter()
            .filter(|flo| &flo.realm_id() == realm)
            .cloned()
            .collect()
    }

    pub fn flo_distribution(&self) -> Vec<usize> {
        self.distances
            .iter()
            .sorted_by_key(|(k, _)| **k)
            .map(|(_, v)| v.len())
            .collect::<Vec<_>>()
    }

    pub fn flo_count(&self) -> usize {
        self.flos.len()
    }

    pub fn realm_config(&self) -> &RealmConfig {
        &self.realm_config
    }

    pub fn get_flo_cuckoo(&self, id: &FloID) -> Option<FloCuckoo> {
        self.flos
            .get(id)
            .map(|fs| (fs.flo.clone(), fs.cuckoos.clone()))
    }

    pub fn get_all_flo_cuckoos(&self) -> Vec<FloCuckoo> {
        self.flos
            .iter()
            .map(|f| (f.1.flo.clone(), f.1.cuckoos.clone()))
            .collect::<Vec<_>>()
    }

    pub fn get_cuckoo_ids(&self, key: &FloID) -> Option<Vec<FloID>> {
        self.flos.get(key).map(|fs| fs.cuckoos.to_vec())
    }

    pub fn get_flo_metas(&self) -> Vec<FloMeta> {
        self.flos
            .values()
            .map(|df| FloMeta {
                id: df.flo.flo_id(),
                version: df.version(),
                cuckoos: df.cuckoos.len() as u32,
            })
            .collect()
    }

    /// The `FloMeta`s of the Flos passing `filter` for the node `requester`,
    /// sorted by FloID.
    pub fn get_flo_metas_filtered(&self, requester: &NodeID, filter: &SyncFilter) -> Vec<FloMeta> {
        let now = now();
        self.flos
            .iter()
            .filter(|(id, fs)| match filter {
                SyncFilter::All => true,
                SyncFilter::MinScore(rule, min) => {
                    !self.evictable(id) || rule.score(requester, fs, now) >= *min
                }
            })
            .map(|(_, fs)| FloMeta {
                id: fs.flo.flo_id(),
                version: fs.version(),
                cuckoos: fs.cuckoos.len() as u32,
            })
            .sorted_by_key(|m| *m.id)
            .collect()
    }

    /// The hash of the `FloMeta`s passing `filter` for the node `requester`.
    pub fn flo_hash(&self, requester: &NodeID, filter: &SyncFilter) -> U256 {
        metas_hash(&self.get_flo_metas_filtered(requester, filter))
    }

    /// Which Flos this node wants from its neighbours: all of them while the
    /// average Flo still fits, else only those scoring more than the
    /// lowest-scoring evictable Flo stored. A Flo scoring as low as that one
    /// can't be stored, as only Flos scoring less are evicted for it.
    pub fn sync_filter(&self) -> SyncFilter {
        let count = self.flos.len().max(1) as u64;
        if self.size + self.size / count <= self.realm_config.max_space {
            return SyncFilter::All;
        }
        self.flos
            .iter()
            .filter(|(id, _)| self.evictable(id))
            .map(|(_, fs)| self.score(fs))
            .min()
            .map_or(SyncFilter::All, |min| {
                SyncFilter::MinScore(self.dht_config.eviction, min + 1)
            })
    }

    pub fn store_cuckoo_ids(&mut self, parent: &FloID, cuckoos: Vec<FloID>) {
        for cuckoo in cuckoos {
            self.store_cuckoo_id(parent, cuckoo);
        }
    }
    pub fn store_cuckoo_id(&mut self, parent: &FloID, cuckoo: FloID) {
        if let Some(fs) = self.flos.get_mut(parent) {
            if !fs.cuckoos.contains(&cuckoo) {
                self.size -= fs.size() as u64;
                fs.cuckoos.push(cuckoo);
                self.size += fs.size() as u64;
            }
        }
    }

    /// TODO: decide which IDs need to be stored.
    pub fn sync_available(&self, available: &[FloMeta]) -> Option<Vec<FloID>> {
        let a: Vec<_> = available
            .iter()
            // This is actually correct, but perhaps not readable enough...
            .filter(|&remote| {
                self.flos.get(&remote.id).map(|local| {
                    local.flo.version() >= remote.version
                        && local.cuckoos.len() as u32 >= remote.cuckoos
                }) != Some(true)
            })
            .map(|remote| remote.id.clone())
            .collect();
        (!a.is_empty()).then_some(a)
    }

    /// Returns true if a Flo with the same ID and at least this version is
    /// stored.
    pub fn has_flo(&self, flo: &Flo) -> bool {
        self.flos
            .get(&flo.flo_id())
            .is_some_and(|fs| fs.flo.version() >= flo.version())
    }

    /// Returns true if the stored Flo with this ID wins against `flo`: it has
    /// a higher version, or the same version and a hash which isn't higher.
    /// Such a Flo is never stored, whether it verifies or not.
    pub fn is_outdated(&self, flo: &Flo) -> bool {
        self.flos.get(&flo.flo_id()).is_some_and(|fs| {
            match fs.flo.version().cmp(&flo.version()) {
                std::cmp::Ordering::Greater => true,
                std::cmp::Ordering::Equal => fs.flo.hash() <= flo.hash(),
                std::cmp::Ordering::Less => false,
            }
        })
    }

    /// Stores `flo` if it verifies, see [RealmStorage::upsert_flo_with].
    pub fn upsert_flo(&mut self, flo: Flo) -> bool {
        self.upsert_flo_with(flo, &[])
    }

    /// Returns true if `flo` verifies against the stored Auths and the
    /// `candidates`, which are FloAuths not stored yet. The signatures a
    /// replaced Flo didn't have must also be valid for the latest stored
    /// version of each Auth, so removed members can't sign anymore.
    pub fn accepts(&self, flo: &Flo, candidates: &[Flo]) -> bool {
        let mut all = candidates.to_vec();
        all.push(flo.clone());
        let resolver = StorageResolver::new(&self.flos, &all);
        match self.flos.get(&flo.flo_id()) {
            Some(old) => {
                let latest = LatestAuths {
                    inner: &resolver,
                    stored: &self.flos,
                };
                flo.replaces(&old.flo) && flo.verify_replacing(&old.flo, &resolver, &latest).is_ok()
            }
            None => flo.verify_with(&resolver).is_ok(),
        }
    }

    /// Stores `flo` if it verifies, using the FloAuths in `candidates` which
    /// are not stored yet. Returns true if this version of the Flo is stored
    /// afterwards: it was new, or replaced an older version, and fit.
    pub fn upsert_flo_with(&mut self, flo: Flo, candidates: &[Flo]) -> bool {
        self.store(flo, candidates, false)
    }

    /// Stores `flo` like [Self::upsert_flo_with], but evicts the lowest
    /// scoring Flos until it fits, even if they score higher. The nodes
    /// closest to a Flo use it, so a Flo scoring low everywhere isn't lost.
    /// Returns false if the unevictable Flos leave no room for it.
    pub fn force_flo(&mut self, flo: Flo, candidates: &[Flo]) -> bool {
        self.store(flo, candidates, true)
    }

    fn store(&mut self, flo: Flo, candidates: &[Flo], force: bool) -> bool {
        // TODO: think how to better calculate this - flo.size() * 3 is the approximate size as a json.
        if flo.size() as u64 * 3 > self.realm_config.max_space {
            log::warn!(
                "Cannot store flo of size {} > max_space({}) / 3",
                flo.size(),
                self.realm_config.max_space
            );
            return false;
        }

        // A sync offers the Flos a neighbour has, also those stored here.
        if self.is_outdated(&flo) {
            return false;
        }
        if !self.accepts(&flo, candidates) {
            log::warn!("Not storing flo {} which doesn't verify", flo.flo_id());
            return false;
        }

        let flo_id = flo.flo_id();
        if let Some(pid) = flo.flo_config().cuckoo_parent() {
            self.store_cuckoo_id(pid, flo_id.clone())
        }

        let version = flo.version();
        if self.flos.contains_key(&flo.flo_id()) {
            self.put(flo);
        } else {
            let flo_size = FloStorage::from(flo.clone()).size() as u64;
            if force || self.size + flo_size <= self.realm_config.max_space {
                self.put(flo);
            } else {
                // What [Self::remove_lowest_score_except] can free.
                let score = self.score(&flo.clone().into());
                if flo_size <= self.size_below_score(score) {
                    self.put(flo);
                }
            }
        }

        while self.size > self.realm_config.max_space {
            if !self.remove_lowest_score_except(force.then_some(&flo_id)) {
                break;
            }
        }
        if force && self.size > self.realm_config.max_space {
            self.remove_entry(&flo_id);
        }
        let size_verify: usize = self.flos.iter().map(|f| f.1.size()).sum();
        if size_verify as u64 > self.realm_config.max_space {
            log::warn!(
                "Size not respected: {}, {} > {}",
                self.size,
                size_verify,
                self.realm_config.max_space
            );
        }
        self.flos
            .get(&flo_id)
            .is_some_and(|fs| fs.flo.version() == version)
    }

    /// The score of `fs` for this node.
    fn score(&self, fs: &FloStorage) -> u64 {
        self.score_id(&fs.flo.flo_id())
    }

    /// The score of the Flo `id` for this node: its depth plus a bonus for
    /// its reads, so a Flo read 2^k times counts as if it shared k more bits
    /// with this node's ID.
    pub(super) fn score_id(&self, id: &FloID) -> u64 {
        let depth = match self.dht_config.eviction {
            EvictionRule::Depth => KNode::get_depth(&self.dht_config.our_id, id) as u64,
        };
        depth + (1 + self.reads(id)).ilog2() as u64
    }

    /// When a read count reaches this value, all counts of the realm are
    /// halved.
    pub const MAX_COUNT: u32 = 1024;
    /// The maximum number of read counts kept per realm.
    pub const MAX_READS: usize = 10_000;

    /// Counts a read of the Flo `id`. Counts don't decay with time, they only
    /// shrink relative to the other Flos being read.
    pub fn count_read(&mut self, id: &FloID) {
        if !self.reads.contains_key(id) && self.reads.len() >= Self::MAX_READS {
            if let Some(lowest) = self
                .reads
                .iter()
                .min_by_key(|(_, count)| **count)
                .map(|(id, _)| id.clone())
            {
                self.reads.remove(&lowest);
            }
        }
        let count = self.reads.entry(id.clone()).or_insert(0);
        *count += 1;
        if *count >= Self::MAX_COUNT {
            self.reads.values_mut().for_each(|c| *c /= 2);
            self.reads.retain(|_, c| *c > 0);
        }
    }

    /// How often this node saw the Flo `id` being read.
    pub fn reads(&self, id: &FloID) -> u32 {
        self.reads.get(id).cloned().unwrap_or(0)
    }

    /// Whether the Flo `id` would be stored if it arrived now.
    pub fn would_keep(&self, id: &FloID) -> bool {
        match self.sync_filter() {
            SyncFilter::All => true,
            SyncFilter::MinScore(_, min) => self.score_id(id) >= min,
        }
    }

    /// The total size of the evictable Flos scoring less than `score`.
    fn size_below_score(&self, score: u64) -> u64 {
        self.flos
            .iter()
            .filter(|(id, fs)| self.evictable(id) && self.score(fs) < score)
            .map(|(_, fs)| fs.size() as u64)
            .sum()
    }

    fn put(&mut self, flo: Flo) {
        let id = flo.flo_id();
        self.remove_entry(&id);
        let depth = KNode::get_depth(&self.dht_config.our_id, &id);
        // log::info!(
        //     "{} Storing id({id}) / version({}) / flo_type({}) at depth {depth}",
        //     self.dht_config.our_id,
        //     flo.version(),
        //     flo.flo_type()
        // );
        self.distances.entry(depth).or_default().push(id.clone());
        let df: FloStorage = flo.into();
        self.size += df.size() as u64;
        self.flos.insert(id, df);
    }

    fn remove_entry(&mut self, id: &FloID) {
        if let Some(df) = self.flos.remove(id) {
            let distance = KNode::get_depth(&self.dht_config.our_id, id);
            self.distances
                .entry(distance)
                .and_modify(|v| v.retain(|i| i != id));
            self.size -= df.size() as u64;
        }
    }

    /// FloAuths and the realm are never evicted, as other Flos depend on
    /// them.
    fn evictable(&self, id: &FloID) -> bool {
        **id != *self.realm_id
            && self
                .flos
                .get(id)
                .is_some_and(|fs| fs.flo.flo_type() != AuthData::FLO_TYPE)
    }

    /// Removes the evictable Flo with the lowest score, except `keep`.
    /// Returns false if there is none.
    fn remove_lowest_score_except(&mut self, keep: Option<&FloID>) -> bool {
        let lowest = self
            .flos
            .iter()
            .filter(|(id, _)| self.evictable(id) && Some(*id) != keep)
            .min_by_key(|(_, fs)| self.score(fs))
            .map(|(id, _)| id.clone());
        match lowest {
            Some(id) => {
                self.remove_entry(&id);
                true
            }
            None => false,
        }
    }
}

/// Resolves Auths from the stored Flos, which are already verified, and from
/// candidate FloAuths not stored yet. A candidate's admin chain is verified on
/// demand, only up to the entry committing the requested version, so Auths
/// governing each other can be verified together.
struct StorageResolver<'a> {
    stored: &'a HashMap<FloID, FloStorage>,
    candidates: HashMap<FloID, &'a Flo>,
    /// The admin entries of a candidate already verified.
    verified: RefCell<HashMap<FloID, u32>>,
    /// The admin entries of a candidate being verified, to stop cycles.
    active: RefCell<HashMap<FloID, u32>>,
}

impl<'a> StorageResolver<'a> {
    /// Only candidates extending the stored FloAuth, if any, are used.
    fn new(stored: &'a HashMap<FloID, FloStorage>, candidates: &'a [Flo]) -> Self {
        Self {
            stored,
            candidates: candidates
                .iter()
                .filter(|flo| flo.flo_type() == AuthData::FLO_TYPE && flo.verify_auth().is_ok())
                .filter(|flo| {
                    stored.get(&flo.flo_id()).is_none_or(|fs| {
                        flo.admin_genesis == fs.flo.admin_genesis
                            && flo.admin_updates.starts_with(&fs.flo.admin_updates)
                    })
                })
                .map(|flo| (flo.flo_id(), flo))
                .collect(),
            verified: RefCell::new(HashMap::new()),
            active: RefCell::new(HashMap::new()),
        }
    }

    fn candidate_cond(&self, id: &FloID, version: u32) -> Option<ConditionLink> {
        let flo = self.candidates.get(id)?;
        let upto = flo.auth_admin_version(version)?;
        if self.verified.borrow().get(id).is_some_and(|&v| v >= upto) {
            return flo.auth_cond(version);
        }
        if self.active.borrow().get(id).is_some_and(|&m| upto >= m) {
            return None;
        }
        let previous = self.active.borrow_mut().insert(id.clone(), upto);
        let ok = flo.check_admin_entries(upto, self).is_ok();
        match previous {
            Some(m) => self.active.borrow_mut().insert(id.clone(), m),
            None => self.active.borrow_mut().remove(id),
        };
        if !ok {
            return None;
        }
        let mut verified = self.verified.borrow_mut();
        let entry = verified.entry(id.clone()).or_insert(0);
        *entry = (*entry).max(upto);
        flo.auth_cond(version)
    }
}

/// Records the Auths `inner` doesn't know.
struct MissingAuths<'a> {
    inner: &'a dyn AuthResolver,
    missing: RefCell<Vec<FloID>>,
}

impl AuthResolver for MissingAuths<'_> {
    fn auth_cond(&self, id: &FloAuthID, version: u32) -> Option<ConditionLink> {
        let cond = self.inner.auth_cond(id, version);
        if cond.is_none() {
            self.missing.borrow_mut().push((**id).into());
        }
        cond
    }

    fn badge_cond(&self, id: &BadgeID, version: u32) -> Option<ConditionLink> {
        self.inner.badge_cond(id, version)
    }
}

/// Evaluates a signature as if it used the latest stored version of each
/// Auth: its signers must still be members.
struct LatestAuths<'a> {
    inner: &'a StorageResolver<'a>,
    stored: &'a HashMap<FloID, FloStorage>,
}

impl AuthResolver for LatestAuths<'_> {
    fn auth_cond(&self, id: &FloAuthID, version: u32) -> Option<ConditionLink> {
        let latest = self
            .stored
            .get(&(**id).into())
            .filter(|fs| fs.flo.flo_type() == AuthData::FLO_TYPE)
            .map(|fs| fs.flo.writer().version);
        self.inner
            .auth_cond(id, latest.map_or(version, |l| l.max(version)))
    }

    fn badge_cond(&self, id: &BadgeID, version: u32) -> Option<ConditionLink> {
        self.inner.badge_cond(id, version)
    }
}

impl AuthResolver for StorageResolver<'_> {
    fn auth_cond(&self, id: &FloAuthID, version: u32) -> Option<ConditionLink> {
        let id: FloID = (**id).into();
        self.stored
            .get(&id)
            .and_then(|fs| fs.flo.auth_cond(version))
            .or_else(|| self.candidate_cond(&id, version))
    }

    /// A legacy Badge is only known at its current data version.
    fn badge_cond(&self, id: &BadgeID, version: u32) -> Option<ConditionLink> {
        let fs = self.stored.get(&(**id).into())?;
        (BadgeCond::accepts_flo_type(&fs.flo.flo_type()) && fs.flo.data_version() == version)
            .then(|| BadgeCond::from_flo(&fs.flo).ok())
            .flatten()
            .map(|b| b.cond().clone())
    }
}

impl From<Flo> for FloStorage {
    fn from(flo: Flo) -> Self {
        Self {
            flo,
            cuckoos: vec![],
            time_create: now(),
            time_update: 0,
            time_read: 0,
            reads: 0,
        }
    }
}

impl FloStorage {
    fn version(&self) -> FloRevision {
        self.flo.version()
    }
}

impl DHTConfig {
    pub fn accepts_realm(&self, id: &RealmID) -> bool {
        self.realms.is_empty() || self.realms.contains(id)
    }
}

impl FloConfig {
    pub fn allows_cuckoo(&self, age: u32) -> bool {
        match self.cuckoo {
            Cuckoo::Duration(t) => age < t,
            _ => false,
        }
    }

    pub fn is_cuckoo_of(&self, parent: &FloID) -> bool {
        match &self.cuckoo {
            Cuckoo::Parent(flo_id) => flo_id == parent,
            _ => false,
        }
    }

    pub fn cuckoo_parent(&self) -> Option<&FloID> {
        match &self.cuckoo {
            Cuckoo::Parent(flo_id) => Some(flo_id),
            _ => None,
        }
    }
}

/// Here you must write the necessary unit-tests to make sure that your core algorithms
/// work the way you want them to.
#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use danu_arch::start_logging_filter_level;
    use danu_crypto::{
        access::{Condition, ConditionLink},
        signer::SignerTrait,
        signer_ed25519::SignerEd25519,
    };

    use crate::flo::blob::{Blob, BlobPath, FloBlob};

    use super::*;

    #[test]
    fn test_cuckoo() -> anyhow::Result<()> {
        let root = U256::from_str("00").unwrap();
        let fr = FloRealm::new(
            "root",
            Condition::Fail.to_link(),
            RealmConfig {
                max_space: 1000000,
                max_flo_size: 1000,
            },
        )?;
        let rid = fr.realm_id();
        let mut storage = RealmStorage::new(DHTConfig::default(root), fr.clone())?;

        let data = &("".to_string());
        let fp = Flo::from_content(
            rid.clone(),
            FloConfig::new(Cuckoo::None),
            ConditionLink::Fail,
            ConditionLink::Fail,
            data,
        );
        let fp_cuckoo = Flo::from_content(
            rid.clone(),
            FloConfig::new(Cuckoo::Parent(fp.flo_id())),
            ConditionLink::Fail,
            ConditionLink::Fail,
            data,
        );
        storage.put(fp.clone());
        storage.put(fp_cuckoo);
        assert!(storage.get_cuckoo_ids(&fp.flo_id()).is_some());

        Ok(())
    }

    fn get_flo_depth(root: &NodeID, rid: &RealmID, depth: usize) -> Flo {
        loop {
            let flo = Flo::from_content(
                rid.clone(),
                FloConfig::new(Cuckoo::None),
                ConditionLink::Fail,
                ConditionLink::Fail,
                &U256::zero(),
            );
            let nd = KNode::get_depth(root, &flo.flo_id());
            if nd == depth {
                return flo;
            }
        }
    }

    fn get_realm_depth(root: &NodeID, depth: usize) -> FloRealm {
        loop {
            let fr = FloRealm::new(
                "root",
                Condition::Fail.to_link(),
                RealmConfig {
                    max_space: 1000,
                    max_flo_size: 1000,
                },
            )
            .unwrap();
            let nd = KNode::get_depth(root, &fr.flo_id());
            if nd == depth {
                return fr;
            }
        }
    }

    #[test]
    fn dht_config_without_eviction_loads() -> anyhow::Result<()> {
        let yaml = "our_id: 0000000000000000000000000000000000000000000000000000000000000000\nrealms: []\nowned: []\ntimeout: 1000\n";
        let c: DHTConfig = serde_yaml::from_str(yaml)?;
        assert_eq!(EvictionRule::Depth, c.eviction);
        Ok(())
    }

    #[test]
    fn depth_rule_scores_shared_bits() -> anyhow::Result<()> {
        let root = U256::from_str("00")?;
        let rid = get_realm_depth(&root, 0).realm_id();
        for depth in 1..=3 {
            let fs: FloStorage = get_flo_depth(&root, &rid, depth).into();
            assert_eq!(depth as u64, EvictionRule::Depth.score(&root, &fs, now()));
        }
        Ok(())
    }

    /// A storage for root `00` with Flos at depths 1, 2 and 3.
    fn storage_depths() -> anyhow::Result<(RealmStorage, NodeID)> {
        let root = U256::from_str("00")?;
        let realm = get_realm_depth(&root, 0);
        let rid = realm.realm_id();
        let mut storage = RealmStorage::new(DHTConfig::default(root), realm)?;
        for depth in 1..=3 {
            storage.put(get_flo_depth(&root, &rid, depth));
        }
        Ok((storage, root))
    }

    #[test]
    fn metas_hash_ignores_order() -> anyhow::Result<()> {
        let (storage, _) = storage_depths()?;
        let mut metas = storage.get_flo_metas();
        let hash = metas_hash(&metas);
        metas.reverse();
        assert_eq!(hash, metas_hash(&metas));
        metas[0].cuckoos += 1;
        assert_ne!(hash, metas_hash(&metas));
        Ok(())
    }

    #[test]
    fn filter_all_lists_everything() -> anyhow::Result<()> {
        let (storage, _) = storage_depths()?;
        let metas = storage.get_flo_metas_filtered(&NodeID::rnd(), &SyncFilter::All);
        assert_eq!(storage.flo_count(), metas.len());
        Ok(())
    }

    #[test]
    fn filter_min_score_keeps_close_and_unevictable() -> anyhow::Result<()> {
        let (storage, root) = storage_depths()?;
        let filter = SyncFilter::MinScore(EvictionRule::Depth, 2);
        let metas = storage.get_flo_metas_filtered(&root, &filter);
        let depths = metas
            .iter()
            .map(|m| KNode::get_depth(&root, &m.id))
            .sorted()
            .collect::<Vec<_>>();
        assert_eq!(vec![0, 2, 3], depths);
        assert_eq!(metas_hash(&metas), storage.flo_hash(&root, &filter));
        Ok(())
    }

    #[test]
    fn sync_filter_all_until_full() -> anyhow::Result<()> {
        let (mut storage, _) = storage_depths()?;
        storage.realm_config.max_space = 1_000_000;
        assert_eq!(SyncFilter::All, storage.sync_filter());
        let avg = storage.size / storage.flo_count() as u64;
        storage.realm_config.max_space = storage.size + avg / 2;
        assert_eq!(
            SyncFilter::MinScore(EvictionRule::Depth, 2),
            storage.sync_filter()
        );
        Ok(())
    }

    /// A full realm can't store a Flo scoring as low as its lowest
    /// evictable Flo, so it must not ask its neighbours for it.
    #[test]
    fn full_filter_excludes_boundary_score() -> anyhow::Result<()> {
        let (mut storage, root) = storage_depths()?;
        let avg = storage.size / storage.flo_count() as u64;
        storage.realm_config.max_space = storage.size + avg / 2;
        let filter = storage.sync_filter();

        let rid = storage.realm_id.clone();
        let boundary = get_flo_depth(&root, &rid, 1);
        assert_eq!(0, storage.size_below_score(1));
        let mut neighbour = storage.clone();
        neighbour.put(boundary.clone());
        let offered = neighbour.get_flo_metas_filtered(&root, &filter);
        assert!(!offered.iter().any(|m| m.id == boundary.flo_id()));
        Ok(())
    }

    /// Like [get_flo_depth], but the Flo verifies.
    fn get_pass_flo_depth(root: &NodeID, rid: &RealmID, depth: usize) -> Flo {
        loop {
            let flo = Flo::from_content(
                rid.clone(),
                FloConfig::new(Cuckoo::None),
                ConditionLink::Pass,
                ConditionLink::Pass,
                &U256::rnd(),
            );
            if KNode::get_depth(root, &flo.flo_id()) == depth {
                return flo;
            }
        }
    }

    fn read_n(storage: &mut RealmStorage, id: &FloID, n: u32) {
        for _ in 0..n {
            storage.count_read(id);
        }
    }

    #[test]
    fn reads_raise_score() -> anyhow::Result<()> {
        let (mut storage, root) = storage_depths()?;
        let rid = storage.realm_id.clone();
        let flo = get_flo_depth(&root, &rid, 2);
        storage.put(flo.clone());
        let id = flo.flo_id();
        let mut scores = vec![storage.score_id(&id)];
        for n in [1, 2, 4] {
            read_n(&mut storage, &id, n);
            scores.push(storage.score_id(&id));
        }
        assert_eq!(vec![2, 3, 4, 5], scores);
        Ok(())
    }

    #[test]
    fn popular_far_flo_survives() -> anyhow::Result<()> {
        let root = U256::from_str("00")?;
        let realm = get_realm_depth(&root, 0);
        let rid = realm.realm_id();
        let mut storage = RealmStorage::new(DHTConfig::default(root), realm)?;
        storage.realm_config.max_space = 1_000_000;
        let far = get_pass_flo_depth(&root, &rid, 0);
        let near = get_pass_flo_depth(&root, &rid, 1);
        assert!(storage.upsert_flo(far.clone()));
        assert!(storage.upsert_flo(near.clone()));
        read_n(&mut storage, &far.flo_id(), 8);
        let flo_size = FloStorage::from(near.clone()).size() as u64;
        storage.realm_config.max_space = storage.size + flo_size / 2;

        let new = get_pass_flo_depth(&root, &rid, 2);
        storage.upsert_flo(new.clone());
        assert!(storage.flos.contains_key(&new.flo_id()));
        assert!(storage.flos.contains_key(&far.flo_id()));
        assert!(!storage.flos.contains_key(&near.flo_id()));
        Ok(())
    }

    #[test]
    fn rejected_flo_is_reported() -> anyhow::Result<()> {
        let root = U256::from_str("00")?;
        let realm = get_realm_depth(&root, 0);
        let rid = realm.realm_id();
        let mut storage = RealmStorage::new(DHTConfig::default(root), realm)?;
        storage.realm_config.max_space = 1_000_000;
        for _ in 0..4 {
            assert!(storage.upsert_flo(get_pass_flo_depth(&root, &rid, 3)));
        }
        storage.realm_config.max_space = storage.size;

        let far = get_pass_flo_depth(&root, &rid, 0);
        assert!(far.size() as u64 * 3 <= storage.realm_config.max_space);
        assert!(!storage.upsert_flo(far.clone()));
        assert!(!storage.flos.contains_key(&far.flo_id()));
        Ok(())
    }

    #[test]
    fn forced_flo_evicts_higher_scores() -> anyhow::Result<()> {
        let root = U256::from_str("00")?;
        let realm = get_realm_depth(&root, 0);
        let rid = realm.realm_id();
        let mut storage = RealmStorage::new(DHTConfig::default(root), realm)?;
        storage.realm_config.max_space = 1_000_000;
        for _ in 0..4 {
            assert!(storage.upsert_flo(get_pass_flo_depth(&root, &rid, 3)));
        }
        let (count, max) = (storage.flo_count(), storage.size);
        storage.realm_config.max_space = max;

        let far = get_pass_flo_depth(&root, &rid, 0);
        assert!(storage.force_flo(far.clone(), &[]));
        assert!(storage.flos.contains_key(&far.flo_id()));
        assert_eq!(count, storage.flo_count());
        assert!(storage.size <= max);
        Ok(())
    }

    #[test]
    fn forced_flo_needs_room_besides_unevictable() -> anyhow::Result<()> {
        let root = U256::from_str("00")?;
        // The realm is never evicted: a long name takes most of the space.
        let realm = FloRealm::new(
            &"r".repeat(2000),
            Condition::Fail.to_link(),
            RealmConfig {
                max_space: 1_000_000,
                max_flo_size: 1000,
            },
        )?;
        let rid = realm.realm_id();
        let mut storage = RealmStorage::new(DHTConfig::default(root), realm)?;
        let far = get_pass_flo_depth(&root, &rid, 0);
        storage.realm_config.max_space = storage.size + far.size() as u64 / 2;
        assert!(far.size() as u64 * 3 <= storage.realm_config.max_space);
        assert!(!storage.force_flo(far.clone(), &[]));
        assert!(!storage.flos.contains_key(&far.flo_id()));
        assert!(storage.size <= storage.realm_config.max_space);
        Ok(())
    }

    #[test]
    fn counts_halve_at_max() -> anyhow::Result<()> {
        let (mut storage, _) = storage_depths()?;
        let (a, b) = (FloID::rnd(), FloID::rnd());
        read_n(&mut storage, &a, 1023);
        read_n(&mut storage, &b, 11);
        assert_eq!(1023, storage.reads(&a));
        storage.count_read(&a);
        assert_eq!(512, storage.reads(&a));
        assert_eq!(5, storage.reads(&b));
        Ok(())
    }

    #[test]
    fn reads_bounded() -> anyhow::Result<()> {
        let (mut storage, _) = storage_depths()?;
        let kept = FloID::rnd();
        read_n(&mut storage, &kept, 2);
        for _ in 0..RealmStorage::MAX_READS {
            storage.count_read(&FloID::rnd());
        }
        assert_eq!(RealmStorage::MAX_READS, storage.reads.len());
        assert_eq!(2, storage.reads(&kept));
        Ok(())
    }

    #[test]
    fn reads_persist() -> anyhow::Result<()> {
        let (mut storage, _) = storage_depths()?;
        let id = FloID::rnd();
        read_n(&mut storage, &id, 3);
        let back: RealmStorage = serde_yaml::from_str(&serde_yaml::to_string(&storage)?)?;
        assert_eq!(3, back.reads(&id));
        assert_eq!(storage, back);

        // Data stored before the read counts existed.
        storage.reads.clear();
        let yaml = serde_yaml::to_string(&storage)?;
        let indent = yaml
            .lines()
            .find_map(|l| l.find("realm_id:"))
            .expect("realm_id field");
        let old = yaml
            .lines()
            .filter(|l| !(l.find("reads:") == Some(indent) && l[..indent].trim().is_empty()))
            .join("\n");
        assert_ne!(yaml.lines().count(), old.lines().count());
        let back: RealmStorage = serde_yaml::from_str(&old)?;
        assert_eq!(storage, back);
        Ok(())
    }

    #[test]
    fn would_keep_follows_filter() -> anyhow::Result<()> {
        let (mut storage, root) = storage_depths()?;
        let rid = storage.realm_id.clone();
        let id = get_flo_depth(&root, &rid, 1).flo_id();
        storage.realm_config.max_space = 1_000_000;
        assert!(storage.would_keep(&id));
        let avg = storage.size / storage.flo_count() as u64;
        storage.realm_config.max_space = storage.size + avg / 2;
        assert_eq!(
            SyncFilter::MinScore(EvictionRule::Depth, 2),
            storage.sync_filter()
        );
        assert!(!storage.would_keep(&id));
        storage.count_read(&id);
        assert!(storage.would_keep(&id));
        Ok(())
    }

    #[test]
    fn test_furthest() -> anyhow::Result<()> {
        start_logging_filter_level(vec![], log::LevelFilter::Debug);
        let root = U256::from_str("00")?;
        let realm = get_realm_depth(&root, 0);
        let rid = realm.realm_id();
        let mut storage = RealmStorage::new(DHTConfig::default(root), realm.clone())?;
        assert_eq!(1, storage.distances.len());
        log::info!(
            "{} / {} / {:?}",
            realm.flo_id(),
            storage.realm_id,
            storage.distances
        );
        assert_eq!(1, storage.distances[&0].len());

        let _flos1: Vec<Flo> = (1..=3)
            .map(|i| get_flo_depth(&root, &rid, i))
            .inspect(|flo| storage.put(flo.clone()))
            .collect();

        // The FloRealm is stored at distance 0.
        // This is the worst case, as the FloRealm would be evicted as the farthest Flo,
        // if the logic in remove_furthest is wrong.
        assert_eq!(4, storage.distances.len());
        assert_eq!(4, storage.flos.len());
        let size = storage.size;

        let _flos2: Vec<Flo> = (1..=3)
            .map(|i| get_flo_depth(&root, &rid, i))
            .inspect(|flo| storage.put(flo.clone()))
            .collect();

        assert_eq!(4, storage.distances.len());
        assert_eq!(2, storage.distances.get(&1).unwrap().len());
        assert_eq!(2, storage.distances.get(&2).unwrap().len());
        assert_eq!(2, storage.distances.get(&3).unwrap().len());
        assert_eq!(7, storage.flos.len());
        assert!(storage.size > size);
        let size = storage.size;

        storage.remove_lowest_score_except(None);
        assert_eq!(4, storage.distances.len());
        assert_eq!(1, storage.distances.get(&1).unwrap().len());
        assert_eq!(2, storage.distances.get(&2).unwrap().len());
        assert_eq!(2, storage.distances.get(&3).unwrap().len());
        assert_eq!(6, storage.flos.len());
        assert!(storage.size < size);
        let size = storage.size;

        storage.remove_lowest_score_except(None);
        assert_eq!(4, storage.distances.len());
        assert_eq!(0, storage.distances.get(&1).unwrap().len());
        assert_eq!(2, storage.distances.get(&2).unwrap().len());
        assert_eq!(2, storage.distances.get(&3).unwrap().len());
        assert_eq!(5, storage.flos.len());
        assert!(storage.size < size);
        let size = storage.size;

        storage.remove_lowest_score_except(None);
        assert_eq!(4, storage.distances.len());
        assert_eq!(0, storage.distances.get(&1).unwrap().len());
        assert_eq!(1, storage.distances.get(&2).unwrap().len());
        assert_eq!(2, storage.distances.get(&3).unwrap().len());
        assert_eq!(4, storage.flos.len());
        assert!(storage.size < size);

        Ok(())
    }

    #[test]
    fn test_update() -> anyhow::Result<()> {
        start_logging_filter_level(vec![], log::LevelFilter::Info);

        let root = U256::from_str("00").unwrap();
        let realm = FloRealm::new(
            "name",
            Condition::Fail.to_link(),
            RealmConfig {
                max_space: 1e6 as u64,
                max_flo_size: 1e6 as u32,
            },
        )?;
        let rid = realm.realm_id();
        let mut storage = RealmStorage::new(DHTConfig::default(root), realm)?;

        let fw = FloBlob::from_type(rid.clone(), Condition::Pass.to_link(), Blob::new("test"))?;
        storage.put(fw.flo().clone());

        let fid = fw.flo_id();
        assert_eq!(
            Some(vec![fid.clone()]),
            storage.sync_available(&[FloMeta {
                id: fid.clone(),
                version: FloRevision::new(0, 0, 1),
                cuckoos: 0,
            }])
        );

        let fw2 = fw.edit_data_signers(Condition::Pass, |b| b.set_path("path".into()), &[])?;

        assert!(storage.upsert_flo(fw2.into()));
        assert_eq!(
            None,
            storage.sync_available(&[FloMeta {
                id: fid.clone(),
                version: FloRevision::new(0, 0, 1),
                cuckoos: 0,
            }])
        );

        Ok(())
    }

    fn storage_with_realm() -> anyhow::Result<(RealmStorage, RealmID)> {
        let realm = FloRealm::new(
            "name",
            Condition::Fail.to_link(),
            RealmConfig {
                max_space: 1e6 as u64,
                max_flo_size: 1e6 as u32,
            },
        )?;
        let rid = realm.realm_id();
        let root = U256::from_str("00").unwrap();
        Ok((RealmStorage::new(DHTConfig::default(root), realm)?, rid))
    }

    fn stored(storage: &RealmStorage, fw: &FloBlob) -> Option<Flo> {
        storage.flos.get(&fw.flo_id()).map(|fs| fs.flo.clone())
    }

    #[test]
    fn new_realm_verifies() -> anyhow::Result<()> {
        let signer = SignerEd25519::new();
        let cond = Condition::Verifier(signer.verifier());
        let config = RealmConfig {
            max_space: 1e6 as u64,
            max_flo_size: 1e6 as u32,
        };
        let realm = FloRealm::new("name", cond.to_link(), config.clone())?;
        let realm =
            realm.edit_data_signers(cond, |r| r.set_service("a", FloID::rnd()), &[&signer])?;
        let root = U256::from_str("00").unwrap();
        assert!(RealmStorage::new(DHTConfig::default(root), realm.clone()).is_ok());

        let mut flo = realm.flo().clone();
        if let crate::flo::flo::FloData::Written { data, .. } = &mut flo.data {
            *data = crate::flo::realm::Realm::new("other".into(), config).to_rmp_bytes();
        }
        let tampered: FloRealm = flo.try_into()?;
        assert!(RealmStorage::new(DHTConfig::default(root), tampered).is_err());
        Ok(())
    }

    #[test]
    fn upsert_verifies_new() -> anyhow::Result<()> {
        let (mut storage, rid) = storage_with_realm()?;
        let signer = SignerEd25519::new();
        let cond = Condition::Verifier(signer.verifier());
        let fw = FloBlob::from_type(rid, cond.to_link(), Blob::new("test"))?;
        let fw = fw.edit_data_signers(cond, |b| b.set_path("path".into()), &[&signer])?;

        let mut bad = fw.flo().clone();
        bad.data = crate::flo::flo::FloData::Initial(Blob::new("other").to_rmp_bytes());
        assert!(!storage.upsert_flo(bad));
        assert_eq!(None, stored(&storage, &fw));

        assert!(storage.upsert_flo(fw.flo().clone()));
        assert_eq!(Some(fw.flo().clone()), stored(&storage, &fw));
        Ok(())
    }

    #[test]
    fn upsert_replaces_by_version() -> anyhow::Result<()> {
        let (mut storage, rid) = storage_with_realm()?;
        let (s_a, s_w, s_w2) = (
            SignerEd25519::new(),
            SignerEd25519::new(),
            SignerEd25519::new(),
        );
        let (c_a, c_w, c_w2) = (
            Condition::Verifier(s_a.verifier()),
            Condition::Verifier(s_w.verifier()),
            Condition::Verifier(s_w2.verifier()),
        );
        let fw = FloBlob::from_type_conds(
            rid,
            FloConfig::new(Cuckoo::None),
            c_a.to_link(),
            c_w.to_link(),
            Blob::new("test"),
        )?;
        let fw1 = fw.edit_data_signers(c_w.clone(), |b| b.set_path("1".into()), &[&s_w])?;
        assert!(storage.upsert_flo(fw1.flo().clone()));
        assert!(!storage.upsert_flo(fw.flo().clone()));
        assert_eq!(Some(fw1.flo().clone()), stored(&storage, &fw));

        // The new W wins against the replaced W, even with a higher vd.
        let fw_w2 = fw1.update_writer_signers(c_a.clone(), c_w2.to_link(), &[&s_a])?;
        let mut fw_w = fw1.clone();
        for i in 0..3 {
            fw_w = fw_w.edit_data_signers(c_w.clone(), |b| b.set_path(format!("{i}")), &[&s_w])?;
        }
        assert!(storage.upsert_flo(fw_w2.flo().clone()));
        assert!(!storage.upsert_flo(fw_w.flo().clone()));
        assert_eq!(Some(fw_w2.flo().clone()), stored(&storage, &fw));

        // A fork of the admin updates is rejected.
        let fw_a = fw_w2.update_admin_signers(c_a.clone(), c_w2.to_link(), &[&s_a])?;
        assert!(storage.upsert_flo(fw_a.flo().clone()));
        let fork = fw_w2.update_admin_signers(c_a.clone(), c_w.to_link(), &[&s_a])?;
        let fork = fork.update_admin_signers(c_w.clone(), c_a.to_link(), &[&s_w])?;
        assert!(!storage.upsert_flo(fork.flo().clone()));
        assert_eq!(Some(fw_a.flo().clone()), stored(&storage, &fw));
        Ok(())
    }

    #[test]
    fn outdated_flos() -> anyhow::Result<()> {
        let realm = FloRealm::new(
            "name",
            Condition::Fail.to_link(),
            RealmConfig {
                max_space: 1e6 as u64,
                max_flo_size: 1e6 as u32,
            },
        )?;
        let new_storage = || RealmStorage::new(DHTConfig::default(U256::from_str("00").unwrap()), realm.clone());
        let signer = SignerEd25519::new();
        let cond = Condition::Verifier(signer.verifier());
        let fw = FloBlob::from_type(realm.realm_id(), cond.to_link(), Blob::new("test"))?;
        let fw1 = fw.edit_data_signers(cond.clone(), |b| b.set_path("1".into()), &[&signer])?;
        let fw2 = fw1.edit_data_signers(cond.clone(), |b| b.set_path("2".into()), &[&signer])?;

        let mut storage = new_storage()?;
        assert!(!storage.is_outdated(fw1.flo()), "not stored");
        assert!(storage.upsert_flo(fw1.flo().clone()));
        assert!(storage.is_outdated(fw1.flo()), "the same Flo");
        assert!(storage.is_outdated(fw.flo()), "an older version");
        assert!(!storage.is_outdated(fw2.flo()), "a newer version");

        // Of two Flos with the same version, the one with the lower hash wins.
        let other = fw.edit_data_signers(cond, |b| b.set_path("other".into()), &[&signer])?;
        let (low, high) = if other.flo().hash() < fw1.flo().hash() {
            (other.flo().clone(), fw1.flo().clone())
        } else {
            (fw1.flo().clone(), other.flo().clone())
        };
        let mut storage = new_storage()?;
        assert!(storage.upsert_flo(high.clone()));
        assert!(!storage.is_outdated(&low), "the same version with a lower hash");
        assert!(storage.upsert_flo(low));
        assert!(storage.is_outdated(&high), "the same version with a higher hash");
        Ok(())
    }

    mod auths {
        use danu_crypto::{
            access::{Condition, ConditionLink},
            signer::{Signer, SignerTrait},
            signer_ed25519::SignerEd25519,
        };

        use super::*;
        use crate::flo::{
            auth::{AuthWriter, FloAuth},
            flo::{Conditions, FloData, FloWrapper, Signed, Writer, WriterProof},
        };

        struct Key(Signer);

        impl Key {
            fn new() -> Self {
                Self(SignerEd25519::new())
            }
            fn cond(&self) -> Condition {
                Condition::Verifier(self.0.verifier())
            }
            fn link(&self) -> ConditionLink {
                self.cond().to_link()
            }
        }

        /// A FloAuth at version 1, with `update` and `open`.
        fn auth(rid: &RealmID, update: ConditionLink, open: ConditionLink) -> FloAuth {
            let (fa, k) = FloAuth::genesis(rid.clone());
            fa.set(Condition::Verifier(k.verifier()), update, open, None, &[&k])
                .unwrap()
        }

        fn as_auth(fa: &FloAuth, inner: Condition) -> Condition {
            Condition::Auth(fa.auth_id(), fa.auth_version(), Box::new(inner))
        }

        /// A Flo written by the Auth.
        fn target(rid: &RealmID, fa: &FloAuth) -> FloWrapper<String> {
            FloWrapper::from_type_conds(
                rid.clone(),
                FloConfig::new(Cuckoo::None),
                ConditionLink::Fail,
                ConditionLink::Auth(fa.auth_id()),
                "zero".to_string(),
            )
            .unwrap()
        }

        fn write(fw: &FloWrapper<String>, cond: Condition, key: &Key, data: &str) -> Flo {
            fw.edit_data_signers(cond, |d| *d = data.into(), &[&key.0])
                .unwrap()
                .flo()
                .clone()
        }

        #[test]
        fn forged_auth_signature() -> anyhow::Result<()> {
            let (mut storage, rid) = storage_with_realm()?;
            let (admin, member, attacker) = (Key::new(), Key::new(), Key::new());
            let fa = auth(&rid, admin.link(), member.link());
            assert!(storage.upsert_flo(fa.flo().clone()));
            let fw = target(&rid, &fa);
            assert!(storage.upsert_flo(fw.flo().clone()));

            let forged = write(&fw, as_auth(&fa, attacker.cond()), &attacker, "forged");
            assert!(!storage.upsert_flo(forged));
            let genuine = write(&fw, as_auth(&fa, member.cond()), &member, "one");
            assert!(storage.upsert_flo(genuine));
            Ok(())
        }

        /// An Auth governed by itself, with only a password: the sealed key
        /// signs as the Auth, and changes the password.
        #[test]
        fn password_signs_as_auth() -> anyhow::Result<()> {
            use crate::flo::crypto::keys::{AccountKeys, AccountSecrets, FloKeys};
            use danu_crypto::{
                encryptor::{DecryptorTrait, Encryptor},
                encryptor_argon::{Argon2KdfParams, DecryptorArgon},
            };
            let password = |pw: &str| -> Encryptor {
                DecryptorArgon::new_random(pw, Argon2KdfParams::testing())
                    .unwrap()
                    .0
                    .encryptor()
            };
            let (mut storage, rid) = storage_with_realm()?;
            let secrets = AccountSecrets::mint(true);
            let p = ConditionLink::Verifier(secrets.signers[0].get_id());
            let (fa, k) = FloAuth::genesis(rid.clone());
            let update = ConditionLink::Auth(fa.auth_id());
            let keys = FloKeys::create(
                rid.clone(),
                update.clone(),
                AccountKeys::seal(&secrets, vec![password("pw")])?,
            )?;
            let fa = fa.set(
                Condition::Verifier(k.verifier()),
                update,
                p,
                Some(&keys),
                &[&k],
            )?;
            let fw = target(&rid, &fa);
            for flo in [fa.flo(), keys.flo(), fw.flo()] {
                assert!(storage.upsert_flo(flo.clone()));
            }

            // Login: from the stored Flos and the password.
            let stored = |id: &FloID| storage.get_flo_cuckoo(id).unwrap().0;
            let fa: FloAuth = stored(&fa.flo_id()).try_into()?;
            let keys: FloKeys = stored(fa.keys().unwrap()).try_into()?;
            fa.check_keys(&keys)?;
            let signer = Key(keys.cache().open_password("pw")?.signers.remove(0));
            let cond = as_auth(&fa, signer.cond());
            assert!(storage.upsert_flo(write(&fw, cond.clone(), &signer, "one")));

            let new = AccountKeys::seal(&secrets, vec![password("new")])?;
            let evil = Key::new();
            let forged = keys.edit_data_signers(
                as_auth(&fa, evil.cond()),
                |d| *d = new.clone(),
                &[&evil.0],
            )?;
            assert!(!storage.upsert_flo(forged.flo().clone()));
            let keys = keys.edit_data_signers(cond, |d| *d = new.clone(), &[&signer.0])?;
            assert!(storage.upsert_flo(keys.flo().clone()));
            fa.check_keys(&keys)?;
            assert!(keys.cache().open_password("pw").is_err());
            keys.cache().open_password("new")?;
            Ok(())
        }

        #[test]
        fn keep_old_block_new() -> anyhow::Result<()> {
            let (mut storage, rid) = storage_with_realm()?;
            let (admin, old, new) = (Key::new(), Key::new(), Key::new());
            let fa1 = auth(&rid, admin.link(), old.link());
            let fw = target(&rid, &fa1);
            let by_old = write(&fw, as_auth(&fa1, old.cond()), &old, "one");
            assert!(storage.upsert_flo(fa1.flo().clone()));
            assert!(storage.upsert_flo(by_old.clone()));

            let fa2 = fa1.set_open(admin.cond(), new.link(), &[&admin.0])?;
            assert!(storage.upsert_flo(fa2.flo().clone()));

            // A new write by the removed member is refused.
            let fw_one: FloWrapper<String> = by_old.clone().try_into()?;
            let stale = write(&fw_one, as_auth(&fa1, old.cond()), &old, "two");
            assert!(!storage.upsert_flo(stale));
            let fresh = write(&fw_one, as_auth(&fa2, new.cond()), &new, "two");
            assert!(storage.upsert_flo(fresh));

            // A node seeing the old write for the first time keeps it.
            let mut fresh_node = storage.clone();
            fresh_node.remove_entry(&by_old.flo_id());
            assert!(fresh_node.upsert_flo(by_old));
            Ok(())
        }

        #[test]
        fn missing_auth_as_candidate() -> anyhow::Result<()> {
            let (mut storage, rid) = storage_with_realm()?;
            let (admin, member) = (Key::new(), Key::new());
            let fa = auth(&rid, admin.link(), member.link());
            let fw = target(&rid, &fa);
            let one = write(&fw, as_auth(&fa, member.cond()), &member, "one");
            assert!(!storage.upsert_flo(one.clone()));
            assert!(storage.upsert_flo_with(one, &[fa.flo().clone()]));
            Ok(())
        }

        #[test]
        fn auths_governing_each_other() -> anyhow::Result<()> {
            let (mut storage, rid) = storage_with_realm()?;
            let (a, b, a2, b2) = (Key::new(), Key::new(), Key::new(), Key::new());
            let (x, kx) = FloAuth::genesis(rid.clone());
            let (y, ky) = FloAuth::genesis(rid.clone());
            let link_x = ConditionLink::Auth(x.auth_id());
            let link_y = ConditionLink::Auth(y.auth_id());
            let x = x.set(
                Condition::Verifier(kx.verifier()),
                link_y.clone(),
                a.link(),
                None,
                &[&kx],
            )?;
            let y = y.set(
                Condition::Verifier(ky.verifier()),
                link_x.clone(),
                b.link(),
                None,
                &[&ky],
            )?;
            // X changes through Y, then Y changes through the new X.
            let x = x.set_open(as_auth(&y, b.cond()), a2.link(), &[&b.0])?;
            let y = y.set_open(as_auth(&x, a2.cond()), b2.link(), &[&a2.0])?;

            assert!(!storage.upsert_flo(x.flo().clone()), "Y is missing");
            let both = [x.flo().clone(), y.flo().clone()];
            assert!(storage.upsert_flo_with(x.flo().clone(), &both));
            assert!(storage.upsert_flo_with(y.flo().clone(), &both));
            Ok(())
        }

        /// datahog's default: `update = Auth(self)`, on a node holding the
        /// Auth and on a fresh node.
        #[test]
        fn self_governed_auth() -> anyhow::Result<()> {
            let (mut storage, rid) = storage_with_realm()?;
            let (m1, m2, m3) = (Key::new(), Key::new(), Key::new());
            let (x, k) = FloAuth::genesis(rid.clone());
            let self_link = ConditionLink::Auth(x.auth_id());
            let x1 = x.set(
                Condition::Verifier(k.verifier()),
                self_link,
                m1.link(),
                None,
                &[&k],
            )?;
            assert!(storage.upsert_flo(x1.flo().clone()));

            let x1u = x1.set_update(
                as_auth(&x1, m1.cond()),
                ConditionLink::Auth(x1.auth_id()),
                &[&m1.0],
            )?;
            let x2 = x1u.set_open(as_auth(&x1u, m1.cond()), m2.link(), &[&m1.0])?;
            assert!(storage.upsert_flo(x2.flo().clone()), "node holding X v1");
            let x3 = x2.set_open(as_auth(&x2, m2.cond()), m3.link(), &[&m2.0])?;
            assert!(storage.upsert_flo(x3.flo().clone()));

            let mut fresh = storage.clone();
            fresh.remove_entry(&x3.flo_id());
            assert!(fresh.upsert_flo(x3.flo().clone()), "fresh node");
            Ok(())
        }

        /// A forged copy of a FloAuth claiming a higher version must not block
        /// writes through the genuine one.
        #[test]
        fn forged_candidate_version() -> anyhow::Result<()> {
            let (mut storage, rid) = storage_with_realm()?;
            let (admin, member, attacker) = (Key::new(), Key::new(), Key::new());
            let (x, k) = FloAuth::genesis(rid.clone());
            let x1 = x.set(
                Condition::Verifier(k.verifier()),
                admin.link(),
                member.link(),
                None,
                &[&k],
            )?;
            assert!(storage.upsert_flo(x1.flo().clone()));
            let fw = target(&rid, &x1);
            assert!(storage.upsert_flo(fw.flo().clone()));

            // The attacker copies X and adds an unsigned admin entry with a
            // consistent commitment, claiming version 2.
            let mut history = x1.cache().clone();
            history.history.push(AuthWriter {
                admin_version: x1.flo().writer_admin_version(),
                cond: x1.open().clone(),
                keys: None,
            });
            let data = history.to_flo_data();
            let mut fake = x1.flo().clone();
            fake.admin_updates.push(Signed {
                value: Conditions {
                    admin: attacker.link(),
                    write: Flo::write_commitment(
                        2,
                        &attacker.link(),
                        &Flo::hash_data(AuthData::FLO_TYPE, &data),
                    ),
                },
                signature: danu_crypto::access::ConditionSignature::empty(),
            });
            fake.writer = Writer {
                version: 2,
                cond: attacker.link(),
                proof: WriterProof::Committed,
            };
            fake.data = FloData::Initial(data);
            assert!(fake.verify_auth().is_ok(), "passes the structural check");
            assert!(fake.verify().is_err());

            let genuine = write(&fw, as_auth(&x1, member.cond()), &member, "one");
            assert!(storage.upsert_flo_with(genuine, &[fake]));
            Ok(())
        }

        /// X changed through Y v1 arrives after Y moved to v2: the signer is
        /// still a member of Y, so the update is kept.
        #[test]
        fn mutual_auths_out_of_order() -> anyhow::Result<()> {
            let (mut storage, rid) = storage_with_realm()?;
            let (a, b, a2, b2) = (Key::new(), Key::new(), Key::new(), Key::new());
            let (x, kx) = FloAuth::genesis(rid.clone());
            let (y, ky) = FloAuth::genesis(rid.clone());
            let x1 = x.set(
                Condition::Verifier(kx.verifier()),
                ConditionLink::Auth(y.auth_id()),
                a.link(),
                None,
                &[&kx],
            )?;
            let y1 = y.set(
                Condition::Verifier(ky.verifier()),
                ConditionLink::Auth(x.auth_id()),
                ConditionLink::NofT(1, vec![b.link(), b2.link()]),
                None,
                &[&ky],
            )?;
            assert!(storage.upsert_flo(x1.flo().clone()));
            assert!(storage.upsert_flo(y1.flo().clone()));

            // X v2 is signed through Y v1, then Y moves to v2, keeping b.
            let x2 = x1.set_open(as_auth(&y1, b.cond()), a2.link(), &[&b.0])?;
            let y2 = y1.set_open(as_auth(&x2, a2.cond()), b.link(), &[&a2.0])?;
            assert!(storage.upsert_flo_with(y2.flo().clone(), &[x2.flo().clone()]));
            assert!(storage.upsert_flo(x2.flo().clone()), "b is still in Y");

            // A member removed from Y v2 can't sign a new X update with Y v1.
            let removed = x2.set_open(as_auth(&y1, b2.cond()), b2.link(), &[&b2.0])?;
            assert!(!storage.upsert_flo(removed.flo().clone()));
            Ok(())
        }

        #[test]
        fn auths_are_not_evicted() -> anyhow::Result<()> {
            let (mut storage, rid) = storage_with_realm()?;
            let key = Key::new();
            let fa = auth(&rid, key.link(), key.link());
            assert!(storage.upsert_flo(fa.flo().clone()));
            assert!(!storage.remove_lowest_score_except(None));
            assert!(storage.flos.contains_key(&fa.flo_id()));
            Ok(())
        }
    }
}

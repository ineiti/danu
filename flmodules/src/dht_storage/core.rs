use std::collections::HashMap;

use flmacro::VersionedSerde;
use itertools::Itertools;
use serde::{Deserialize, Serialize};

use flarch::{
    nodeids::{NodeID, U256},
    tasks::now,
};
use flcrypto::tofrombytes::ToFromBytes;
use thiserror::Error;

use crate::{
    dht_router::kademlia::KNode,
    flo::{
        flo::{Flo, FloID, FloRevision},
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
}

impl DHTConfig {
    pub fn default(our_id: NodeID) -> Self {
        Self {
            our_id,
            realms: vec![],
            owned: vec![],
            timeout: 1000,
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

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub enum Cuckoo {
    Duration(u32),
    Parent(FloID),
    None,
}

impl Default for Cuckoo {
    fn default() -> Self {
        Cuckoo::None
    }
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
        realm.verify()?;
        let realm_config = realm.cache().get_config();
        let realm_id = realm.flo().realm_id();
        let mut s = Self {
            dht_config,
            realm_config,
            realm_id,
            flos: HashMap::new(),
            distances: HashMap::new(),
            size: 0,
        };
        s.put(realm.flo().clone());
        Ok(s)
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
        self.flos
            .get(key)
            .map(|fs| fs.cuckoos.iter().cloned().collect())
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
    pub fn sync_available(&self, available: &Vec<FloMeta>) -> Option<Vec<FloID>> {
        let a: Vec<_> = available
            .iter()
            // This is actually correct, but perhaps not readable enough...
            .filter_map(|remote| {
                (self.flos.get(&remote.id).map(|local| {
                    local.flo.version() >= remote.version
                        && local.cuckoos.len() as u32 >= remote.cuckoos
                }) != Some(true))
                .then(|| remote.id.clone())
            })
            .collect();
        (a.len() > 0).then(|| a)
    }

    pub fn upsert_flo(&mut self, flo: Flo) -> bool {
        // TODO: think how to better calculate this - flo.size() * 3 is the approximate size as a json.
        if flo.size() as u64 * 3 > self.realm_config.max_space {
            log::warn!(
                "Cannot store flo of size {} > max_space({}) / 3",
                flo.size(),
                self.realm_config.max_space
            );
            return false;
        }

        if let Err(e) = flo.verify() {
            log::warn!("Not storing flo {} which doesn't verify: {e}", flo.flo_id());
            return false;
        }

        let flo_id = flo.flo_id();
        flo.flo_config()
            .cuckoo_parent()
            .map(|pid| self.store_cuckoo_id(pid, flo_id.clone()));

        let mut is_new_flo = true;
        if let Some(old) = self.flos.get(&flo.flo_id()) {
            if flo.can_replace(&old.flo) {
                self.put(flo);
            } else {
                is_new_flo = false;
            }
        } else {
            let flo_size = FloStorage::from(flo.clone()).size() as u64;
            if self.size + flo_size <= self.realm_config.max_space {
                self.put(flo);
            } else {
                // What [remove_furthest] can free.
                let size_above: u64 = (0..KNode::get_depth(&self.dht_config.our_id, &flo_id))
                    .map(|depth| self.size_at_depth(depth))
                    .sum();
                if flo_size <= size_above {
                    self.put(flo);
                }
            }
        }

        while self.size > self.realm_config.max_space {
            self.remove_furthest();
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
        is_new_flo
    }

    fn size_at_depth(&self, distance: usize) -> u64 {
        self.distances
            .get(&distance)
            .map(|ids| {
                ids.iter()
                    .map(|id| self.flos.get(id).map(|flo| flo.size()).unwrap_or(0))
                    .sum::<usize>() as u64
            })
            .unwrap_or(0)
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
        self.distances
            .entry(depth)
            .or_insert_with(Vec::new)
            .push(id.clone());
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

    fn remove_furthest(&mut self) {
        if let Some(furthest) = self
            .distances
            .iter()
            .filter_map(|(dist, flos)| {
                (flos.iter().filter(|&id| **id != *self.realm_id).count() > 0).then(|| dist)
            })
            .sorted()
            .unique()
            .next()
        {
            if let Some(id) = self
                .distances
                .get(furthest)
                .and_then(|ids| {
                    ids.iter()
                        .filter(|&id| **id != *self.realm_id)
                        .collect::<Vec<&FloID>>()
                        .last()
                        .cloned()
                })
                .cloned()
            {
                // log::info!(
                //     "{}: Removing furthest {id}/{}",
                //     self.dht_config.our_id,
                //     KNode::get_depth(&self.dht_config.our_id, *id.clone())
                // );

                self.remove_entry(&id);
            }
        }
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
        self.realms.len() == 0 || self.realms.contains(id)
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

    use flarch::start_logging_filter_level;
    use flcrypto::{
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
        let mut storage = RealmStorage::new(DHTConfig::default(root.into()), fr.clone())?;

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
        storage.put(fp.clone().into());
        storage.put(fp_cuckoo.into());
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
            let nd = KNode::get_depth(root, &*flo.flo_id());
            if nd == depth {
                return flo;
            }
        }
    }

    fn get_realm_depth(root: &NodeID, depth: usize) -> FloRealm {
        loop {
            let fr = FloRealm::new(
                "root".into(),
                Condition::Fail.to_link(),
                RealmConfig {
                    max_space: 1000,
                    max_flo_size: 1000,
                },
            )
            .unwrap();
            let nd = KNode::get_depth(root, &*fr.flo_id());
            if nd == depth {
                return fr;
            }
        }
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

        storage.remove_furthest();
        assert_eq!(4, storage.distances.len());
        assert_eq!(1, storage.distances.get(&1).unwrap().len());
        assert_eq!(2, storage.distances.get(&2).unwrap().len());
        assert_eq!(2, storage.distances.get(&3).unwrap().len());
        assert_eq!(6, storage.flos.len());
        assert!(storage.size < size);
        let size = storage.size;

        storage.remove_furthest();
        assert_eq!(4, storage.distances.len());
        assert_eq!(0, storage.distances.get(&1).unwrap().len());
        assert_eq!(2, storage.distances.get(&2).unwrap().len());
        assert_eq!(2, storage.distances.get(&3).unwrap().len());
        assert_eq!(5, storage.flos.len());
        assert!(storage.size < size);
        let size = storage.size;

        storage.remove_furthest();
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
            storage.sync_available(&vec![FloMeta {
                id: fid.clone(),
                version: FloRevision::new(0, 0, 1),
                cuckoos: 0,
            }])
        );

        let fw2 = fw.edit_data_signers(Condition::Pass, |b| b.set_path("path".into()), &[])?;

        assert!(storage.upsert_flo(fw2.into()));
        assert_eq!(
            None,
            storage.sync_available(&vec![FloMeta {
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
}

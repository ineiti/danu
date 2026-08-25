use std::any::type_name;

use bytes::Bytes;
use dawasm::wasm_data;
use flarch::nodeids::U256;
use flmacro::{AsU256, VersionedSerde};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_with::{hex::Hex, serde_as};
use thiserror::Error;

use flcrypto::{
    access::{Condition, ConditionLink, ConditionSignature, VersionSpec},
    signer::{Signer, SignerError},
    tofrombytes::{TFBError, ToFromBytes},
};

use crate::dht_storage::core::{Cuckoo, FloConfig, FloConfigID};

use super::flo_v1::FloV1;
use super::realm::{GlobalID, Realm, RealmID};

#[derive(Debug, Error)]
pub enum FloError {
    #[error("{0}")]
    DeserializationTFB(#[from] TFBError),
    #[error("Couldn't deserialize {0}: '{1:?}'")]
    Deserialization(String, String),
    #[error("Couldn't serialize: {0}")]
    Serialization(String),
    #[error("RMP serialization error {0}")]
    RmpSerialization(#[from] rmp_serde::encode::Error),
    #[error("Expected content to be '{0:?}', but was '{1:?}")]
    WrongContent(String, String),
    #[error("SignerError: {0}")]
    SignerError(#[from] SignerError),
}

/// A FloID represents a unique data blob in one realm.
#[derive(AsU256, Deserialize, Serialize, Clone, PartialEq, Eq, Hash)]
#[wasm_data]
pub struct FloID(U256);

/// Flo defines the following actions:
/// - ican.re.fledg.flmodules.flo.flo
///   - .update_data - update the data
///   - .update_ace - update the Version<AceID>
#[serde_as]
#[derive(VersionedSerde, Debug, Clone, PartialEq)]
#[versions = "[FloV1]"]
pub struct Flo {
    // In which realm this Flo resides.
    realm: RealmID,
    // What type this Flo is - should be a generic mime-type
    flo_type: String,
    // Does it allow storing of nearby Cuckoos?
    flo_config: FloConfig,
    // Allows for a random ID even for two Flos with the same data.
    // Because ed25519 signatures use a nonce derived from the
    // message, to avoid nonce-reuse.
    nonce: U256,
    // The current data of the Flo
    #[serde_as(as = "Hex")]
    data: Bytes,
    // The current version of the flo, which increases independently
    // from the cond_acl version.
    // When a new cond_acl version is added, the data_version stays the same.
    // When the cond_write is updated, the data_version increases.
    data_version: u32,
    // The data signature is verifiable by the latest cond_write.
    data_signature: ConditionSignature,
    // The actual write condition of this Flo, signed by the latest cond_acl.
    cond_write: CondVersion,
    // The first version of the cond_acl. Only the signers of the latest cond_acl
    // can update the cond_write, or add a new cond_acl_update.
    cond_acl_genesis: CondVersion,
    // Every new version of the cond_acl is signed by the signers of the previous
    // cond_acl.
    cond_acl_update: Vec<CondVersion>,
}

/// Convert an old FloV1 to a new Flo.
/// The new Flo is only converted definitively once a new cond_write and
/// cond_acl_update is added.
impl From<FloV1> for Flo {
    fn from(old: FloV1) -> Self {
        Self {
            realm: old.realm,
            flo_type: old.flo_type,
            flo_config: FloConfig {
                cuckoo: old.flo_config.cuckoo,
                calc_id: FloConfigID::V1(old.nonce, old.flo_config.force_id),
            },
            nonce: old.nonce,
            data: old.data,
            data_version: old.data_version,
            data_signature: old.data_signature,
            cond_write: old.cond_genesis.clone(),
            cond_acl_genesis: old.cond_genesis,
            cond_acl_update: old.cond_update,
        }
    }
}

/// One version of the cond.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CondVersion {
    // The new cond of this step.
    pub(crate) cond: ConditionLink,
    // The signature also holds the verifiers to verify the signature.
    pub(crate) signatures: ConditionSignature,
}

/// A convenience method to handle a type T together with its
/// Flo-representation of all the history and ACE.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FloWrapper<T> {
    flo: Flo,
    object: T,
}

pub struct UpdateDataSign<T: Serialize + DeserializeOwned + Clone> {
    pub(crate) digest: U256,
    pub(crate) update: T,
    pub(crate) signature: ConditionSignature,
}

pub struct UpdateCondSign {
    pub(crate) cond: ConditionLink,
    pub(crate) digest_data: U256,
    pub(crate) digest_cond: U256,
    pub(crate) signature_data: ConditionSignature,
    pub(crate) signature_cond: ConditionSignature,
}

impl Flo {
    pub fn flo_type_calc<T: Serialize + DeserializeOwned>() -> String {
        type_name::<T>().to_string()
    }

    pub fn new<T: Serialize + DeserializeOwned>(
        realm: RealmID,
        flo_config: FloConfig,
        nonce: U256,
        data_cache: &T,
        data_signature: ConditionSignature,
        cond_write: CondVersion,
        cond_acl_genesis: CondVersion,
    ) -> Self {
        let data = data_cache.to_rmp_bytes();
        let flo_type = Self::flo_type_calc::<T>();
        Self {
            realm,
            flo_type,
            flo_config,
            nonce,
            data,
            data_version: 0,
            data_signature,
            cond_write,
            cond_acl_genesis,
            cond_acl_update: vec![],
        }
    }

    /// Creates and signs a new Flo: the ACL genesis (`cond_acl`) is signed by
    /// `signers_acl`. If `cond_write` differs from `cond_acl`, it is
    /// additionally, separately signed by `signers_write` (authorized by
    /// `cond_acl`); if they're the same condition, `cond_write` reuses the
    /// genesis `CondVersion` as-is — the single-ACL shape every caller uses
    /// today, and the shape an upgraded `FloV1` has (see `From<FloV1>`). The
    /// data is signed under `cond_write`.
    pub fn new_signer<T: Serialize + DeserializeOwned>(
        realm: RealmID,
        flo_config: FloConfig,
        data_cache: &T,
        cond_write: Condition,
        cond_acl: Condition,
        signers_write: &[&Signer],
        signers_acl: &[&Signer],
    ) -> anyhow::Result<Self> {
        let cond_acl_genesis = CondVersion {
            cond: cond_acl.to_link(),
            signatures: ConditionSignature::new(cond_acl.clone()),
        };
        let same_cond = cond_write.to_link() == cond_acl.to_link();
        let mut flo = Flo::new(
            realm,
            flo_config,
            U256::rnd(),
            data_cache,
            ConditionSignature::empty(),
            cond_acl_genesis.clone(),
            cond_acl_genesis,
        );

        let digest_acl_genesis = flo.digest_cond_genesis();
        for sig in signers_acl {
            flo.cond_acl_genesis
                .signatures
                .sign_digest(sig, &digest_acl_genesis)?;
        }
        if same_cond {
            flo.cond_write = flo.cond_acl_genesis.clone();
        } else {
            flo.cond_write = CondVersion {
                cond: cond_write.to_link(),
                signatures: ConditionSignature::new(cond_acl),
            };
            let digest_cond_write = flo.digest_cond_write();
            for sig in signers_write {
                flo.cond_write
                    .signatures
                    .sign_digest(sig, &digest_cond_write)?;
            }
        }

        flo.sign_data(cond_write, signers_write)?;

        Ok(flo)
    }

    pub fn new_realm(cond: Condition, realm: &Realm, signers: &[&Signer]) -> anyhow::Result<Self> {
        let mut f = Self::new_signer(
            RealmID::zero(),
            FloConfig::default(),
            realm,
            cond.clone(),
            cond,
            signers,
            signers,
        )?;
        f.realm = (*f.flo_id()).into();
        log::warn!("Creating realm w/o acl cond");
        Ok(f)
    }

    pub fn data(&self) -> &Bytes {
        &self.data
    }

    /// The current write condition — who may update the data.
    pub fn cond(&self) -> &ConditionLink {
        &self.cond_write.cond
    }

    /// The current ACL condition — who may update `cond_write` (or the ACL
    /// itself).
    pub fn cond_acl(&self) -> &ConditionLink {
        self.latest_cond_acl()
    }

    pub fn version(&self) -> u32 {
        self.data_version
    }

    pub fn flo_id(&self) -> FloID {
        let partial = self
            .flo_config
            .force_id
            .unwrap_or(self.digest_cond_genesis());
        if self.flo_config.v1_id {
            FloV1::calc_flo_id(&partial)
        } else {
            Self::calc_flo_id(&self.flo_type(), &partial)
        }
    }

    pub fn global_id(&self) -> GlobalID {
        GlobalID::new(self.realm.clone(), self.flo_id())
    }

    pub fn realm_id(&self) -> RealmID {
        self.realm.clone()
    }

    pub fn flo_type(&self) -> String {
        self.flo_type.clone()
    }

    pub fn flo_config(&self) -> &FloConfig {
        &self.flo_config
    }

    pub fn calc_flo_id(flo_type: &str, hash: &U256) -> FloID {
        FloID::hash_domain_parts(
            "ican.re.fledg.flmodules.flo.FloV2",
            &[flo_type.as_bytes(), &hash.bytes()],
        )
    }

    /// Returns an [UpdateDataSign] to collect all signatures necessary
    /// for updating the data part of this Flo.
    pub fn start_sign_data<T: Serialize + DeserializeOwned + Clone>(
        &self,
        cond: Condition,
        update: T,
    ) -> anyhow::Result<UpdateDataSign<T>> {
        let mut next_version = self.clone();
        next_version.data = update.to_rmp_bytes();
        next_version.data_version += 1;
        return Ok(UpdateDataSign {
            digest: next_version.digest_data(),
            update,
            signature: ConditionSignature::new(cond),
        });
    }

    /// Updates the data of this Flow and returns a new Flo.
    pub fn update_data<T: Serialize + DeserializeOwned + Clone>(
        &self,
        update: UpdateDataSign<T>,
    ) -> anyhow::Result<Flo> {
        if !update.signature.verify_digest(&update.digest)? {
            return Err(SignerError::SignatureMessageMismatch.into());
        }

        let mut next_version = self.clone();
        next_version.data = update.update.to_rmp_bytes();
        next_version.data_signature = update.signature;
        next_version.data_version += 1;
        if next_version.digest_data() != update.digest {
            return Err(SignerError::SignatureMessageMismatch.into());
        }
        Ok(next_version)
    }

    /// Updates the data of this Flo, given the [Condition] and the new
    /// data [T].
    /// The signers will all be used to create a signature.
    /// It returns the new Flo with the updated data and signature.
    pub fn update_data_signers<T: Serialize + DeserializeOwned + Clone>(
        &self,
        cond: Condition,
        update: T,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        let mut up_sig = self.start_sign_data(cond, update)?;
        up_sig.signature.signers_digest(signers, &up_sig.digest)?;
        self.update_data(up_sig)
    }

    /// Returns an [UpdateCondSign] to collect the signatures necessary
    /// to update the condition of this Flo.
    pub fn start_sign_cond(
        &self,
        cond_old: Condition,
        cond_new: Condition,
    ) -> anyhow::Result<UpdateCondSign> {
        let mut next_version = self.clone();
        next_version.cond_acl_update.push(CondVersion {
            cond: cond_new.to_link(),
            signatures: ConditionSignature::new(cond_old.clone()),
        });
        return Ok(UpdateCondSign {
            cond: cond_new.to_link(),
            digest_cond: Self::digest_cond_update(
                &self.flo_id(),
                next_version.cond_acl_update.len() as u32,
                &cond_new.to_link(),
            ),
            digest_data: next_version.digest_data(),
            signature_data: ConditionSignature::new(cond_new),
            signature_cond: ConditionSignature::new(cond_old),
        });
    }

    /// Updates the signing condition and returns the new Flo.
    /// TODO: check that new signature is valid.
    pub fn update_cond(&self, update: UpdateCondSign) -> anyhow::Result<Flo> {
        let mut next_version = self.clone();
        next_version.cond_acl_update.push(CondVersion {
            cond: update.cond,
            signatures: update.signature_cond,
        });
        next_version.data_signature = update.signature_data;
        Ok(next_version)
    }

    /// Updates signs a new condition by the previous signers, and returns
    /// the new Flo.
    pub fn update_cond_signers(
        &self,
        cond_old: Condition,
        cond_new: Condition,
        signers_old: &[&Signer],
        signers_new: &[&Signer],
    ) -> anyhow::Result<Flo> {
        let mut update = self.start_sign_cond(cond_old, cond_new)?;
        update
            .signature_cond
            .signers_digest(signers_old, &update.digest_cond)?;
        update
            .signature_data
            .signers_digest(signers_new, &update.digest_data)?;

        self.update_cond(update)
    }

    /// Returns true if the signature is correct, else it returns false or a
    /// more specific error why the signature is wrong.
    pub fn verify(&self) -> anyhow::Result<bool> {
        // Verify the ACL genesis is self-signed and self-anchored.
        if !self
            .cond_acl_genesis
            .signatures
            .verify_digest(&self.digest_cond_genesis())?
            || !self
                .cond_acl_genesis
                .signatures
                .condition
                .equal_link(&self.cond_acl_genesis.cond)
        {
            return Err(SignerError::SignatureMessageMismatch.into());
        }

        // Verify all ACL updates chain correctly from the genesis.
        let mut prev_acl = &self.cond_acl_genesis.cond;
        for (ver, cv) in self.cond_acl_update.iter().enumerate() {
            let digest = &Self::digest_cond_update(&self.flo_id(), (ver + 1) as u32, &cv.cond);
            if !cv.signatures.condition.equal_link(prev_acl)
                || !cv.signatures.verify_digest(digest)?
            {
                return Err(SignerError::SignatureMessageMismatch.into());
            }
            prev_acl = &cv.cond;
        }

        // Verify cond_write is authorized by the ACL genesis. There is no
        // update path for cond_write alone yet (only cond_acl_update, checked
        // above), so cond_write's authorizer is always cond_acl_genesis, not
        // the current (possibly-since-advanced) ACL. When cond_write equals
        // cond_acl_genesis exactly — every current constructor produces this,
        // and it's what an upgraded FloV1 looks like (see `From<FloV1>`) —
        // step 1 already verified this signature, so skip the redundant check.
        if self.cond_write != self.cond_acl_genesis {
            if !self
                .cond_write
                .signatures
                .condition
                .equal_link(&self.cond_acl_genesis.cond)
                || !self
                    .cond_write
                    .signatures
                    .verify_digest(&self.digest_cond_write())?
            {
                return Err(SignerError::SignatureMessageMismatch.into());
            }
        }

        // Finally verify the latest data is signed under cond_write.
        if !self
            .data_signature
            .condition
            .equal_link(&self.cond_write.cond)
            || !self.data_signature.verify_digest(&self.digest_data())?
        {
            return Err(SignerError::SignatureMessageMismatch.into());
        }

        Ok(true)
    }

    fn latest_cond_acl(&self) -> &ConditionLink {
        self.cond_acl_update
            .last()
            .map(|cv| &cv.cond)
            .unwrap_or(&self.cond_acl_genesis.cond)
    }

    fn sign_data(&mut self, cond: Condition, signers: &[&Signer]) -> anyhow::Result<()> {
        let digest = self.digest_data();
        self.data_signature = ConditionSignature::new(cond);
        for signer in signers {
            self.data_signature.sign_digest(signer, &digest)?;
        }
        Ok(())
    }

    /// Digest of the immutable genesis: binds `cond_acl_genesis` (never
    /// changes after creation), not `cond_write` (which `update_cond_signers`
    /// mutates) — `flo_id()` is derived from this digest, so anchoring it to a
    /// mutable field would change the FloID whenever the write cond changes.
    ///
    /// For an upgraded `FloV1` (`flo_config.v1_id == true`), this must
    /// reproduce V1's `digest_cond_genesis` bit-for-bit — including hashing
    /// `flo_config` as the frozen `FloConfigV1` shape, not the live
    /// `FloConfig` (a different type with a different field set) —
    /// otherwise every pre-existing Flo's genesis signature stops verifying
    /// the moment it's loaded through `From<FloV1> for Flo`.
    fn digest_cond_genesis(&self) -> U256 {
        let flo_config_bytes = if self.flo_config.v1_id {
            super::flo_v1::FloConfigV1 {
                cuckoo: self.flo_config.cuckoo.clone(),
                force_id: self.flo_config.force_id,
            }
            .to_rmp_bytes()
        } else {
            self.flo_config.to_rmp_bytes()
        };
        U256::hash_domain_parts(
            "flmodules::flo::cond_genesis",
            &[
                self.flo_type.as_ref(),
                &flo_config_bytes,
                &self.cond_acl_genesis.cond.to_rmp_bytes(),
                &self.nonce.bytes(),
            ],
        )
    }

    /// Digest binding `cond_write` to this Flo. No update path exists yet for
    /// `cond_write` alone (only `start_sign_cond`/`update_cond`, which touch
    /// `cond_acl_update`) — so there's nothing to replay-protect against yet.
    /// Add a monotonic counter here (mirroring `digest_cond_update`) when a
    /// `cond_write`-update path is introduced; that's also when it'll be clear
    /// whether the counter belongs on `Flo` or rides `cond_acl_update.len()`.
    fn digest_cond_write(&self) -> U256 {
        U256::hash_domain_parts(
            "flmodules::flo::cond_write",
            &[&self.flo_id().bytes(), &self.cond_write.cond.to_rmp_bytes()],
        )
    }

    fn digest_cond_update(id: &FloID, cond_version: u32, cond: &ConditionLink) -> U256 {
        U256::hash_domain_parts(
            "flmodules::flo::cond_update",
            &[
                &id.bytes(),
                &cond_version.to_le_bytes(),
                &cond.to_rmp_bytes(),
            ],
        )
    }

    fn digest_data(&self) -> U256 {
        U256::hash_domain_parts(
            "flmodules::flo::data",
            &[
                &self.flo_id().bytes(),
                &self.data,
                &self.data_version.to_le_bytes(),
                &self.cond_acl_update.len().to_le_bytes(),
            ],
        )
    }
}

impl<T: Serialize + DeserializeOwned + Clone> FloWrapper<T> {
    pub fn from_type(
        realm: RealmID,
        cond: Condition,
        object: T,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        Self::from_type_config(realm, cond, FloConfig::default(), object, signers)
    }

    pub fn from_type_cuckoo(
        realm: RealmID,
        cond: Condition,
        cuckoo: Cuckoo,
        object: T,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        Self::from_type_config(
            realm,
            cond,
            FloConfig {
                v1_id: false,
                cuckoo,
                force_id: None,
            },
            object,
            signers,
        )
    }

    pub fn from_type_config(
        realm: RealmID,
        cond: Condition,
        config: FloConfig,
        object: T,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        let flo = Flo::new_signer(realm, config, &object, cond.clone(), cond, signers, signers)?;
        Ok(Self { flo, object })
    }

    pub fn from_force_id(realm: RealmID, object: T, force_id: U256) -> anyhow::Result<Self> {
        let flo = Flo::new_signer(
            realm,
            FloConfig {
                v1_id: false,
                cuckoo: Cuckoo::None,
                force_id: Some(force_id),
            },
            &object,
            Condition::Fail,
            Condition::Fail,
            &[],
            &[],
        )?;
        Ok(Self { flo, object })
    }

    pub fn cache(&self) -> &T {
        &self.object
    }

    pub fn cache_mut(&mut self) -> &mut T {
        &mut self.object
    }

    pub fn flo(&self) -> &Flo {
        &self.flo
    }

    pub fn cond(&self) -> &ConditionLink {
        self.flo.cond()
    }

    pub fn data(&self) -> &Bytes {
        &self.flo.data
    }

    pub fn version(&self) -> u32 {
        self.flo.data_version as u32
    }

    pub fn flo_id(&self) -> FloID {
        self.flo.flo_id()
    }

    pub fn global_id(&self) -> GlobalID {
        GlobalID::new(self.flo.realm.clone(), self.flo_id())
    }

    pub fn realm_id(&self) -> RealmID {
        self.flo.realm.clone()
    }

    pub fn edit(&self, edit: impl FnOnce(&mut T)) -> T {
        let mut e = self.cache().clone();
        edit(&mut e);
        e
    }

    pub fn hash_update(&self, update: &T) -> U256 {
        let new_hash = U256::hash_data(&update.to_rmp_bytes()).to_bytes();
        U256::hash_domain_parts("FloUpdate", &[&self.hash().to_bytes(), &new_hash])
    }

    pub fn start_sign_data(&self, cond: Condition, update: T) -> anyhow::Result<UpdateDataSign<T>> {
        self.flo.start_sign_data(cond, update)
    }

    pub fn start_sign_cond(
        &self,
        cond_old: Condition,
        cond_new: Condition,
    ) -> anyhow::Result<UpdateCondSign> {
        self.flo.start_sign_cond(cond_old, cond_new)
    }

    pub fn edit_data_signers(
        &self,
        cond: Condition,
        edit: impl FnOnce(&mut T),
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        let update = self.edit(edit);
        let mut new_fw = self.clone();
        new_fw.flo = self
            .flo
            .update_data_signers(cond, update.clone(), signers)?;
        new_fw.object = update;
        Ok(new_fw)
    }

    pub fn update_cond_signers(
        &mut self,
        cond_old: Condition,
        cond_new: Condition,
        signers_old: &[&Signer],
        signers_new: &[&Signer],
    ) -> anyhow::Result<Flo> {
        self.flo
            .update_cond_signers(cond_old, cond_new, signers_old, signers_new)
    }

    pub fn update_data(&mut self, update: UpdateDataSign<T>) -> anyhow::Result<Self> {
        let mut new_fw = self.clone();
        new_fw.object = update.update.clone();
        new_fw.flo = self.flo.update_data(update)?;
        Ok(new_fw)
    }

    pub fn update_cond(&mut self, update: UpdateCondSign) -> anyhow::Result<Self> {
        let mut new_fw = self.clone();
        new_fw.flo = self.flo.update_cond(update)?;
        Ok(new_fw)
    }

    pub fn verify(&self) -> anyhow::Result<bool> {
        self.flo.verify()
    }

    pub fn fits_version<ID: Serialize + Clone + AsRef<[u8]> + PartialEq>(
        &self,
        ver: &VersionSpec<ID>,
    ) -> bool {
        ver.get_id().as_ref() == self.flo_id().as_ref() && ver.accepts(self.version())
    }

    pub fn hash(&self) -> U256 {
        U256::hash_domain_parts("FloWrapper", &[&self.flo.to_rmp_bytes()])
    }
}

impl<T: Serialize + DeserializeOwned> TryFrom<Flo> for FloWrapper<T> {
    type Error = anyhow::Error;

    fn try_from(flo: Flo) -> anyhow::Result<Self> {
        let flo_type = type_name::<T>();
        if flo.flo_type != flo_type {
            return Err(FloError::WrongContent(flo_type.to_string(), flo.flo_type).into());
        }

        let cache = T::from_rmp_bytes(flo_type, &flo.data)?;

        Ok(Self { flo, object: cache })
    }
}

impl<T: Serialize + DeserializeOwned + Clone> From<FloWrapper<T>> for Flo {
    fn from(value: FloWrapper<T>) -> Self {
        value.flo
    }
}

impl<T: Serialize + DeserializeOwned + Clone> From<&FloWrapper<T>> for Flo {
    fn from(value: &FloWrapper<T>) -> Self {
        value.flo.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use flarch::start_logging_filter_level;
    use flcrypto::{signer::SignerTrait, signer_ed25519::SignerEd25519};

    use super::*;

    #[test]
    fn force_id() -> anyhow::Result<()> {
        let fid = U256::rnd();
        let fw = FloWrapper::from_force_id(RealmID::rnd(), true, fid)?;
        assert_eq!(fw.flo_id(), Flo::calc_flo_id(&fw.flo.flo_type, &fid));

        Ok(())
    }

    #[tokio::test]
    async fn test_update_data() -> Result<(), Box<dyn Error>> {
        start_logging_filter_level(vec![], log::LevelFilter::Debug);

        let rid = RealmID::rnd();
        let sig = SignerEd25519::new();
        let signers = &[&sig];
        let cond = Condition::Verifier(sig.verifier());
        let mut data = "first_data".to_string();
        let flo = Flo::new_signer(
            rid,
            FloConfig::default(),
            &data,
            cond.clone(),
            cond.clone(),
            signers,
            signers,
        )?;

        assert!(flo.verify()?);
        assert_eq!(0, flo.version());

        data = "second_data".to_string();
        let flo_new = flo.update_data_signers(cond.clone(), data.clone(), signers)?;
        assert!(flo_new.verify()?);
        assert_eq!(1, flo_new.version());
        assert_eq!(data.to_rmp_bytes(), flo_new.data);

        let sig2 = SignerEd25519::new();
        let signers2 = &[&sig2];
        let cond2 = Condition::Verifier(sig2.verifier());
        let flo2 = flo_new.update_cond_signers(cond.clone(), cond2.clone(), signers, signers2)?;
        assert!(flo2.verify()?);
        assert_eq!(1, flo2.version());
        assert_eq!(1, flo2.cond_acl_update.len());

        let sig3 = SignerEd25519::new();
        let signers3 = &[&sig3];
        let cond3 = Condition::Verifier(sig3.verifier());
        assert!(flo2
            .update_cond_signers(cond2.clone(), cond3.clone(), signers, signers3,)
            .is_err());
        let flo_new2 = flo2.update_cond_signers(cond2, cond3, signers2, signers3)?;
        assert_eq!(2, flo_new2.cond_acl_update.len());

        Ok(())
    }
}

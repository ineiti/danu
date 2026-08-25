use bytes::Bytes;
use flarch::nodeids::U256;
use serde::{Deserialize, Serialize};
use serde_with::{hex::Hex, serde_as};

use flcrypto::access::ConditionSignature;

use crate::{
    dht_storage::core::Cuckoo,
    flo::flo::{CondVersion, FloID},
};

use super::realm::RealmID;

/// The frozen V1 shape of the Flo config, exactly as it was serialized before
/// `FloConfig` gained the `v1_id` field. Deliberately not re-exported from
/// `dht_storage::core` and never changed again: `FloV1` must keep
/// deserializing exactly the bytes that were already on disk, independent of
/// how the live `FloConfig` evolves.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Default)]
pub(crate) struct FloConfigV1 {
    pub(crate) cuckoo: Cuckoo,
    pub(crate) force_id: Option<U256>,
}

/// The first version of Flo. Currently identical to the current `Flo`.
#[serde_as]
#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct FloV1 {
    // In which realm this Flo resides.
    pub(crate) realm: RealmID,
    // What type this Flo is - should be a generic mime-type
    pub(crate) flo_type: String,
    // Does it allow storing of nearby Cuckoos?
    pub(crate) flo_config: FloConfigV1,
    // The current data of the Flo
    #[serde_as(as = "Hex")]
    pub(crate) data: Bytes,
    // The current version of the flo, which increases independently
    // from the cond_acl version.
    // When a new cond version is added, the data_version stays the same.
    pub(crate) data_version: u32,
    // Allows for a random ID even for two Flos with the same data.
    // Because ed25519 signatures use a nonce derived from the
    // message, to avoid nonce-reuse.
    pub(crate) nonce: U256,
    // Signs digest_data(): hash_domain_parts("flmodules::flo::data",
    // [flo_id, data, data_version, cond_update.len()]). Verified against the
    // *current* condition (cond_update.last() or cond_genesis if none).
    pub(crate) data_signature: ConditionSignature,
    // The first, self-signed version of the (only) condition. Its signature
    // signs digest_cond_genesis(): hash_domain_parts("flmodules::flo::cond_genesis",
    // [flo_type, flo_config bytes, cond_genesis.cond bytes, nonce]). This
    // digest is also what flo_id() hashes when flo_config.force_id is unset,
    // so cond_genesis.cond can never change after creation.
    pub(crate) cond_genesis: CondVersion,
    // Each entry replaces the current condition. Its signature signs
    // digest_cond_update(flo_id, version, new_cond) and is verified against
    // the *previous* condition's signers (cond_update[i-1], or cond_genesis for
    // i==0) — i.e. only the current signers can authorize the next condition.
    pub(crate) cond_update: Vec<CondVersion>,
}

impl FloV1 {
    pub fn calc_flo_id(hash: &U256) -> FloID {
        FloID::hash_domain_parts("ican.re.fledg.flmodules.flo.Flo", &[&hash.bytes()])
    }
}

#[cfg(test)]
mod test {
    use crate::flo::flo::{UpdateCondSign, UpdateDataSign};
    use crate::flo::realm::{GlobalID, Realm};

    use super::*;

    use flarch::start_logging_filter_level;
    use flcrypto::access::{Condition, ConditionLink};
    use flcrypto::signer::{Signer, SignerError};
    use flcrypto::{signer::SignerTrait, signer_ed25519::SignerEd25519, tofrombytes::ToFromBytes};
    use serde::de::DeserializeOwned;
    use std::any::type_name;
    use std::error::Error;

    impl FloV1 {
        fn new<T: Serialize + DeserializeOwned>(
            realm: RealmID,
            cond: ConditionLink,
            data_cache: &T,
            flo_config: FloConfigV1,
            nonce: U256,
            cond_signature: ConditionSignature,
            data_signature: ConditionSignature,
        ) -> anyhow::Result<Self> {
            let data = data_cache.to_rmp_bytes();
            let flo_type = type_name::<T>().to_string();
            Ok(Self {
                realm,
                flo_type,
                flo_config,
                data,
                data_version: 0,
                data_signature,
                cond_update: vec![],
                nonce,
                cond_genesis: CondVersion {
                    cond,
                    signatures: cond_signature,
                },
            })
        }

        pub fn new_signer<T: Serialize + DeserializeOwned>(
            realm: RealmID,
            cond: Condition,
            data_cache: &T,
            flo_config: FloConfigV1,
            signers: &[&Signer],
        ) -> anyhow::Result<Self> {
            let data = data_cache.to_rmp_bytes();
            let flo_type = type_name::<T>().to_string();
            let mut flo = Self {
                realm,
                flo_type,
                flo_config,
                data,
                data_version: 0,
                data_signature: ConditionSignature::empty(),
                nonce: U256::rnd(),
                cond_genesis: CondVersion {
                    cond: cond.to_link(),
                    signatures: ConditionSignature::new(cond.clone()),
                },
                cond_update: vec![],
            };
            let digest = flo.digest_cond_genesis();
            for sig in signers {
                flo.cond_genesis.signatures.sign_digest(sig, &digest)?;
            }
            flo.sign_data(cond, signers)?;

            Ok(flo)
        }

        pub fn new_realm(
            cond: Condition,
            realm: &Realm,
            signers: &[&Signer],
        ) -> anyhow::Result<Self> {
            let mut f = Self::new_signer(
                RealmID::zero(),
                cond,
                realm,
                FloConfigV1::default(),
                signers,
            )?;
            f.realm = (*f.flo_id()).into();
            Ok(f)
        }

        pub fn data(&self) -> &Bytes {
            &self.data
        }

        pub fn cond(&self) -> &ConditionLink {
            &self.latest_cond_version().cond
        }

        pub fn version(&self) -> u32 {
            self.data_version
        }

        pub fn flo_id(&self) -> FloID {
            Self::calc_flo_id(
                self.flo_config
                    .force_id
                    .as_ref()
                    .unwrap_or(&self.digest_cond_genesis()),
            )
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

        pub fn flo_config(&self) -> &FloConfigV1 {
            &self.flo_config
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
        ) -> anyhow::Result<Self> {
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
            next_version.cond_update.push(CondVersion {
                cond: cond_new.to_link(),
                signatures: ConditionSignature::new(cond_old.clone()),
            });
            return Ok(UpdateCondSign {
                cond: cond_new.to_link(),
                digest_cond: Self::digest_cond_update(
                    &self.flo_id(),
                    next_version.cond_update.len() as u32,
                    &cond_new.to_link(),
                ),
                digest_data: next_version.digest_data(),
                signature_data: ConditionSignature::new(cond_new),
                signature_cond: ConditionSignature::new(cond_old),
            });
        }

        /// Updates the signing condition and returns the new Flo.
        /// TODO: check that new signature is valid.
        pub fn update_cond(&self, update: UpdateCondSign) -> anyhow::Result<Self> {
            let mut next_version = self.clone();
            next_version.cond_update.push(CondVersion {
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
        ) -> anyhow::Result<Self> {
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
            // Verify the genesis signature is correct
            if !self
                .cond_genesis
                .signatures
                .verify_digest(&self.digest_cond_genesis())?
                || !self
                    .cond_genesis
                    .signatures
                    .condition
                    .equal_link(&self.cond_genesis.cond)
            {
                return Err(SignerError::SignatureMessageMismatch.into());
            }

            // Verify all cond updates are correct
            let mut prev_cond = &self.cond_genesis.cond;
            for (ver, cv) in self.cond_update.iter().enumerate() {
                let digest = &Self::digest_cond_update(&self.flo_id(), (ver + 1) as u32, &cv.cond);
                if !cv.signatures.condition.equal_link(prev_cond)
                    || !cv.signatures.verify_digest(digest)?
                {
                    return Err(SignerError::SignatureMessageMismatch.into());
                }
                prev_cond = &cv.cond;
            }

            // Finally verify the latest data is correct
            if !self.data_signature.condition.equal_link(prev_cond)
                || !self.data_signature.verify_digest(&self.digest_data())?
            {
                return Err(SignerError::SignatureMessageMismatch.into());
            }

            Ok(true)
        }

        fn latest_cond_version(&self) -> &CondVersion {
            self.cond_update.last().unwrap_or(&self.cond_genesis)
        }

        fn sign_data(&mut self, cond: Condition, signers: &[&Signer]) -> anyhow::Result<()> {
            let digest = self.digest_data();
            self.data_signature = ConditionSignature::new(cond);
            for signer in signers {
                self.data_signature.sign_digest(signer, &digest)?;
            }
            Ok(())
        }

        fn digest_cond_genesis(&self) -> U256 {
            U256::hash_domain_parts(
                "flmodules::flo::cond_genesis",
                &[
                    self.flo_type.as_ref(),
                    &self.flo_config.to_rmp_bytes(),
                    &self.cond_genesis.cond.to_rmp_bytes(),
                    &self.nonce.bytes(),
                ],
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
                    &self.cond_update.len().to_le_bytes(),
                ],
            )
        }
    }

    #[test]
    fn force_id() -> anyhow::Result<()> {
        let fid = U256::rnd();
        let flo = FloV1::new_signer(
            RealmID::rnd(),
            Condition::Fail,
            &true,
            FloConfigV1 {
                cuckoo: Cuckoo::None,
                force_id: Some(fid),
            },
            &[],
        )?;
        assert_eq!(flo.flo_id(), FloV1::calc_flo_id(&fid));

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
        let flo = FloV1::new_signer(rid, cond.clone(), &data, FloConfigV1::default(), signers)?;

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
        assert_eq!(1, flo2.cond_update.len());

        let sig3 = SignerEd25519::new();
        let signers3 = &[&sig3];
        let cond3 = Condition::Verifier(sig3.verifier());
        assert!(flo2
            .update_cond_signers(cond2.clone(), cond3.clone(), signers, signers3,)
            .is_err());
        let flo_new2 = flo2.update_cond_signers(cond2, cond3, signers2, signers3)?;
        assert_eq!(2, flo_new2.cond_update.len());

        Ok(())
    }
}
